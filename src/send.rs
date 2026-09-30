//! AF_PACKET/SOCK_RAW layer-2 UDP sender.
//! Resolution (route + ARP) happens once in `Sender::set_ip`; `send_message` reuses it.
//!
//! Uses the `libc` crate for the OS/socket surface. `struct ifreq` is the one
//! exception: its layout depends on a union whose largest member (`struct
//! ifmap`) libc doesn't expose, so it's handled as a raw, correctly-sized
//! byte buffer instead (see `ifreq_ioctl`).

use std::ffi::{CStr, CString, c_void};
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::unix::io::RawFd;

// ---- link-layer / ARP wire format ----
// Not part of libc's surface (that's sockets, not packet contents), so these
// stay hand-rolled. Fields are ordered so every multi-byte member lands on a
// naturally aligned offset, so plain #[repr(C)] already matches the wire
// layout (no #[repr(packed)] / unaligned-reference issues).

const ETH_ALEN: usize = 6;
const ETH_HLEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_ALL: u16 = 0x0003;

const ARPHRD_ETHER: u16 = 1;
const ARPOP_REQUEST: u16 = 1;
const ARPOP_REPLY: u16 = 2;

const ARP_TRIES: u32 = 3;
const ARP_WAIT_MS: u64 = 800;

const IFNAMSIZ: usize = libc::IF_NAMESIZE;

#[repr(C)]
struct EthHdr {
    h_dest: [u8; ETH_ALEN],
    h_source: [u8; ETH_ALEN],
    h_proto: u16, // network order
}

#[repr(C)]
struct Ipv4Hdr {
    ver_ihl: u8, // version<<4 | ihl
    tos: u8,
    tot_len: u16,  // network order
    id: u16,       // network order
    frag_off: u16, // network order
    ttl: u8,
    protocol: u8,
    check: u16, // stored as computed, no extra byte-swap (see `checksum`)
    saddr: [u8; 4],
    daddr: [u8; 4],
}

#[repr(C)]
struct UdpHdr {
    source: u16, // network order
    dest: u16,   // network order
    len: u16,    // network order
    check: u16,  // stored as computed, no extra byte-swap (see `checksum`)
}

#[repr(C)]
struct ArpIpv4 {
    htype: u16, // network order
    ptype: u16, // network order
    hlen: u8,
    plen: u8,
    oper: u16, // network order
    sha: [u8; ETH_ALEN],
    spa: [u8; 4],
    tha: [u8; ETH_ALEN],
    tpa: [u8; 4],
}

const IPV4_HDR_LEN: usize = mem::size_of::<Ipv4Hdr>();
const UDP_HDR_LEN: usize = mem::size_of::<UdpHdr>();
const ARP_PKT_LEN: usize = mem::size_of::<ArpIpv4>();

const HDR_LEN: usize = ETH_HLEN + IPV4_HDR_LEN + UDP_HDR_LEN;
pub(crate) const MAX_PAYLOAD: usize = 1500 - IPV4_HDR_LEN - UDP_HDR_LEN;
const FRAME_MAX: usize = ETH_HLEN + 1500;

// `frame`/`req`/the ARP recv buffer get pointer-cast to the header structs
// above, some of which contain u16 fields; force 4-byte alignment so those
// casts are never over an under-aligned address.
#[repr(align(4))]
struct PacketBuf<const N: usize>([u8; N]);

fn last_err() -> io::Error {
    io::Error::last_os_error()
}

fn checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = buf.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_ne_bytes(*c) as u32;
    }
    if let [b] = *remainder {
        sum += b as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let c = !(sum as u16);
    if c == 0 { 0xffff } else { c }
}

fn udp_checksum(saddr: [u8; 4], daddr: [u8; 4], udp_segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12 + UDP_HDR_LEN + MAX_PAYLOAD];
    pseudo[0..4].copy_from_slice(&saddr);
    pseudo[4..8].copy_from_slice(&daddr);
    pseudo[8] = 0;
    pseudo[9] = libc::IPPROTO_UDP as u8;
    pseudo[10..12].copy_from_slice(&(udp_segment.len() as u16).to_be_bytes());
    pseudo[12..12 + udp_segment.len()].copy_from_slice(udp_segment);
    checksum(&pseudo[..12 + udp_segment.len()])
}

fn pick_iface() -> io::Result<String> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } == -1 {
        return Err(last_err());
    }

    let mut found = None;
    let mut ifa = ifap;
    while !ifa.is_null() {
        let cur = unsafe { &*ifa };
        if !cur.ifa_addr.is_null() {
            let family = unsafe { (*cur.ifa_addr).sa_family } as i32;
            let flags = cur.ifa_flags;
            if family == libc::AF_INET
                && flags & (libc::IFF_UP as u32) != 0
                && flags & (libc::IFF_LOOPBACK as u32) == 0
                && flags & (libc::IFF_NOARP as u32) == 0
            {
                let name = unsafe { CStr::from_ptr(cur.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                found = Some(name);
                break;
            }
        }
        ifa = cur.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };

    found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no usable ethernet interface"))
}

// One ioctl request buffer, shaped like glibc's `struct ifreq`: a
// IFNAMSIZ-byte name followed by a union whose largest member (`struct
// ifmap`) makes the whole struct 40 bytes on a 64-bit target. The kernel
// writes back that full size regardless of which member we care about, so
// undersizing this is a real stack overflow, not just a wrong read.
const IFREQ_LEN: usize = 40;
const IFREQ_SOCKADDR_OFF: usize = IFNAMSIZ;

fn ifreq_ioctl(fd: RawFd, ifname: &str, request: libc::Ioctl) -> io::Result<[u8; IFREQ_LEN]> {
    let mut buf = [0u8; IFREQ_LEN];
    let name = ifname.as_bytes();
    let n = name.len().min(IFNAMSIZ - 1);
    buf[..n].copy_from_slice(&name[..n]);

    let rc = unsafe { libc::ioctl(fd, request, buf.as_mut_ptr()) };
    if rc == -1 {
        return Err(last_err());
    }
    Ok(buf)
}

fn load_local(ifname: &str) -> io::Result<([u8; ETH_ALEN], [u8; 4], [u8; 4])> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd == -1 {
        return Err(last_err());
    }

    let result = (|| {
        // sockaddr.sa_data: family (2 bytes) then payload; the hw address is
        // the first ETH_ALEN bytes of that payload.
        let hwaddr = ifreq_ioctl(fd, ifname, libc::SIOCGIFHWADDR as libc::Ioctl)?;
        let mut mac = [0u8; ETH_ALEN];
        mac.copy_from_slice(&hwaddr[IFREQ_SOCKADDR_OFF + 2..IFREQ_SOCKADDR_OFF + 2 + ETH_ALEN]);

        // sockaddr_in: family (2) + port (2) + addr (4).
        let addr = ifreq_ioctl(fd, ifname, libc::SIOCGIFADDR as libc::Ioctl)?;
        let mut ip = [0u8; 4];
        ip.copy_from_slice(&addr[IFREQ_SOCKADDR_OFF + 4..IFREQ_SOCKADDR_OFF + 8]);

        let netmask = ifreq_ioctl(fd, ifname, libc::SIOCGIFNETMASK as libc::Ioctl)?;
        let mut mask = [0u8; 4];
        mask.copy_from_slice(&netmask[IFREQ_SOCKADDR_OFF + 4..IFREQ_SOCKADDR_OFF + 8]);

        Ok((mac, ip, mask))
    })();

    unsafe { libc::close(fd) };
    result
}

// Default gateway for `ifname` from the routing table (always present),
// not the neighbor cache. `/proc/net/route` stores the hex gateway as the
// raw native-endian bytes of the address, same as the kernel handed them
// to us, so `from_str_radix` + `to_ne_bytes` round-trips them unchanged.
fn default_gateway(ifname: &str) -> Option<[u8; 4]> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut lines = content.lines();
    lines.next()?; // header
    for line in lines {
        let mut fields = line.split_whitespace();
        let iface = fields.next()?;
        let dest = fields.next()?;
        let gw = fields.next()?;
        let dest_val = u32::from_str_radix(dest, 16).ok()?;
        if dest_val == 0 && iface == ifname {
            let gw_val = u32::from_str_radix(gw, 16).ok()?;
            return Some(gw_val.to_ne_bytes());
        }
    }
    None
}

fn arp_resolve(
    fd: RawFd,
    ifindex: i32,
    src_mac: [u8; ETH_ALEN],
    src_ip: [u8; 4],
    nh: [u8; 4],
) -> io::Result<[u8; ETH_ALEN]> {
    let mut req = PacketBuf([0u8; ETH_HLEN + ARP_PKT_LEN]);
    let eth = req.0.as_mut_ptr() as *mut EthHdr;
    let arp = unsafe { req.0.as_mut_ptr().add(ETH_HLEN) as *mut ArpIpv4 };
    unsafe {
        (*eth).h_dest = [0xff; ETH_ALEN];
        (*eth).h_source = src_mac;
        (*eth).h_proto = ETH_P_ARP.to_be();

        (*arp).htype = ARPHRD_ETHER.to_be();
        (*arp).ptype = ETH_P_IP.to_be();
        (*arp).hlen = ETH_ALEN as u8;
        (*arp).plen = 4;
        (*arp).oper = ARPOP_REQUEST.to_be();
        (*arp).sha = src_mac;
        (*arp).spa = src_ip;
        (*arp).tha = [0; ETH_ALEN];
        (*arp).tpa = nh;
    }

    let mut to: libc::sockaddr_ll = unsafe { mem::zeroed() };
    to.sll_family = libc::AF_PACKET as u16;
    to.sll_ifindex = ifindex;
    to.sll_halen = ETH_ALEN as u8;
    to.sll_addr[..ETH_ALEN].copy_from_slice(&[0xff; ETH_ALEN]);

    let tv = libc::timeval {
        tv_sec: (ARP_WAIT_MS / 1000) as _,
        tv_usec: ((ARP_WAIT_MS % 1000) * 1000) as _,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const c_void,
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    for _try in 0..ARP_TRIES {
        let sent = unsafe {
            libc::sendto(
                fd,
                req.0.as_ptr() as *const c_void,
                req.0.len(),
                0,
                &to as *const libc::sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if sent == -1 {
            return Err(last_err());
        }

        let mut buf = PacketBuf([0u8; 2048]);
        loop {
            let n = unsafe { libc::recv(fd, buf.0.as_mut_ptr() as *mut c_void, buf.0.len(), 0) };
            if n < 0 {
                break; // timed out, next try
            }
            let n = n as usize;
            if n < ETH_HLEN + ARP_PKT_LEN {
                continue;
            }

            let reh = buf.0.as_ptr() as *const EthHdr;
            let ra = unsafe { buf.0.as_ptr().add(ETH_HLEN) as *const ArpIpv4 };
            let (proto, oper, spa, sha) =
                unsafe { ((*reh).h_proto, (*ra).oper, (*ra).spa, (*ra).sha) };

            if proto != ETH_P_ARP.to_be() {
                continue;
            }
            if oper != ARPOP_REPLY.to_be() {
                continue;
            }
            if spa != nh {
                continue;
            }
            return Ok(sha);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "arp: no reply for next-hop",
    ))
}

struct Dest {
    dst_ip: [u8; 4],
    tx: libc::sockaddr_ll,
    frame: PacketBuf<FRAME_MAX>,
    ip_id: u16,
}

pub struct Sender {
    fd: RawFd,
    ifindex: i32,
    ifname: String,
    src_mac: [u8; ETH_ALEN],
    src_ip: [u8; 4],
    netmask: [u8; 4],
    sport: u16,
    dest: Option<Dest>,
}

impl Sender {
    /// Open the raw socket on `ifname`, or `None` to auto-pick the first up,
    /// non-loopback IPv4 interface.
    pub fn open(ifname: Option<&str>) -> io::Result<Sender> {
        let ifname = match ifname {
            Some(s) => s.to_string(),
            None => pick_iface()?,
        };

        let ifindex = {
            let cname = CString::new(ifname.as_str())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
            if idx == 0 {
                return Err(last_err());
            }
            idx as i32
        };

        let (src_mac, src_ip, netmask) = load_local(&ifname)?;

        let proto_all = ETH_P_ALL.to_be();
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto_all as i32) };
        if fd == -1 {
            return Err(last_err());
        }

        let mut bind_ll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        bind_ll.sll_family = libc::AF_PACKET as u16;
        bind_ll.sll_protocol = proto_all;
        bind_ll.sll_ifindex = ifindex;

        let rc = unsafe {
            libc::bind(
                fd,
                &bind_ll as *const libc::sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc == -1 {
            let err = last_err();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        Ok(Sender {
            fd,
            ifindex,
            ifname,
            src_mac,
            src_ip,
            netmask,
            sport: 40000,
            dest: None,
        })
    }

    /// The local IPv4 address sends go out from.
    pub fn src_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.src_ip)
    }

    /// Resolve egress path to `ip` (ARP for the next-hop MAC) and build the
    /// frame template targeting UDP `dport`.
    pub fn set_ip(&mut self, ip: &str, dport: u16) -> io::Result<()> {
        let addr: Ipv4Addr = ip
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad ip: {ip}")))?;
        let dst_ip = addr.octets();

        let same_subnet =
            (0..4).all(|i| dst_ip[i] & self.netmask[i] == self.src_ip[i] & self.netmask[i]);
        let nh = if same_subnet {
            dst_ip // on-link: ARP the target
        } else {
            default_gateway(&self.ifname).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no default route for {}", self.ifname),
                )
            })? // off-link: ARP the gateway
        };

        let dst_mac = arp_resolve(self.fd, self.ifindex, self.src_mac, self.src_ip, nh)?;

        let mut tx: libc::sockaddr_ll = unsafe { mem::zeroed() };
        tx.sll_family = libc::AF_PACKET as u16;
        tx.sll_protocol = ETH_P_IP.to_be();
        tx.sll_ifindex = self.ifindex;
        tx.sll_halen = ETH_ALEN as u8;
        tx.sll_addr[..ETH_ALEN].copy_from_slice(&dst_mac);

        let mut frame = PacketBuf([0u8; FRAME_MAX]);
        let eth = frame.0.as_mut_ptr() as *mut EthHdr;
        let ip4 = unsafe { frame.0.as_mut_ptr().add(ETH_HLEN) as *mut Ipv4Hdr };
        let udp = unsafe { frame.0.as_mut_ptr().add(ETH_HLEN + IPV4_HDR_LEN) as *mut UdpHdr };
        unsafe {
            (*eth).h_dest = dst_mac;
            (*eth).h_source = self.src_mac;
            (*eth).h_proto = ETH_P_IP.to_be();

            (*ip4).ver_ihl = 0x45; // version 4, ihl 5 (20-byte header)
            (*ip4).tos = 0;
            (*ip4).frag_off = 0;
            (*ip4).ttl = 64;
            (*ip4).protocol = libc::IPPROTO_UDP as u8;
            (*ip4).saddr = self.src_ip;
            (*ip4).daddr = dst_ip;

            (*udp).source = self.sport.to_be();
            (*udp).dest = dport.to_be();
        }

        self.dest = Some(Dest {
            dst_ip,
            tx,
            frame,
            ip_id: 0,
        });
        Ok(())
    }

    /// Send one UDP datagram to the address fixed by `set_ip`.
    pub fn send_message(&mut self, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "payload too big",
            ));
        }
        let dest = self
            .dest
            .as_mut()
            .ok_or_else(|| io::Error::other("set_ip first"))?;

        dest.frame.0[HDR_LEN..HDR_LEN + data.len()].copy_from_slice(data);

        let ip_id = dest.ip_id;
        dest.ip_id = dest.ip_id.wrapping_add(1);

        let ip4 = unsafe { dest.frame.0.as_mut_ptr().add(ETH_HLEN) as *mut Ipv4Hdr };
        let udp = unsafe { dest.frame.0.as_mut_ptr().add(ETH_HLEN + IPV4_HDR_LEN) as *mut UdpHdr };
        let udp_len = UDP_HDR_LEN + data.len();

        unsafe {
            (*ip4).tot_len = ((IPV4_HDR_LEN + UDP_HDR_LEN + data.len()) as u16).to_be();
            (*ip4).id = ip_id.to_be();
            (*ip4).check = 0;
            (*udp).len = (udp_len as u16).to_be();
            (*udp).check = 0;
        }

        let ip_check = checksum(&dest.frame.0[ETH_HLEN..ETH_HLEN + IPV4_HDR_LEN]);
        unsafe {
            (*ip4).check = ip_check;
        }

        let udp_bytes = &dest.frame.0[ETH_HLEN + IPV4_HDR_LEN..ETH_HLEN + IPV4_HDR_LEN + udp_len];
        let udp_check = udp_checksum(self.src_ip, dest.dst_ip, udp_bytes);
        unsafe {
            (*udp).check = udp_check;
        }

        let total = HDR_LEN + data.len();
        let sent = unsafe {
            libc::sendto(
                self.fd,
                dest.frame.0.as_ptr() as *const c_void,
                total,
                0,
                &dest.tx as *const libc::sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if sent != total as isize {
            return Err(last_err());
        }
        Ok(())
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        if self.fd != -1 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}
