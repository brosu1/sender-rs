//! Public KV-publish API over the raw layer-2 sender.
//!
//! Wire format for one message (see `encode`):
//! byte 0:  checksum (u8, wrapping sum of every byte below)
//! tab      (UTF-8, no NUL; the sender's source IP)
//! 0x00
//! key      (UTF-8, no NUL)
//! 0x00
//! value    (UTF-8, runs to the end of the datagram)

use std::io;

use crate::send::{MAX_PAYLOAD, Sender};

fn encode(tab: &str, key: &str, value: &str) -> io::Result<Vec<u8>> {
    let (tab, key, value) = (tab.as_bytes(), key.as_bytes(), value.as_bytes());
    // receiver splits on the first two NULs
    if tab.contains(&0) || key.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tab/key must not contain NUL",
        ));
    }
    let body_len = tab.len() + 1 + key.len() + 1 + value.len();
    if 1 + body_len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tab/key/value too long for one datagram",
        ));
    }

    let mut msg = Vec::with_capacity(1 + body_len);
    msg.push(0); // checksum placeholder
    msg.extend_from_slice(tab);
    msg.push(0x00);
    msg.extend_from_slice(key);
    msg.push(0x00);
    msg.extend_from_slice(value);

    let checksum = msg[1..].iter().fold(0u8, |sum, &b| sum.wrapping_add(b));
    msg[0] = checksum;
    Ok(msg)
}

/// Publishes key/value pairs to one fixed destination over raw UDP.
pub struct Publisher {
    sender: Sender,
    ip: String,
    port: u16,
    tab: String,
}

impl Publisher {
    pub fn new(ifname: Option<&str>, ip: &str, port: u16) -> io::Result<Self> {
        let mut sender = Sender::open(ifname)?;
        sender.set_ip(ip, port)?;
        let tab = sender.src_ip().to_string();
        Ok(Self {
            sender,
            ip: ip.to_string(),
            port,
            tab,
        })
    }

    /// Sends one key/value pair as two independent datagrams (best-effort
    /// redundancy over lossy UDP). The destination MAC (from ARP) is cached
    /// across calls; a failed send re-resolves it once and retries, in case
    /// the cached entry went stale (e.g. the server's NIC bounced).
    pub fn publish(&mut self, k: String, v: String) -> io::Result<()> {
        let msg = encode(&self.tab, &k, &v)?;
        self.send_with_retry(&msg)?;
        self.send_with_retry(&msg)?;
        Ok(())
    }

    fn send_with_retry(&mut self, msg: &[u8]) -> io::Result<()> {
        if self.sender.send_message(msg).is_err() {
            self.sender.set_ip(&self.ip, self.port)?;
            self.sender.send_message(msg)?;
        }
        Ok(())
    }
}
