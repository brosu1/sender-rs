mod publish;
mod send;

use std::env;
use std::process::ExitCode;

use publish::Publisher;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();

    if args.len() < 5 || !(args.len() - 3).is_multiple_of(2) {
        eprintln!(
            "usage: {} <dst-ip> <dst-port> <key> <value> [<key> <value>...]",
            args[0]
        );
        return ExitCode::FAILURE;
    }

    let ip = &args[1];
    let port: u16 = match args[2].parse() {
        Ok(p) => p,
        Err(_) => {
            eprintln!("bad port: {}", args[2]);
            return ExitCode::FAILURE;
        }
    };

    let mut publisher = match Publisher::new(None, ip, port) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("open failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    for pair in args[3..].as_chunks::<2>().0 {
        if let Err(e) = publisher.publish(pair[0].clone(), pair[1].clone()) {
            eprintln!("publish failed: {e}");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}
