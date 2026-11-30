//! Runtime check of the registry path boundary fixed by AUD-011-SEC001.

#[allow(
    clippy::print_stderr,
    reason = "the historical registry reports a failed answer so that its caller can diagnose it"
)]
#[path = "../../AUD-002-harnesses/skeptic-bld-republish/src/registry.rs"]
mod registry;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use registry::{DOWNLOADS, Registry};

#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "an audit probe fails its check by panicking"
)]
fn request(port: u16, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    stream.flush().unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "an audit probe fails its check by panicking"
)]
fn main() {
    let root = std::env::args_os().nth(1).unwrap();
    let root = Path::new(&root);
    fs::create_dir_all(root.join("index/pr/ob")).unwrap();
    fs::create_dir_all(root.join("dl")).unwrap();
    fs::write(root.join("index/config.json"), b"{}\n").unwrap();
    fs::write(root.join("index/pr/ob/probe"), b"synthetic index entry\n").unwrap();
    fs::write(root.join("dl/probe-0.1.0.crate"), b"synthetic package").unwrap();

    let registry = Registry::start(root.to_path_buf()).unwrap();
    let port = registry
        .base()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap();
    for target in [
        "/index/config.json",
        "/index/pr/ob/probe",
        "/dl/probe-0.1.0.crate",
    ] {
        let response = request(port, target);
        assert!(
            response.starts_with("HTTP/1.1 200 OK"),
            "{target}: {response}"
        );
    }
    assert_eq!(registry.downloads(), 1);
    for target in [
        "/../Cargo.toml",
        "/index/../../Cargo.toml",
        "//etc/passwd",
        "/etc/passwd",
        "/not-present",
    ] {
        let response = request(port, target);
        assert!(
            response.starts_with("HTTP/1.1 404 Not Found"),
            "{target}: {response}"
        );
    }
    let _ = DOWNLOADS;
}
