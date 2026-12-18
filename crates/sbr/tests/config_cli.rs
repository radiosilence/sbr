use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};

#[test]
fn positional_stdin_overrides_config() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sbr"))
        .args(["check", "-c", "missing.json", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{}").unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
fn remote_config_has_no_user_agent() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("hTtP://{}/Profile", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut lines = BufReader::new(&socket).lines().map(Result::unwrap);
        assert!(lines.next().unwrap().starts_with("GET /Profile "));
        for line in lines.take_while(|line| !line.is_empty()) {
            assert!(!line.to_ascii_lowercase().starts_with("user-agent:"));
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .unwrap();
    });
    assert!(
        Command::new(env!("CARGO_BIN_EXE_sbr"))
            .args(["check", "-c", &url])
            .status()
            .unwrap()
            .success()
    );
    server.join().unwrap();
}

#[test]
fn invalid_url_keeps_subscription_private() {
    for url in ["https:///private-token", "HTTPS:///private-token"] {
        let output = Command::new(env!("CARGO_BIN_EXE_sbr"))
            .args(["check", url])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-token"));
    }
}
