//! Regression coverage for editor shutdown while the input pipe is open.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const TIMEOUT: Duration = Duration::from_secs(5);

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Server {
    fn start() -> (Self, mpsc::Receiver<Value>) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cc-lsp"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start language server");
        let mut stdout = BufReader::new(child.stdout.take().expect("server output"));
        let (send, receive) = mpsc::channel();
        thread::spawn(move || {
            while let Ok(response) = read_response(&mut stdout) {
                if response.get("id").is_some() && send.send(response).is_err() {
                    break;
                }
            }
        });
        (Self(child), receive)
    }

    fn send(&mut self, message: Value) {
        let stdin = self.0.stdin.as_mut().expect("server input remains open");
        let body = message.to_string();
        write!(stdin, "Content-Length: {}\r\n\r\n{body}", body.len()).expect("send LSP frame");
        stdin.flush().expect("flush LSP frame");
    }

    fn exit(&mut self) -> i32 {
        self.send(json!({"jsonrpc": "2.0", "method": "exit"}));
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.0.try_wait().expect("poll language server") {
                return status.code().expect("language server exit code");
            }
            assert!(
                Instant::now() < deadline,
                "language server stuck with stdin open"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn read_response(reader: &mut impl BufRead) -> io::Result<Value> {
    let mut header = String::new();
    reader.read_line(&mut header)?;
    let length = header
        .trim_end()
        .strip_prefix("Content-Length: ")
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(io::ErrorKind::InvalidData)?;
    header.clear();
    reader.read_line(&mut header)?;
    if header != "\r\n" {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_reader(reader.take(length)).map_err(io::Error::other)
}

#[test]
fn exit_after_shutdown_succeeds_with_open_input() {
    let (mut server, responses) = Server::start();
    server.send(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}}),
    );
    let initialize = responses
        .recv_timeout(TIMEOUT)
        .expect("initialize response");
    assert!(initialize.get("result").is_some(), "{initialize}");
    server.send(json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}));
    server.send(json!({"jsonrpc": "2.0", "id": 2, "method": "shutdown"}));
    let shutdown = responses.recv_timeout(TIMEOUT).expect("shutdown response");
    assert_eq!(shutdown["id"], 2);
    assert!(shutdown.get("result").is_some(), "{shutdown}");
    assert_eq!(server.exit(), 0);
}

#[test]
fn exit_without_shutdown_fails_with_open_input() {
    let (mut server, _responses) = Server::start();
    assert_eq!(server.exit(), 1);
}
