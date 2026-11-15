//! The web version as the native app starts it: it answers this computer's
//! own networks, stops when the app lets go of it, and says in plain words
//! when its port is taken. Runs the real program, on loopback only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const PATIENCE: Duration = Duration::from_secs(20);

/// A folder of this test's own, with one page in it.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("captun-web-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.html"), "<!doctype html><title>Captun</title>").unwrap();
    dir
}

/// A port nothing listens on right now.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// The web version on `port`, with no service to talk to (it keeps trying
/// one that is not there) and its state in `dir`.
fn start(dir: &Path, port: u16, more: &[&str]) -> Child {
    let endpoint = if cfg!(windows) {
        format!(r"\\.\pipe\captun-web-test-{}", std::process::id())
    } else {
        dir.join("no-service.sock").display().to_string()
    };
    Command::new(env!("CARGO_BIN_EXE_captun-web"))
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--data-dir")
        .arg(dir)
        .arg("--assets")
        .arg(dir)
        .arg("--endpoint")
        .arg(endpoint)
        .arg("--token-file")
        .arg(dir.join("no-key"))
        .args(more)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The first line of the answer to `GET path`, once the program answers.
fn get(port: u16, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(stream, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    answer.lines().next().map(str::to_owned)
}

fn wait_for<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(started.elapsed() < PATIENCE, "gave up waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn it_answers_this_computer_and_stops_when_the_app_lets_go() {
    let dir = folder("parent");
    let port = free_port();
    let mut child = start(&dir, port, &["--stop-with-parent", "--local-only"]);

    let answer = wait_for("the web version to answer", || get(port, "/api/session"));
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    // It goes on for as long as the other end of its input is held.
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "still running");

    // The app ends, or turns the setting off: the pipe closes.
    drop(child.stdin.take());
    let status = wait_for("the web version to stop", || child.try_wait().unwrap());
    assert!(status.success(), "a clean stop: {status}");
    assert_eq!(get(port, "/api/session"), None, "nothing listens any more");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn without_being_asked_it_does_not_mind_its_input_closing() {
    let dir = folder("alone");
    let port = free_port();
    let mut child = start(&dir, port, &[]);
    wait_for("the web version to answer", || get(port, "/api/session"));
    // As a system service is started: with no input at all.
    drop(child.stdin.take());
    std::thread::sleep(Duration::from_secs(1));
    assert!(child.try_wait().unwrap().is_none(), "still running");
    assert!(get(port, "/api/session").is_some());
    child.kill().unwrap();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_port_another_program_has_is_said_in_plain_words() {
    let dir = folder("taken");
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = holder.local_addr().unwrap().port();
    let mut child = start(&dir, port, &["--stop-with-parent"]);
    let status = wait_for("the web version to give up", || child.try_wait().unwrap());
    assert!(!status.success());
    let mut said = String::new();
    child.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    assert!(said.contains(&format!("port {port} is taken by another program")), "{said}");
    drop(holder);
    let _ = std::fs::remove_dir_all(dir);
}
