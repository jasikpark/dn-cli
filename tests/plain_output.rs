//! End-to-end checks for `--plain` and narrow-terminal human output.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::thread;

const HOSTS: &str = r#"{"data":[
    {"id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI","name":"Build Server",
     "ipAddresses":["100.100.0.12","fd00:c0:c0:2966:d3bf:a55d:49a0:6f18"]},
    {"id":"host-M6TLA3VZQ2NXKC7EWJR5PBYHFO","name":"Pixel Phone",
     "ipAddresses":["100.100.0.39"],"ephemeral":true}
  ],"metadata":{"hasNextPage":true,"nextCursor":"page-2"}}"#;

const ONE_HOST: &str = r#"{"data":{
    "id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
    "networkID":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU",
    "roleID":null,
    "name":"Build Server",
    "ipAddresses":["100.100.0.12","fd00:c0:c0:2966:d3bf:a55d:49a0:6f18"],
    "isLighthouse":false,"isRelay":false,"isBlocked":false
  }}"#;

fn serve(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    url
}

fn dn(url: &str, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_dn"))
        .args(args)
        .env("DN_CONFIG_DIR", dir.path())
        .env("DEFINED_API_URL", url)
        .env("DEFINED_API_KEY", "fake-test-key")
        .env_remove("DN_PROFILE")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn piped_stdout_matches_plain_and_preserves_stderr_hints() {
    let url = serve(HOSTS);
    let piped = dn(&url, &["host", "list"]);
    let plain = dn(&url, &["host", "list", "--plain"]);
    assert!(piped.status.success(), "{piped:?}");
    assert!(plain.status.success(), "{plain:?}");

    // Piped stdout automatically stays unwrapped, matching `--plain`.
    assert_eq!(piped.stdout, plain.stdout);
    let stdout = String::from_utf8_lossy(&plain.stdout);
    assert_eq!(stdout.lines().count(), 3, "{stdout}");

    // `--plain` is purely stdout layout: stderr notes and next-page hints stay.
    let stderr = String::from_utf8_lossy(&plain.stderr);
    assert!(stderr.contains("note: using "), "{stderr}");
    assert!(
        stderr.contains("next page:")
            && stderr.contains("--plain")
            && stderr.contains("--cursor=page-2"),
        "{stderr}"
    );
}

#[test]
fn plain_and_json_conflict_with_usage_error_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dn"))
        .args(["host", "list", "--json", "--plain"])
        .env("DN_CONFIG_DIR", dir.path())
        .env("DEFINED_API_URL", "http://127.0.0.1:1")
        .env_remove("DEFINED_API_KEY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["errors"][0]["code"], "ERR_USAGE");
    assert!(
        payload["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("--plain"),
        "{payload}"
    );
}

/// Run `dn` with stdout wired to a real PTY sized to `cols` columns (stderr
/// stays piped so stdout can be inspected cleanly), returning `(stdout, stderr)`.
#[cfg(unix)]
fn dn_in_pty(url: &str, cols: u16, args: &[&str]) -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    // python3's stdlib `pty` + `fcntl.ioctl(TIOCSWINSZ)` sets a real kernel
    // PTY window size on stdout so `dn` exercises its live terminal query.
    let script = r#"
import errno, fcntl, os, pty, struct, subprocess, sys, termios

cols = int(sys.argv[1])
cmd = sys.argv[2:]
master, slave = pty.openpty()
# Disable ONLCR so stdout comes back with plain `\n` line endings.
attrs = termios.tcgetattr(slave)
attrs[1] &= ~termios.ONLCR
termios.tcsetattr(slave, termios.TCSANOW, attrs)
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, cols, 0, 0))

proc = subprocess.Popen(
    cmd,
    stdin=subprocess.DEVNULL,
    stdout=slave,
    stderr=subprocess.PIPE,
)
os.close(slave)

chunks = []
while True:
    try:
        data = os.read(master, 4096)
    except OSError as e:
        if e.errno == errno.EIO:
            break
        raise
    if not data:
        break
    chunks.append(data)
os.close(master)
stderr = proc.stderr.read()
status = proc.wait()
if status != 0:
    sys.stderr.write(f"child exited {status}: {stderr.decode('utf-8', 'replace')}\n")
    sys.exit(status)
sys.stdout.buffer.write(b"".join(chunks))
sys.stderr.buffer.write(stderr)
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(cols.to_string())
        .arg(env!("CARGO_BIN_EXE_dn"))
        .args(args)
        .env("DN_CONFIG_DIR", dir.path())
        .env("DEFINED_API_URL", url)
        .env("DEFINED_API_KEY", "fake-test-key")
        .env_remove("DN_PROFILE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pty helper failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[cfg(unix)]
#[test]
fn narrow_tty_adapts_human_tables_while_plain_stays_one_record_per_line() {
    let url = serve(HOSTS);
    let piped = String::from_utf8(dn(&url, &["host", "list"]).stdout).unwrap();

    // 100-column TTY: splits IP ADDRESSES onto two lines inside the table.
    let (human_100, _) = dn_in_pty(&url, 100, &["host", "list"]);
    let (plain_100, _) = dn_in_pty(&url, 100, &["host", "list", "--plain"]);
    assert_eq!(plain_100, piped);
    assert_eq!(human_100.lines().count(), 4, "{human_100}");
    assert!(human_100.starts_with("ID "), "{human_100}");
    assert!(
        human_100.lines().all(|l| l.chars().count() <= 100),
        "{human_100}"
    );
    assert!(
        human_100.contains("host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI"),
        "{human_100}"
    );

    // 80-column TTY: switches to stacked cards; `--plain` still stays unwrapped.
    let (human_80, _) = dn_in_pty(&url, 80, &["host", "list"]);
    let (plain_80, stderr_80) = dn_in_pty(&url, 80, &["host", "list", "--plain"]);
    assert_eq!(plain_80, piped);
    assert!(stderr_80.contains("next page:"), "{stderr_80}");
    assert!(
        human_80.starts_with("ID:            host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI\n"),
        "{human_80}"
    );
    assert!(
        human_80.contains("\n\nID:            host-M6TLA3VZQ2NXKC7EWJR5PBYHFO\n"),
        "{human_80}"
    );
}

#[cfg(unix)]
#[test]
fn narrow_tty_wraps_detail_views_while_plain_keeps_one_line_per_field() {
    let url = serve(ONE_HOST);
    let (human_55, _) = dn_in_pty(
        &url,
        55,
        &["host", "get", "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI"],
    );
    let (plain_55, _) = dn_in_pty(
        &url,
        55,
        &["host", "get", "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI", "--plain"],
    );
    assert!(
        human_55.contains(
            "IP addresses:  100.100.0.12\n               fd00:c0:c0:2966:d3bf:a55d:49a0:6f18\n"
        ),
        "{human_55}"
    );
    assert!(
        plain_55.contains("IP addresses:  100.100.0.12, fd00:c0:c0:2966:d3bf:a55d:49a0:6f18\n"),
        "{plain_55}"
    );
}
