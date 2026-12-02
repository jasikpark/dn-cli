use std::io::Read;
use std::net::TcpListener;
use std::process::Command;
use std::sync::mpsc;
use std::thread;

// TLS wire constants (RFC 8446 and draft-ietf-tls-ecdhe-mlkem).
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_KEY_SHARE: u16 = 0x0033;
const GROUP_X25519MLKEM768: u16 = 0x11ec;
const GROUP_X25519: u16 = 0x001d;
// ML-KEM-768 encapsulation key (1184 B) concatenated with X25519 public key (32 B).
const X25519MLKEM768_SHARE_LEN: usize = 1184 + 32;
const X25519_SHARE_LEN: usize = 32;

struct ClientHelloGroups {
    supported_groups: Vec<u16>,
    key_shares: Vec<(u16, usize)>,
}

fn read_u16(input: &mut &[u8]) -> u16 {
    let val = u16::from_be_bytes([input[0], input[1]]);
    *input = &input[2..];
    val
}

fn read_vec_u8<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let len = usize::from(input[0]);
    *input = &input[1..];
    let (head, rest) = input.split_at(len);
    *input = rest;
    head
}

fn read_vec_u16<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let len = usize::from(read_u16(input));
    let (head, rest) = input.split_at(len);
    *input = rest;
    head
}

/// Extract `supported_groups` and `key_share` entries from one TLS `ClientHello`
/// handshake message body.
fn parse_client_hello(mut handshake: &[u8]) -> ClientHelloGroups {
    assert_eq!(handshake[0], HANDSHAKE_TYPE_CLIENT_HELLO);
    let msg_len = (usize::from(handshake[1]) << 16)
        | (usize::from(handshake[2]) << 8)
        | usize::from(handshake[3]);
    handshake = &handshake[4..4 + msg_len];

    // legacy_version (2) + random (32)
    handshake = &handshake[2 + 32..];
    let _session_id = read_vec_u8(&mut handshake);
    let _cipher_suites = read_vec_u16(&mut handshake);
    let _compression_methods = read_vec_u8(&mut handshake);

    let mut exts = read_vec_u16(&mut handshake);
    let mut supported_groups = Vec::new();
    let mut key_shares = Vec::new();

    while !exts.is_empty() {
        let ext_type = read_u16(&mut exts);
        let mut ext_data = read_vec_u16(&mut exts);
        match ext_type {
            EXT_SUPPORTED_GROUPS => {
                let mut list = read_vec_u16(&mut ext_data);
                while !list.is_empty() {
                    supported_groups.push(read_u16(&mut list));
                }
            }
            EXT_KEY_SHARE => {
                let mut shares = read_vec_u16(&mut ext_data);
                while !shares.is_empty() {
                    let group = read_u16(&mut shares);
                    let share = read_vec_u16(&mut shares);
                    key_shares.push((group, share.len()));
                }
            }
            _ => {}
        }
    }

    ClientHelloGroups {
        supported_groups,
        key_shares,
    }
}

/// Accept one TCP connection, capture its initial TLS record, and close.
fn capture_client_hello() -> (String, mpsc::Receiver<ClientHelloGroups>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(header[0], CONTENT_TYPE_HANDSHAKE);
        let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut payload = vec![0u8; record_len];
        stream.read_exact(&mut payload).unwrap();
        tx.send(parse_client_hello(&payload)).unwrap();
    });
    (url, rx)
}

#[test]
fn https_client_hello_offers_x25519mlkem768_first_with_x25519_fallback() {
    let (url, rx) = capture_client_hello();
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dn"))
        .args(["hosts", "list"])
        .env("DN_CONFIG_DIR", dir.path())
        .env("DEFINED_API_URL", &url)
        .env("DEFINED_API_KEY", "fake-test-key")
        .env_remove("ALL_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .output()
        .unwrap();

    // The mock listener drops the socket right after reading ClientHello, so
    // `dn` fails cleanly with a transport/TLS error rather than panicking.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(!stderr.contains("panicked"), "unexpected panic: {stderr}");

    let ch = rx.recv().unwrap();
    assert_eq!(
        ch.supported_groups.first().copied(),
        Some(GROUP_X25519MLKEM768),
        "expected X25519MLKEM768 first in supported_groups: {:04x?}",
        ch.supported_groups
    );
    assert!(
        ch.supported_groups.contains(&GROUP_X25519),
        "expected X25519 in supported_groups: {:04x?}",
        ch.supported_groups
    );
    assert_eq!(
        ch.key_shares,
        vec![
            (GROUP_X25519MLKEM768, X25519MLKEM768_SHARE_LEN),
            (GROUP_X25519, X25519_SHARE_LEN),
        ],
        "expected X25519MLKEM768 + X25519 key shares in ClientHello"
    );
}
