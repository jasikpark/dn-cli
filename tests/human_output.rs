//! Snapshots of every command's human output, run against a mock API that
//! answers each route with a fixed synthetic body. Review changes with
//! `cargo insta review`.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

/// One canned answer: method, path, status line, body. A path with a `?` must
/// match the request's query string exactly, so a filtered answer only comes
/// back when the filter was sent; a path without one ignores the query.
type Route = (&'static str, &'static str, &'static str, &'static str);

/// Serve `routes`, answering anything unrouted with a 404 that names the
/// request, so a missing route shows up in the snapshot instead of hanging.
fn serve(routes: &'static [Route]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut content_length = 0;
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 2 {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap();
                }
                line.clear();
            }
            // Drain a create/edit body so the client sees the response.
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).unwrap();

            let mut parts = request_line.split(' ');
            let method = parts.next().unwrap_or_default();
            let target = parts.next().unwrap_or_default();
            let path = target.split('?').next().unwrap_or_default();
            let unrouted = format!(
                r#"{{"errors":[{{"code":"ERR_NOT_FOUND","message":"unrouted {method} {target}"}}]}}"#
            );
            // Exact query routes first, so one can sit beside a catch-all.
            let (status, body) = routes
                .iter()
                .find(|(m, p, _, _)| *m == method && p.contains('?') && *p == target)
                .or_else(|| {
                    routes
                        .iter()
                        .find(|(m, p, _, _)| *m == method && *p == path)
                })
                .map_or(("404 Not Found", unrouted.as_str()), |(_, _, s, b)| (s, b));
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    url
}

/// Run `dn args` against `url` from an empty config dir, plus any files in
/// `config`, and render what a person would see: stdout, then stderr and the
/// exit code when there are any. The mock's random port reads as `<API_URL>`,
/// the temporary config dir as `<CONFIG_DIR>`, and the test binary's path in
/// next-page hints as `dn`.
fn transcript(url: &str, config: &[(&str, &str)], args: &[&str]) -> String {
    let dir = tempfile::tempdir().unwrap();
    for (name, contents) in config {
        fs::write(dir.path().join(name), contents).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_dn"))
        .args(args)
        .env("DN_CONFIG_DIR", dir.path())
        .env("DEFINED_API_URL", url)
        .env("DEFINED_API_KEY", "fake-test-key")
        .env_remove("DN_PROFILE")
        .env("PATH", "")
        .output()
        .unwrap();
    let mut shown = format!("$ dn {}\n", args.join(" "));
    shown.push_str(&String::from_utf8_lossy(&out.stdout));
    if !out.stderr.is_empty() {
        shown.push_str("--- stderr\n");
        shown.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    if !out.status.success() {
        shown.push_str(&format!("--- exit {}\n", out.status.code().unwrap_or(-1)));
    }
    shown
        .replace(url, "<API_URL>")
        .replace(dir.path().to_str().unwrap(), "<CONFIG_DIR>")
        .replace(env!("CARGO_BIN_EXE_dn"), "dn")
}

/// One `#[test]` and one snapshot per case, named after the case. Each
/// case runs alone: insta stops a test at its first mismatch, so a loop of
/// asserts would hide every snapshot after it from review.
macro_rules! human_output {
    ($($name:ident: $description:literal, $routes:expr, $config:expr, $args:expr;)*) => {$(
        #[test]
        fn $name() {
            let shown = transcript(&serve($routes), $config, $args);
            insta::with_settings!({ description => $description, omit_expression => true }, {
                insta::assert_snapshot!(shown);
            });
        }
    )*};
}

const OK: &str = "200 OK";
const DELETED: &str = r#"{"data":{},"metadata":{}}"#;
const EMPTY_PAGE: &str = r#"{"data":[],"metadata":{"hasNextPage":false}}"#;

const HOSTS: &str = r#"{"data":[
    {"id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI","name":"Build Server",
     "ipAddresses":["100.100.0.12","fd00:c0:c0:2966:d3bf:a55d:49a0:6f18"]},
    {"id":"host-M6TLA3VZQ2NXKC7EWJR5PBYHFO","name":"Pixel Phone",
     "ipAddresses":["100.100.0.39"]}
  ],"metadata":{"hasNextPage":true,"nextCursor":"page-2"}}"#;

const ONE_HOST: &str = r#"{"data":[
    {"id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI","name":"Build Server",
     "ipAddresses":["100.100.0.12","fd00:c0:c0:2966:d3bf:a55d:49a0:6f18"]}
  ],"metadata":{"hasNextPage":false}}"#;

const ONE_HOST_MORE: &str = r#"{"data":[
    {"id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI","name":"Build Server",
     "ipAddresses":["100.100.0.12","fd00:c0:c0:2966:d3bf:a55d:49a0:6f18"]}
  ],"metadata":{"hasNextPage":true,"nextCursor":"page-2"}}"#;

/// The whole account for an unfiltered list, one host for the filters that
/// single it out, and nothing for any other query.
const FILTERED_HOST_ROUTES: &[Route] = &[
    (
        "GET",
        "/v2/hosts?filter.name=Build%20Server&filter.networkID=network-Z2B7RBHWBP3VSDAPEWFWKMOMZU&pageSize=500",
        OK,
        ONE_HOST,
    ),
    (
        "GET",
        "/v2/hosts?filter.ipAddress=fd00%3Ac0%3Ac0%3A2966%3Ad3bf%3Aa55d%3A49a0%3A6f18&pageSize=500",
        OK,
        ONE_HOST,
    ),
    (
        "GET",
        "/v2/hosts?filter.search=build&filter.isLighthouse=false&pageSize=500",
        OK,
        ONE_HOST_MORE,
    ),
    ("GET", "/v2/hosts?pageSize=500", OK, HOSTS),
    ("GET", "/v2/hosts", OK, EMPTY_PAGE),
];

const HOST: &str = r#"{"data":{"id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
    "networkID":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU","roleID":"role-MCXBVCRC56AF3ZNM57X7BO5JKE","name":"Build Server",
    "ipAddresses":["100.100.0.12","fd00:c0:c0:2966:d3bf:a55d:49a0:6f18"],
    "staticAddresses":["203.0.113.5:4242"],"listenPort":4242,"isLighthouse":false,
    "isRelay":false,"isBlocked":false,"createdAt":"2026-01-25T18:15:27Z",
    "tags":["env:prod","site:hou"],"configOverrides":[],
    "metadata":{"lastSeenAt":"2026-10-09T18:27:45Z","platform":"dnclient-desktop",
    "updateAvailable":true,"version":"0.9.9","os":"windows"}},"metadata":{}}"#;

const HOST_EDITED: &str = r#"{"data":{"id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
    "networkID":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU","roleID":"role-MCXBVCRC56AF3ZNM57X7BO5JKE","name":"Build Server",
    "ipAddresses":["100.100.0.12","fd00:c0:c0:2966:d3bf:a55d:49a0:6f18"],
    "tags":["env:prod","site:hou","team:infra"]},"metadata":{}}"#;

const HOST_CREATED: &str = r#"{"data":{"host":{"id":"host-Z3HWQ5ATVK2MRXE7NC4YLBPJDG",
    "name":"web-2","ipAddresses":["100.100.0.40"],"isLighthouse":false,"isRelay":false},
    "enrollmentCode":{"code":"EXAMPLE-ENROLLMENT-CODE","lifetimeSeconds":86400}},
    "metadata":{}}"#;

const ROLE: &str = r#"{"data":{"id":"role-MCXBVCRC56AF3ZNM57X7BO5JKE","name":"Web servers",
    "description":"Public HTTP","hostCount":3,"firewallRulesCount":2,
    "firewallRules":[
      {"protocol":"TCP","portRange":{"from":443,"to":443},"allowedRoleID":null,
       "allowedTags":null,"description":"https from anywhere"},
      {"protocol":"TCP","portRange":{"from":22,"to":22},"allowedRoleID":"role-4422IV4X6SJS6PO5PWQUEOLXAE",
       "allowedTags":null,"description":"ssh from admins"}]},"metadata":{}}"#;

const ROLES: &str = r#"{"data":[
    {"id":"role-MCXBVCRC56AF3ZNM57X7BO5JKE","name":"Web servers","description":"Public HTTP",
     "hostCount":3,"firewallRulesCount":2},
    {"id":"role-4422IV4X6SJS6PO5PWQUEOLXAE","name":"Admins","description":"",
     "hostCount":1,"firewallRulesCount":0}
  ],"metadata":{"hasNextPage":false}}"#;

const TAG: &str = r#"{"data":{"name":"env:prod","description":"Production",
    "hostCount":2,"priority":10,"firewallRulesCount":1,
    "firewallRules":[{"protocol":"UDP","portRange":{"from":53,"to":53},
    "allowedRoleID":null,"allowedTags":["site:hou"],"description":"dns"}]},
    "metadata":{}}"#;

const TAGS: &str = r#"{"data":[
    {"name":"env:prod","description":"Production","hostCount":2,
     "firewallRulesCount":1,"priority":10},
    {"name":"site:hou","description":"","hostCount":5,
     "firewallRulesCount":0,"priority":null}
  ],"metadata":{"hasNextPage":false}}"#;

const NETWORK: &str = r#"{"data":{"id":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU","name":"office",
    "cidrs":["100.100.0.0/22","fd00:c0:c0::/80"],"hostCount":3,"certVersion":2,
    "lighthousesAsRelays":false,"disableManagedLighthouses":true,"curve":"25519",
    "signingCAID":"ca-EXAMPLE","createdAt":"2025-11-02T09:00:00Z",
    "description":"Head office"},"metadata":{}}"#;

const NETWORKS: &str = r#"{"data":[
    {"id":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU","name":"office","cidrs":["100.100.0.0/22","fd00:c0:c0::/80"],
     "hostCount":3,"certVersion":2,"curve":"25519","description":"Head office",
     "lighthousesAsRelays":true,"disableManagedLighthouses":false},
    {"id":"network-2QYEBQUDORPGD7ZIHRIKDZ6O5I","name":"lab","cidrs":["100.101.0.0/24"],
     "hostCount":0,"certVersion":1,"curve":"P256","description":"",
     "lighthousesAsRelays":false,"disableManagedLighthouses":true}
  ],"metadata":{"hasNextPage":false}}"#;

const AUDIT_LOGS: &str = r#"{"data":[
    {"id":"log-3","timestamp":"2026-01-03T00:00:00.5Z",
     "actor":{"type":"user","id":"user-1","email":"alex@example.com"},
     "target":{"type":"host","id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI"},
     "event":{"type":"UPDATED"}},
    {"id":"log-2","timestamp":"2026-01-02T00:00:00Z",
     "actor":{"type":"apiKey","id":"dnkey-1","name":"ci"},
     "target":{"type":"role","id":"role-MCXBVCRC56AF3ZNM57X7BO5JKE"},"event":{"type":"CREATED"}},
    {"id":"log-1","timestamp":"2026-01-01T00:00:00Z","actor":{"type":"system"},
     "target":{"type":"ca","id":"ca-EXAMPLE"},"event":{"type":"CREATED"}}
  ],"metadata":{"hasNextPage":true,"nextCursor":"page-2"}}"#;

const HOST_BLOCKED: &str = r#"{"data":{"id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
    "name":"Build Server","isBlocked":true},"metadata":{}}"#;

const HOST_UNBLOCKED: &str = r#"{"data":{"id":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
    "name":"Build Server","isBlocked":false},"metadata":{}}"#;

const ENROLLMENT_CODE: &str =
    r#"{"data":{"code":"H8NEbm99QvupjqW1PsdVR9DNSiFmoQtJXyGTQxerlSU","lifetimeSeconds":3600}}"#;

const HOST_ID: &str = "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI";

const HOST_ROUTES: &[Route] = &[
    ("GET", "/v2/hosts", OK, HOSTS),
    ("GET", "/v2/hosts/host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI", OK, HOST),
    ("GET", "/v1/roles/role-MCXBVCRC56AF3ZNM57X7BO5JKE", OK, ROLE),
    (
        "PUT",
        "/v3/hosts/host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
        OK,
        HOST_EDITED,
    ),
    (
        "DELETE",
        "/v1/hosts/host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
        OK,
        DELETED,
    ),
    (
        "GET",
        "/v2/networks/network-Z2B7RBHWBP3VSDAPEWFWKMOMZU",
        OK,
        NETWORK,
    ),
    ("POST", "/v2/host-and-enrollment-code", OK, HOST_CREATED),
    (
        "POST",
        "/v2/hosts/host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI/block",
        OK,
        HOST_BLOCKED,
    ),
    (
        "POST",
        "/v2/hosts/host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI/unblock",
        OK,
        HOST_UNBLOCKED,
    ),
    (
        "POST",
        "/v1/hosts/host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI/enrollment-code",
        OK,
        ENROLLMENT_CODE,
    ),
];

const NETWORK_ROUTES: &[Route] = &[
    ("GET", "/v2/networks", OK, NETWORKS),
    (
        "GET",
        "/v2/networks/network-Z2B7RBHWBP3VSDAPEWFWKMOMZU",
        OK,
        NETWORK,
    ),
    (
        "DELETE",
        "/v1/networks/network-Z2B7RBHWBP3VSDAPEWFWKMOMZU",
        OK,
        DELETED,
    ),
];

const ROUTE: &str = r#"{"data":{"id":"route-YD7TPBTG7LCK3B7WUHZV3MP4VA","name":"Office LAN",
    "description":"to the printers","routerHostID":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
    "routableCIDRs":{"192.168.14.0/26":{"install":true},"10.9.0.0/16":{"install":false}},
    "createdAt":"2024-03-15T13:59:09Z","modifiedAt":"2024-03-15T13:59:09Z",
    "firewallRules":[
      {"localCIDR":"192.168.14.56/32","protocol":"TCP","portRange":{"from":22,"to":22},
       "allowedRoleID":"role-4422IV4X6SJS6PO5PWQUEOLXAE","allowedTags":null,"description":"ssh to the printer"},
      {"localCIDR":"192.168.14.0/26","protocol":"ICMP","portRange":null,
       "allowedRoleID":null,"allowedTags":["site:hou"],"description":"ping"}]},
    "metadata":{}}"#;

const ROUTES: &str = r#"{"data":[
    {"id":"route-YD7TPBTG7LCK3B7WUHZV3MP4VA","name":"Office LAN","description":"to the printers",
     "routerHostID":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
     "routableCIDRs":{"192.168.14.0/26":{"install":true},"10.9.0.0/16":{"install":false}},
     "firewallRulesCount":2},
    {"id":"route-SUFN7H7Z4OLWAQ5KUU522Q3BPA","name":"Lab","description":"","routerHostID":null,
     "routableCIDRs":{},"firewallRulesCount":0}
  ],"metadata":{"hasNextPage":false}}"#;

const ROUTE_LIST_ROUTES: &[Route] = &[
    ("GET", "/v1/routes", OK, ROUTES),
    (
        "GET",
        "/v1/routes/route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
        OK,
        ROUTE,
    ),
    ("POST", "/v1/routes", OK, ROUTE),
    (
        "PUT",
        "/v1/routes/route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
        OK,
        ROUTE,
    ),
    (
        "DELETE",
        "/v1/routes/route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
        OK,
        DELETED,
    ),
    ("GET", "/v1/roles", OK, ROLES),
];

const ROLE_ROUTES: &[Route] = &[
    ("GET", "/v1/roles", OK, ROLES),
    ("GET", "/v1/roles/role-MCXBVCRC56AF3ZNM57X7BO5JKE", OK, ROLE),
    ("POST", "/v1/roles", OK, ROLE),
    ("PUT", "/v1/roles/role-MCXBVCRC56AF3ZNM57X7BO5JKE", OK, ROLE),
    (
        "DELETE",
        "/v1/roles/role-MCXBVCRC56AF3ZNM57X7BO5JKE",
        OK,
        DELETED,
    ),
];

const TAG_ROUTES: &[Route] = &[
    ("GET", "/v2/tags", OK, TAGS),
    ("GET", "/v1/tags/env:prod", OK, TAG),
    ("POST", "/v1/tags", OK, TAG),
    ("PATCH", "/v1/tags/env:prod", OK, TAG),
    ("DELETE", "/v1/tags/env:prod", OK, DELETED),
];

const AUDIT_LOG_ROUTES: &[Route] = &[("GET", "/v1/audit-logs", OK, AUDIT_LOGS)];

const JOIN_KEY: &str = r#"{"data":{"id":"dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA",
    "organizationID":"org-F63A24JGCLJV3ZEUTLCBISGETA","name":"ci-runner",
    "networkID":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU","roleID":"role-MCXBVCRC56AF3ZNM57X7BO5JKE",
    "tags":["env:ci"],"autoAssignCIDRs":["100.100.0.0/22","fd00:c0:c0::/80"],
    "expiresAt":"2099-01-01T00:00:00Z","createdAt":"2026-10-29T15:00:00Z",
    "modifiedAt":"2026-10-29T15:00:00Z"},"metadata":{}}"#;

const JOIN_KEY_CREATED: &str = r#"{"data":{"id":"dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA",
    "organizationID":"org-F63A24JGCLJV3ZEUTLCBISGETA","name":"ci-runner",
    "networkID":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU","roleID":null,
    "tags":["env:ci"],"autoAssignCIDRs":["100.100.0.0/22","fd00:c0:c0::/80"],
    "expiresAt":"2099-01-01T00:00:00Z","createdAt":"2026-10-29T15:00:00Z",
    "modifiedAt":"2026-10-29T15:00:00Z",
    "token":"dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA-6YQKZ3VNB2XGJ4MEPLRT7WCSAHDUF5IO3QXBKZNYV2MJ4RLEHGTA"},
    "metadata":{}}"#;

const JOIN_KEYS: &str = r#"{"data":[
    {"id":"dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA","name":"ci-runner",
     "networkID":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU","roleID":"role-MCXBVCRC56AF3ZNM57X7BO5JKE",
     "tags":["env:ci"],"autoAssignCIDRs":["100.100.0.0/22","fd00:c0:c0::/80"],
     "expiresAt":"2099-01-01T00:00:00Z"},
    {"id":"dnjoin-6YQKZ3VNB2XGJ4MEPLRT7WCSAH","name":"lab-boxes",
     "networkID":"network-2QYEBQUDORPGD7ZIHRIKDZ6O5I","roleID":null,
     "tags":[],"autoAssignCIDRs":["100.101.0.0/24"],"expiresAt":null},
    {"id":"dnjoin-DUF5IO3QXBKZNYV2MJ4RLEHGTA","name":"old-batch",
     "networkID":"network-Z2B7RBHWBP3VSDAPEWFWKMOMZU","roleID":null,
     "tags":["env:ci","batch:2020"],"autoAssignCIDRs":["fd00:c0:c0::/80"],
     "expiresAt":"2020-06-01T00:00:00Z"}
  ],"metadata":{"hasNextPage":false}}"#;

const JOIN_KEY_ROUTES: &[Route] = &[
    ("GET", "/v1/join-keys", OK, JOIN_KEYS),
    (
        "GET",
        "/v1/join-keys/dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA",
        OK,
        JOIN_KEY,
    ),
    ("POST", "/v1/join-keys", OK, JOIN_KEY_CREATED),
    (
        "PATCH",
        "/v1/join-keys/dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA",
        OK,
        JOIN_KEY,
    ),
    (
        "DELETE",
        "/v1/join-keys/dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA",
        OK,
        DELETED,
    ),
    ("GET", "/v2/networks", OK, NETWORKS),
    (
        "GET",
        "/v2/networks/network-Z2B7RBHWBP3VSDAPEWFWKMOMZU",
        OK,
        NETWORK,
    ),
    ("GET", "/v1/roles/role-MCXBVCRC56AF3ZNM57X7BO5JKE", OK, ROLE),
];

const EMPTY_ROUTES: &[Route] = &[
    ("GET", "/v2/hosts", OK, EMPTY_PAGE),
    ("GET", "/v2/networks", OK, EMPTY_PAGE),
    ("GET", "/v1/roles", OK, EMPTY_PAGE),
    ("GET", "/v1/routes", OK, EMPTY_PAGE),
    ("GET", "/v2/tags", OK, EMPTY_PAGE),
    ("GET", "/v1/audit-logs", OK, EMPTY_PAGE),
    ("GET", "/v1/join-keys", OK, EMPTY_PAGE),
];

/// A whoami body carrying a field `auth status` must not pass through.
const WHOAMI_ROUTES: &[Route] = &[(
    "GET",
    "/v2/whoami",
    OK,
    r#"{"data":{"actorType":"apiKey",
    "actor":{"id":"dnkey-EXAMPLE","organizationID":"org-EXAMPLE","createdByUserID":"",
             "name":"CI read-only","createdAt":"2026-01-02T03:04:05Z"},
    "organization":{"id":"org-EXAMPLE","name":"Example Org","plan":"pro",
                    "createdAt":"2022-01-02T03:04:05Z","featureFlags":{"SOME_FLAG":true}}}}"#,
)];

const UNAUTHORIZED_ROUTES: &[Route] = &[(
    "GET",
    "/v2/whoami",
    "401 Unauthorized",
    r#"{"errors":[{"code":"ERR_UNAUTHORIZED","message":"invalid API key"}]}"#,
)];

const ERROR_ROUTES: &[Route] = &[
    (
        "GET",
        "/v2/hosts/host-4LSTMYZG3ENRNEE46RF6TANA2M",
        "404 Not Found",
        r#"{"errors":[{"code":"ERR_NOT_FOUND","message":"host not found"}]}"#,
    ),
    (
        "GET",
        "/v2/networks",
        "403 Forbidden",
        r#"{"errors":[{"code":"ERR_FORBIDDEN","message":"missing scope networks:list"}]}"#,
    ),
    (
        "GET",
        "/v2/hosts/host-NTC4C3RQGX4L6L73R6LCJL4SK4",
        "403 Forbidden",
        r#"{"errors":[{"code":"ERR_FORBIDDEN","message":"missing scope hosts:read"}]}"#,
    ),
    (
        "DELETE",
        "/v1/hosts/host-NTC4C3RQGX4L6L73R6LCJL4SK4",
        OK,
        DELETED,
    ),
    (
        "DELETE",
        "/v1/hosts/host-4LSTMYZG3ENRNEE46RF6TANA2M",
        "404 Not Found",
        r#"{"errors":[{"code":"ERR_NOT_FOUND","message":"host not found"}]}"#,
    ),
    (
        "POST",
        "/v1/hosts/host-4LSTMYZG3ENRNEE46RF6TANA2M/enrollment-code",
        "400 Bad Request",
        r#"{"errors":[{"code":"ERR_HOST_BLOCKED","message":"cannot create enrollment code for blocked host - unblock the host to continue"}]}"#,
    ),
    (
        "POST",
        "/v2/hosts/host-4LSTMYZG3ENRNEE46RF6TANA2M/block",
        OK,
        r#"{"data":{"id":"host-4LSTMYZG3ENRNEE46RF6TANA2M","name":"web","isBlocked":false},"metadata":{}}"#,
    ),
    (
        "POST",
        "/v1/join-keys",
        "400 Bad Request",
        r#"{"errors":[{"code":"ERR_LIMIT_EXCEEDED","message":"no more than 10 join keys are allowed","extra":{"limit":10,"limitName":"joinKeys"}}]}"#,
    ),
];

const AUTH_FILE: &[(&str, &str)] = &[(
    "auth.json",
    r#"{"version":2,"default_profile":"prod",
    "profiles":{"prod":{"key":"op://Example/dn/credential"},
    "staging":{"api_url":"https://api.staging.example.com","key":"keyring"}}}"#,
)];

human_output! {
    host_list: "Host table, with a next-page hint on stderr.",
        HOST_ROUTES, &[], &["host", "list"];
    host_search: "Host search shares the host list table.",
        HOST_ROUTES, &[], &["host", "search", "build"];
    host_list_search: "host list --search is host search: same table, and the next-page hint keeps the flag.",
        FILTERED_HOST_ROUTES, &[], &["host", "list", "--search", "build", "--lighthouse=false"];
    host_search_filtered: "host search with the same filter gets the same answer.",
        FILTERED_HOST_ROUTES, &[], &["host", "search", "build", "--lighthouse=false"];
    host_list_unfiltered: "The same account with no filter: every host.",
        FILTERED_HOST_ROUTES, &[], &["host", "list"];
    host_list_by_name: "host list --name, with a network, finds at most one host.",
        FILTERED_HOST_ROUTES, &[], &["host", "list", "--name", "Build Server", "--network", "network-Z2B7RBHWBP3VSDAPEWFWKMOMZU"];
    host_list_by_ip: "host list --ip finds the host that holds an overlay address.",
        FILTERED_HOST_ROUTES, &[], &["host", "list", "--ip", "fd00:c0:c0:2966:d3bf:a55d:49a0:6f18"];
    host_get: "Host detail view, with the role named and an available client update flagged.",
        HOST_ROUTES, &[], &["host", "get", HOST_ID];
    host_create: "Created host, its enrollment command, and the default-role firewall note.",
        HOST_ROUTES, &[], &["host", "create", "web-2", "--network", "network-Z2B7RBHWBP3VSDAPEWFWKMOMZU"];
    host_edit: "Edited host with its final tags, warning about a removed tag it never had.",
        HOST_ROUTES, &[], &["host", "edit", HOST_ID, "--add-tag", "team:infra", "--remove-tag", "gone:1"];
    host_edit_unchanged: "An edit that changes nothing skips the update and says so.",
        HOST_ROUTES, &[], &["host", "edit", HOST_ID, "--add-tag", "env:prod"];
    host_delete: "Host delete with --yes names the deleted host.",
        HOST_ROUTES, &[], &["host", "delete", HOST_ID, "--yes"];
    host_delete_needs_yes: "Without --yes and without a terminal to prompt on, delete refuses.",
        HOST_ROUTES, &[], &["host", "delete", HOST_ID];
    host_block: "Blocked host and the command that undoes it.",
        HOST_ROUTES, &[], &["host", "block", HOST_ID];
    host_unblock: "Unblocked host, one line.",
        HOST_ROUTES, &[], &["host", "unblock", HOST_ID];
    host_enroll_code: "A new enrollment code: the dnclient command and when it expires.",
        HOST_ROUTES, &[], &["host", "enroll-code", HOST_ID, "--code-lifetime", "3600"];
    host_wait_seen: "Waiting on a host that has already checked in returns at once and shows its client.",
        HOST_ROUTES, &[], &["host", "wait", HOST_ID];

    network_list: "Network table.",
        NETWORK_ROUTES, &[], &["network", "list"];
    network_get: "Network detail view.",
        NETWORK_ROUTES, &[], &["network", "get", "network-Z2B7RBHWBP3VSDAPEWFWKMOMZU"];
    network_delete: "Network delete with --yes names the deleted network.",
        NETWORK_ROUTES, &[], &["network", "delete", "network-Z2B7RBHWBP3VSDAPEWFWKMOMZU", "--yes"];

    route_list: "Route table, marking a range hosts don't install.",
        ROUTE_LIST_ROUTES, &[], &["route", "list"];
    route_get: "Route detail view with rules by local CIDR and the allowed role named.",
        ROUTE_LIST_ROUTES, &[], &["route", "get", "route-YD7TPBTG7LCK3B7WUHZV3MP4VA"];
    route_create: "Created route, shown like route get.",
        ROUTE_LIST_ROUTES, &[], &["route", "create", "Office LAN", "--router", "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI", "--cidr", "192.168.14.0/26", "--not-installed", "10.9.0.0/16", "--rule", "tcp/22,local=192.168.14.56/32,from=role-4422IV4X6SJS6PO5PWQUEOLXAE,desc=ssh to the printer"];
    route_edit: "Edited route, warning about a removed CIDR and rule it did not carry.",
        ROUTE_LIST_ROUTES, &[], &["route", "edit", "route-YD7TPBTG7LCK3B7WUHZV3MP4VA", "--add-cidr", "172.16.0.0/12", "--remove-cidr", "10.8.0.0/16", "--remove-rule", "udp/53,local=0.0.0.0/0"];
    route_edit_unchanged: "A route edit that changes nothing skips the update and says so.",
        ROUTE_LIST_ROUTES, &[], &["route", "edit", "route-YD7TPBTG7LCK3B7WUHZV3MP4VA", "--description", "to the printers"];
    route_delete: "Route delete with --yes names the deleted route.",
        ROUTE_LIST_ROUTES, &[], &["route", "delete", "route-YD7TPBTG7LCK3B7WUHZV3MP4VA", "--yes"];
    role_list: "Role table.",
        ROLE_ROUTES, &[], &["role", "list"];
    role_get: "Role with its firewall rules; a rule allowing another role shows it by name.",
        ROLE_ROUTES, &[], &["role", "get", "role-MCXBVCRC56AF3ZNM57X7BO5JKE"];
    role_create: "Created role, shown like role get.",
        ROLE_ROUTES, &[], &["role", "create", "Web servers", "--rule", "tcp/443,desc=https from anywhere", "--rule", "tcp/22,from=role-4422IV4X6SJS6PO5PWQUEOLXAE,desc=ssh from admins"];
    role_edit: "Edited role, warning about a removed rule it never had.",
        ROLE_ROUTES, &[], &["role", "edit", "role-MCXBVCRC56AF3ZNM57X7BO5JKE", "--add-rule", "icmp", "--remove-rule", "udp/53"];
    role_edit_unchanged: "A role edit that changes nothing skips the update and says so.",
        ROLE_ROUTES, &[], &["role", "edit", "role-MCXBVCRC56AF3ZNM57X7BO5JKE", "--add-rule", "tcp/443,desc=https from anywhere"];
    role_duplicate: "Duplicated role names its source, shown like role get.",
        ROLE_ROUTES, &[], &["role", "duplicate", "role-MCXBVCRC56AF3ZNM57X7BO5JKE", "Web servers (hou)", "--add-rule", "icmp"];
    role_delete: "Role delete with --yes names the deleted role.",
        ROLE_ROUTES, &[], &["role", "delete", "role-MCXBVCRC56AF3ZNM57X7BO5JKE", "--yes"];

    tag_list: "Tag table.",
        TAG_ROUTES, &[], &["tag", "list"];
    tag_get: "Tag with its priority and a rule allowing hosts by tag.",
        TAG_ROUTES, &[], &["tag", "get", "env:prod"];
    tag_create: "Created tag, shown like tag get.",
        TAG_ROUTES, &[], &["tag", "create", "env:prod", "--description", "Production", "--rule", "udp/53,tag=site:hou,desc=dns"];
    tag_edit: "Edited tag, warning about a route it was not subscribed to.",
        TAG_ROUTES, &[], &["tag", "edit", "env:prod", "--add-rule", "tcp/443", "--remove-route", "route-262MQKEOKIDPAUL465JTDZ32QI"];
    tag_delete: "Tag delete with --yes; tags are named by their id.",
        TAG_ROUTES, &[], &["tag", "delete", "env:prod", "--yes"];

    audit_log_list: "Audit log table with each actor kind (user email, API key name, system) and a next-page hint.",
        AUDIT_LOG_ROUTES, &[], &["audit-log", "list"];

    join_key_list: "Join key table: a key with a role, one that never expires, and one already expired.",
        JOIN_KEY_ROUTES, &[], &["join-key", "list"];
    join_key_get: "Join key detail view with the role named; the token is never shown.",
        JOIN_KEY_ROUTES, &[], &["join-key", "get", "dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA"];
    join_key_create: "Created join key on the named network, its enrollment command, the once-only warning, and the default-role note.",
        JOIN_KEY_ROUTES, &[], &["join-key", "create", "ci-runner", "--network", "network-Z2B7RBHWBP3VSDAPEWFWKMOMZU", "--tag", "env:ci", "--expires-at", "2099-01-01T00:00:00Z"];
    join_key_edit: "Edited join key, shown like join-key get.",
        JOIN_KEY_ROUTES, &[], &["join-key", "edit", "dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA", "--no-expiry"];
    join_key_delete: "Join key delete with --yes names the revoked key.",
        JOIN_KEY_ROUTES, &[], &["join-key", "delete", "dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA", "--yes"];

    host_list_empty: "Host list with no rows.",
        EMPTY_ROUTES, &[], &["host", "list"];
    host_search_empty: "Host search with no matches names the query.",
        EMPTY_ROUTES, &[], &["host", "search", "nothing"];
    host_list_search_empty: "host list --search with no matches names the query, as host search does.",
        EMPTY_ROUTES, &[], &["host", "list", "--search", "nothing"];
    host_list_by_name_empty: "host list --name with no such host.",
        FILTERED_HOST_ROUTES, &[], &["host", "list", "--name", "gw-1"];
    host_list_bad_ip: "An --ip that isn't an address fails before any request.",
        EMPTY_ROUTES, &[], &["host", "list", "--ip", "10.0.0"];
    host_list_short_search: "A one-character --search fails before any request.",
        EMPTY_ROUTES, &[], &["host", "list", "--search", "a"];
    network_list_empty: "Network list with no rows.",
        EMPTY_ROUTES, &[], &["network", "list"];
    route_list_empty: "Route list with no rows.",
        EMPTY_ROUTES, &[], &["route", "list"];
    role_list_empty: "Role list with no rows.",
        EMPTY_ROUTES, &[], &["role", "list"];
    tag_list_empty: "Tag list with no rows.",
        EMPTY_ROUTES, &[], &["tag", "list"];
    audit_log_list_empty: "Audit log list with no rows.",
        EMPTY_ROUTES, &[], &["audit-log", "list"];
    join_key_list_empty: "Join key list with no rows.",
        EMPTY_ROUTES, &[], &["join-key", "list"];

    error_not_found: "A 404 reaches stderr as status, code and message, and exits 1.",
        ERROR_ROUTES, &[], &["host", "get", "host-4LSTMYZG3ENRNEE46RF6TANA2M"];
    error_forbidden: "A 403 on a list, naming the missing scope.",
        ERROR_ROUTES, &[], &["network", "list"];
    host_delete_without_read_scope: "Host delete with --yes on a key that can't read the host still deletes, named by id alone.",
        ERROR_ROUTES, &[], &["host", "delete", "host-NTC4C3RQGX4L6L73R6LCJL4SK4", "--yes"];
    host_delete_missing: "Host delete with --yes on an id that doesn't exist: the DELETE's own 404 is the error.",
        ERROR_ROUTES, &[], &["host", "delete", "host-4LSTMYZG3ENRNEE46RF6TANA2M", "--yes"];
    host_enroll_code_blocked: "Enroll-code on a blocked host: the API's ERR_HOST_BLOCKED, exit 1.",
        ERROR_ROUTES, &[], &["host", "enroll-code", "host-4LSTMYZG3ENRNEE46RF6TANA2M"];
    host_block_unconfirmed: "A block whose response still says isBlocked: false fails instead of claiming success.",
        ERROR_ROUTES, &[], &["host", "block", "host-4LSTMYZG3ENRNEE46RF6TANA2M"];
    join_key_create_limit: "Join key create at the organization's key limit: the API's ERR_LIMIT_EXCEEDED, exit 1.",
        ERROR_ROUTES, &[], &["join-key", "create", "one-too-many", "--network", "network-Z2B7RBHWBP3VSDAPEWFWKMOMZU", "--no-ipv4"];

    auth_status: "Auth status names the key and its organization, as the API reports them.",
        WHOAMI_ROUTES, &[], &["auth", "status"];
    auth_status_json: "Auth status --json carries the key and organization, and nothing else whoami returns.",
        WHOAMI_ROUTES, &[], &["--json", "auth", "status"];
    auth_status_rejected: "Auth status with a key the API rejects: the local lines, then the error, exit 1.",
        UNAUTHORIZED_ROUTES, &[], &["auth", "status"];
    auth_status_rejected_json: "Auth status --json with a key the API rejects: the local report with owner_error, exit 1.",
        UNAUTHORIZED_ROUTES, &[], &["--json", "auth", "status"];
    auth_status_offline: "Auth status --offline reports the key source without calling the API.",
        &[], &[], &["auth", "status", "--offline"];
    auth_list_empty: "Auth list before any login.",
        &[], &[], &["auth", "list"];
    auth_list: "Auth list with two profiles, the default marked *.",
        &[], AUTH_FILE, &["auth", "list"];
}
