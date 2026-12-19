//! What `role create` / `role edit` / `role duplicate` / `tag create` /
//! `tag edit` put on the
//! wire: method, path, and JSON body, against a mock that answers every
//! request with one canned role or tag.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};

/// One recorded request: method, target, and the parsed JSON body (`Null`
/// when there was none).
type Request = (String, String, Value);

fn serve(body: &'static str) -> (String, Arc<Mutex<Vec<Request>>>) {
    serve_with(move |_| ("200 OK", body))
}

/// Like [`serve`], but answers `POST` with `created`, so a test can tell the
/// new resource's id from the one it was read or copied from.
fn serve_by_method(
    body: &'static str,
    created: &'static str,
) -> (String, Arc<Mutex<Vec<Request>>>) {
    serve_with(move |method| ("200 OK", if method == "POST" { created } else { body }))
}

/// A mock answering each request with the status line and body `respond`
/// picks for its method.
fn serve_with(
    respond: impl Fn(&str) -> (&'static str, &'static str) + Send + 'static,
) -> (String, Arc<Mutex<Vec<Request>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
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
            let mut raw = vec![0; content_length];
            reader.read_exact(&mut raw).unwrap();
            let sent = if raw.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&raw).unwrap()
            };
            let mut parts = request_line.split(' ');
            let method = parts.next().unwrap_or_default().to_string();
            let target = parts.next().unwrap_or_default().to_string();
            let (status, body) = respond(&method);
            log.lock().unwrap().push((method, target, sent));
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    (url, seen)
}

fn dn(url: &str, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_dn"))
        .args(args)
        .env("DN_CONFIG_DIR", dir.path())
        .env("DEFINED_API_URL", url)
        .env("DEFINED_API_KEY", "fake-test-key")
        .output()
        .unwrap()
}

fn requests(seen: &Arc<Mutex<Vec<Request>>>) -> Vec<Request> {
    seen.lock().unwrap().clone()
}

const ROLE: &str = r#"{"data":{"id":"role-MCXBVCRC56AF3ZNM57X7BO5JKE","name":"Web servers","description":"Public HTTP",
  "hostCount":3,"firewallRulesCount":2,"firewallRules":[
    {"protocol":"TCP","portRange":{"from":443,"to":443},"allowedRoleID":null,
     "allowedTags":null,"description":"https from anywhere"},
    {"protocol":"TCP","portRange":{"from":22,"to":22},"allowedRoleID":"role-4422IV4X6SJS6PO5PWQUEOLXAE",
     "allowedTags":null,"description":"ssh from admins"}]},"metadata":{}}"#;

const TAG: &str = r#"{"data":{"name":"env:prod","description":"Production","hostCount":2,
  "priority":10,"firewallRulesCount":1,"routeSubscriptions":["route-FD7K6Y2GVRIMUGFSBSAKPCR5SM"],
  "configOverrides":[{"key":"tun.mtu","value":1300}],
  "firewallRules":[{"protocol":"UDP","portRange":{"from":53,"to":53},
    "allowedRoleID":null,"allowedTags":["site:hou"],"description":"dns"}]},"metadata":{}}"#;

fn rule(
    protocol: &str,
    ports: Option<(u16, u16)>,
    role: Option<&str>,
    tags: Option<&[&str]>,
    desc: &str,
) -> Value {
    json!({
        "protocol": protocol,
        "portRange": ports.map(|(from, to)| json!({"from": from, "to": to})),
        "allowedRoleID": role,
        "allowedTags": tags,
        "description": desc,
    })
}

#[test]
fn role_create_posts_name_description_and_parsed_rules() {
    let (url, seen) = serve(ROLE);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "create",
            "Web servers",
            "--description",
            "Public HTTP",
            "--rule",
            "tcp/443,desc=https from anywhere",
            "--rule",
            "tcp/22,from=role-4422IV4X6SJS6PO5PWQUEOLXAE,tag=team:ops,tag=env:prod,desc=ssh, admins only",
            "--rule",
            "icmp",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let want = json!({
        "name": "Web servers",
        "description": "Public HTTP",
        "firewallRules": [
            rule("TCP", Some((443, 443)), None, None, "https from anywhere"),
            rule("TCP", Some((22, 22)), Some("role-4422IV4X6SJS6PO5PWQUEOLXAE"), Some(&["team:ops", "env:prod"]), "ssh, admins only"),
            rule("ICMP", None, None, None, ""),
        ],
    });
    assert_eq!(
        requests(&seen),
        [("POST".to_string(), "/v1/roles".to_string(), want)]
    );
}

#[test]
fn role_edit_reads_the_role_then_puts_the_whole_thing_back() {
    let (url, seen) = serve(ROLE);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "edit",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "--remove-rule",
            "tcp/22,from=role-4422IV4X6SJS6PO5PWQUEOLXAE",
            "--add-rule",
            "udp/53,desc=dns",
            "--add-rule",
            "tcp/443,desc=https (renamed)",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(
        (seen[0].0.as_str(), seen[0].1.as_str()),
        ("GET", "/v1/roles/role-MCXBVCRC56AF3ZNM57X7BO5JKE")
    );
    assert_eq!(
        (seen[1].0.as_str(), seen[1].1.as_str()),
        ("PUT", "/v1/roles/role-MCXBVCRC56AF3ZNM57X7BO5JKE")
    );
    assert_eq!(
        seen[1].2,
        json!({
            "description": "Public HTTP",
            "firewallRules": [
                rule("TCP", Some((443, 443)), None, None, "https (renamed)"),
                rule("UDP", Some((53, 53)), None, None, "dns"),
            ],
        })
    );
    assert_eq!(seen.len(), 2);
}

#[test]
fn role_edit_that_changes_nothing_only_reads() {
    let (url, seen) = serve(ROLE);
    let out = dn(
        &url,
        &[
            "role",
            "edit",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "--description",
            "Public HTTP",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(requests(&seen).len(), 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing changed"));
}

#[test]
fn role_edit_clear_rules_sends_an_empty_list() {
    let (url, seen) = serve(ROLE);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "edit",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "--clear-rules",
            "--description",
            "",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        requests(&seen)[1].2,
        json!({"description": "", "firewallRules": []})
    );
}

/// A role with one rule allowing traffic from itself, for `role duplicate`.
const ROLE_SELF: &str = r#"{"data":{"id":"role-MCXBVCRC56AF3ZNM57X7BO5JKE","name":"DB cluster","description":"Postgres",
  "hostCount":3,"firewallRulesCount":2,"firewallRules":[
    {"protocol":"TCP","portRange":{"from":5432,"to":5432},"allowedRoleID":"role-MCXBVCRC56AF3ZNM57X7BO5JKE",
     "allowedTags":null,"description":"replication"},
    {"protocol":"TCP","portRange":{"from":22,"to":22},"allowedRoleID":"role-4422IV4X6SJS6PO5PWQUEOLXAE",
     "allowedTags":null,"description":"ssh from admins"}]},"metadata":{}}"#;

#[test]
fn role_duplicate_reads_the_source_then_posts_a_copy_under_the_new_name() {
    let (url, seen) = serve(ROLE);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "duplicate",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            " Web servers (hou) ",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(
        (seen[0].0.as_str(), seen[0].1.as_str()),
        ("GET", "/v1/roles/role-MCXBVCRC56AF3ZNM57X7BO5JKE")
    );
    assert_eq!(
        seen[1],
        (
            "POST".to_string(),
            "/v1/roles".to_string(),
            json!({
                "name": "Web servers (hou)",
                "description": "Public HTTP",
                "firewallRules": [
                    rule("TCP", Some((443, 443)), None, None, "https from anywhere"),
                    rule("TCP", Some((22, 22)), Some("role-4422IV4X6SJS6PO5PWQUEOLXAE"), None, "ssh from admins"),
                ],
            })
        )
    );
    assert_eq!(seen.len(), 2);
}

#[test]
fn role_duplicate_applies_description_and_rule_edits_to_the_copy() {
    let (url, seen) = serve(ROLE);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "duplicate",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "Web servers (staging)",
            "--description",
            "Staging HTTP",
            "--remove-rule",
            "tcp/443",
            "--add-rule",
            "tcp/8443,desc=staging https",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        requests(&seen)[1].2,
        json!({
            "name": "Web servers (staging)",
            "description": "Staging HTTP",
            "firewallRules": [
                rule("TCP", Some((22, 22)), Some("role-4422IV4X6SJS6PO5PWQUEOLXAE"), None, "ssh from admins"),
                rule("TCP", Some((8443, 8443)), None, None, "staging https"),
            ],
        })
    );
}

#[test]
fn role_duplicate_keeps_rules_from_the_source_role_and_says_so() {
    let (url, seen) = serve(ROLE_SELF);
    let out = dn(
        &url,
        &[
            "role",
            "duplicate",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "DB cluster B",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        requests(&seen)[1].2["firewallRules"][0]["allowedRoleID"],
        "role-MCXBVCRC56AF3ZNM57X7BO5JKE"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1 rule(s) still allow traffic from role-MCXBVCRC56AF3ZNM57X7BO5JKE"),
        "{stderr}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with(
            "Created role, copied from DB cluster (role-MCXBVCRC56AF3ZNM57X7BO5JKE)\n"
        )
    );
}

/// What the mock answers to `POST /v1/roles`: a new role with no rules yet.
const CREATED_ROLE: &str = r#"{"data":{"id":"role-SIG63P27J3J7OJN5ICLG3S4NEE","name":"DB cluster B","description":"Postgres",
  "hostCount":0,"firewallRulesCount":0,"firewallRules":[]},"metadata":{}}"#;

#[test]
fn role_duplicate_retarget_self_points_copied_self_rules_at_the_new_role() {
    let (url, seen) = serve_by_method(ROLE_SELF, CREATED_ROLE);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "duplicate",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "DB cluster B",
            "--retarget-self",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(seen.len(), 3, "{seen:?}");
    let ssh = rule(
        "TCP",
        Some((22, 22)),
        Some("role-4422IV4X6SJS6PO5PWQUEOLXAE"),
        None,
        "ssh from admins",
    );
    assert_eq!(
        seen[1],
        (
            "POST".to_string(),
            "/v1/roles".to_string(),
            json!({"name": "DB cluster B", "description": "Postgres", "firewallRules": [ssh.clone()]})
        ),
        "the create leaves out the rule that needs the new id"
    );
    assert_eq!(
        seen[2],
        (
            "PUT".to_string(),
            "/v1/roles/role-SIG63P27J3J7OJN5ICLG3S4NEE".to_string(),
            json!({"description": "Postgres", "firewallRules": [
                rule("TCP", Some((5432, 5432)), Some("role-SIG63P27J3J7OJN5ICLG3S4NEE"), None, "replication"),
                ssh,
            ]})
        )
    );
}

#[test]
fn role_create_with_a_from_self_rule_creates_then_adds_it() {
    let (url, seen) = serve_by_method(ROLE, CREATED_ROLE);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "create",
            "DB cluster B",
            "--rule",
            "tcp/22",
            "--rule",
            "tcp/5432,from=self,desc=replication",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(
        seen[0].2["firewallRules"],
        json!([rule("TCP", Some((22, 22)), None, None, "")])
    );
    assert_eq!(seen[1].1, "/v1/roles/role-SIG63P27J3J7OJN5ICLG3S4NEE");
    assert_eq!(
        seen[1].2["firewallRules"][1]["allowedRoleID"],
        "role-SIG63P27J3J7OJN5ICLG3S4NEE"
    );
    assert_eq!(seen.len(), 2);
}

#[test]
fn a_failed_self_rule_write_names_the_created_role_and_keeps_the_api_error() {
    let (url, seen) = serve_with(|method| match method {
        "POST" => ("200 OK", CREATED_ROLE),
        _ => (
            "403 Forbidden",
            r#"{"errors":[{"code":"ERR_FORBIDDEN","message":"missing roles:update"}]}"#,
        ),
    });
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "create",
            "DB cluster B",
            "--rule",
            "tcp/5432,from=self",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(requests(&seen).len(), 2);
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["status"], 403, "{payload}");
    assert_eq!(payload["errors"][0]["code"], "ERR_FORBIDDEN");
    let message = payload["errors"][0]["message"].as_str().unwrap();
    assert!(
        message.starts_with(
            "created role role-SIG63P27J3J7OJN5ICLG3S4NEE without its from=self rules"
        ),
        "{message}"
    );
    assert!(message.ends_with(": missing roles:update"), "{message}");
}

#[test]
fn a_created_role_id_that_is_not_an_id_is_never_written_to() {
    let (url, seen) = serve_by_method(
        ROLE,
        r#"{"data":{"id":"role-X/../../hosts","name":"B","description":"","firewallRules":[]},"metadata":{}}"#,
    );
    let out = dn(
        &url,
        &["role", "create", "B", "--rule", "tcp/5432,from=self"],
    );
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(requests(&seen).len(), 1, "POST only, no PUT");
    assert!(String::from_utf8_lossy(&out.stderr).contains("created role id"));
}

#[test]
fn retarget_self_does_not_suggest_itself() {
    let (url, _) = serve_by_method(ROLE_SELF, CREATED_ROLE);
    let out = dn(
        &url,
        &[
            "role",
            "duplicate",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "DB cluster B",
            "--retarget-self",
            "--add-rule",
            "tcp/9000,from=role-MCXBVCRC56AF3ZNM57X7BO5JKE",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("1 rule(s) allow traffic from"), "{stderr}");
    assert!(!stderr.contains("Pass --retarget-self"), "{stderr}");
}

#[test]
fn retarget_self_remove_rule_matches_source_id_or_self() {
    for remove_spec in [
        "tcp/5432,from=role-MCXBVCRC56AF3ZNM57X7BO5JKE",
        "tcp/5432,from=self",
    ] {
        let (url, seen) = serve_by_method(ROLE_SELF, CREATED_ROLE);
        let out = dn(
            &url,
            &[
                "role",
                "duplicate",
                "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
                "DB cluster B",
                "--retarget-self",
                "--remove-rule",
                remove_spec,
            ],
        );
        assert!(out.status.success(), "{remove_spec}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("no rule matched"),
            "{remove_spec}: {stderr}"
        );
        let seen = requests(&seen);
        // With the only self-rule removed, a single POST suffices (no PUT).
        assert_eq!(seen.len(), 2, "{remove_spec}: {seen:?}");
        assert_eq!(
            seen[1].2["firewallRules"],
            json!([rule(
                "TCP",
                Some((22, 22)),
                Some("role-4422IV4X6SJS6PO5PWQUEOLXAE"),
                None,
                "ssh from admins"
            )]),
            "{remove_spec}"
        );
    }
}

#[test]
fn role_edit_from_self_means_the_role_being_edited() {
    let (url, seen) = serve(ROLE_SELF);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "edit",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "--remove-rule",
            "tcp/5432,from=self",
            "--add-rule",
            "udp/5000,from=self",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let rules = &requests(&seen)[1].2["firewallRules"];
    assert_eq!(rules.as_array().unwrap().len(), 2, "{rules}");
    assert_eq!(rules[0]["portRange"]["from"], 22);
    assert_eq!(rules[1]["allowedRoleID"], "role-MCXBVCRC56AF3ZNM57X7BO5JKE");
}

#[test]
fn role_duplicate_refuses_to_copy_a_role_it_cannot_read() {
    let (url, seen) = serve(ROLE_ODD_TAGS);
    let out = dn(
        &url,
        &[
            "role",
            "duplicate",
            "role-57Z5BFA76EDHIYMSBZGZPT4S2A",
            "Copy",
        ],
    );
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(requests(&seen).len(), 1, "read only, no POST");
}

#[test]
fn tag_create_posts_only_what_was_given() {
    let (url, seen) = serve(TAG);
    let out = dn(
        &url,
        &[
            "--json",
            "tag",
            "create",
            "env:prod",
            "--route",
            "route-FD7K6Y2GVRIMUGFSBSAKPCR5SM",
            "--after",
            "env:staging",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        requests(&seen),
        [(
            "POST".to_string(),
            "/v1/tags".to_string(),
            json!({"name": "env:prod", "routeSubscriptions": ["route-FD7K6Y2GVRIMUGFSBSAKPCR5SM"], "after": "env:staging"}),
        )]
    );
}

#[test]
fn tag_edit_patches_only_the_fields_that_change() {
    let (url, seen) = serve(TAG);
    let out = dn(
        &url,
        &[
            "--json",
            "tag",
            "edit",
            "env:prod",
            "--description",
            "Production", // unchanged: left out of the PATCH
            "--add-rule",
            "tcp/443",
            "--add-route",
            "route-FD7K6Y2GVRIMUGFSBSAKPCR5SM", // already subscribed: no change
            "--add-route",
            "route-OAXQS67B6ETWR5CLYWVYVCEB7U",
            "--before",
            "env:dev",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(
        (seen[0].0.as_str(), seen[0].1.as_str()),
        ("GET", "/v1/tags/env:prod")
    );
    assert_eq!(
        (seen[1].0.as_str(), seen[1].1.as_str()),
        ("PATCH", "/v1/tags/env:prod")
    );
    assert_eq!(
        seen[1].2,
        json!({
            "firewallRules": [
                rule("UDP", Some((53, 53)), None, Some(&["site:hou"]), "dns"),
                rule("TCP", Some((443, 443)), None, None, ""),
            ],
            "routeSubscriptions": ["route-FD7K6Y2GVRIMUGFSBSAKPCR5SM", "route-OAXQS67B6ETWR5CLYWVYVCEB7U"],
            "before": "env:dev",
        })
    );
    // Config overrides are never part of the body.
    assert!(seen[1].2.get("configOverrides").is_none());
}

#[test]
fn tag_edit_that_changes_nothing_only_reads() {
    let (url, seen) = serve(TAG);
    let out = dn(
        &url,
        &[
            "tag",
            "edit",
            "env:prod",
            "--remove-route",
            "route-262MQKEOKIDPAUL465JTDZ32QI",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(requests(&seen).len(), 1);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not subscribed to route \"route-262MQKEOKIDPAUL465JTDZ32QI\""),
        "{stderr}"
    );
    assert!(stderr.contains("nothing changed"), "{stderr}");
}

const ROLE_ZERO_PORTS: &str = r#"{"data":{"id":"role-2SX43GQTOUUA7M7LUS3RZRG5TM","name":"Open","description":"",
  "hostCount":0,"firewallRulesCount":1,"firewallRules":[
    {"protocol":"ANY","portRange":{"from":0,"to":0},"allowedRoleID":null,
     "allowedTags":["b:1","a:1"],"description":"open"}]},"metadata":{}}"#;

#[test]
fn re_adding_a_rule_the_api_encoded_differently_writes_nothing() {
    let (url, seen) = serve(ROLE_ZERO_PORTS);
    let out = dn(
        &url,
        &[
            "role",
            "edit",
            "role-2SX43GQTOUUA7M7LUS3RZRG5TM",
            "--add-rule",
            "any,tag=a:1,tag=b:1,desc=open",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(requests(&seen).len(), 1, "only the read");
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing changed"));
}

#[test]
fn changing_only_a_description_keeps_the_stored_rule_encoding() {
    let (url, seen) = serve(ROLE_ZERO_PORTS);
    let out = dn(
        &url,
        &[
            "--json",
            "role",
            "edit",
            "role-2SX43GQTOUUA7M7LUS3RZRG5TM",
            "--add-rule",
            "any,tag=a:1,tag=b:1,desc=wide open",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(seen[1].0, "PUT");
    assert_eq!(
        seen[1].2["firewallRules"],
        json!([{"protocol":"ANY","portRange":{"from":0,"to":0},"allowedRoleID":null,
                "allowedTags":["b:1","a:1"],"description":"wide open"}])
    );
}

const ROLE_ODD_TAGS: &str = r#"{"data":{"id":"role-57Z5BFA76EDHIYMSBZGZPT4S2A","name":"Odd","description":"",
  "hostCount":0,"firewallRulesCount":1,"firewallRules":[
    {"protocol":"TCP","portRange":{"from":22,"to":22},"allowedRoleID":null,
     "allowedTags":"env:prod","description":"ssh"}]},"metadata":{}}"#;

const TAG_ODD_ROUTES: &str = r#"{"data":{"name":"env:prod","description":"Production","hostCount":2,
  "priority":10,"routeSubscriptions":["route-FD7K6Y2GVRIMUGFSBSAKPCR5SM",7],"firewallRules":[]},"metadata":{}}"#;

#[test]
fn an_edit_refuses_to_write_over_a_response_it_cannot_read() {
    // A tag restriction stored in a shape this code doesn't understand must
    // not be matched as "no tags" and removed.
    let (url, seen) = serve(ROLE_ODD_TAGS);
    let out = dn(
        &url,
        &[
            "role",
            "edit",
            "role-57Z5BFA76EDHIYMSBZGZPT4S2A",
            "--remove-rule",
            "tcp/22",
        ],
    );
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(requests(&seen).len(), 1, "read only, no PUT");
    assert!(String::from_utf8_lossy(&out.stderr).contains("firewall rule 0"));

    // Likewise a route list with an entry that isn't a string.
    let (url, seen) = serve(TAG_ODD_ROUTES);
    let out = dn(
        &url,
        &[
            "tag",
            "edit",
            "env:prod",
            "--add-route",
            "route-OAXQS67B6ETWR5CLYWVYVCEB7U",
        ],
    );
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(requests(&seen).len(), 1, "read only, no PATCH");
    assert!(String::from_utf8_lossy(&out.stderr).contains("routeSubscriptions"));
}

#[test]
fn a_bad_rule_spec_fails_before_any_request() {
    let (url, seen) = serve(ROLE);
    for args in [
        vec!["role", "create", "x", "--rule", "sctp/22"],
        vec![
            "role",
            "edit",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "--add-rule",
            "tcp/0",
        ],
        vec!["tag", "create", "env:prod", "--rule", "tcp,port=22"],
        vec!["tag", "create", "env:prod", "--rule", "tcp,from=self"],
        vec!["tag", "edit", "env:prod", "--add-rule", "tcp,from=self"],
        vec!["tag", "edit", "env:prod", "--remove-rule", "icmp/8"],
        vec!["tag", "edit", "env:prod", "--before", "nocolon"],
        vec!["role", "edit", "role-MCXBVCRC56AF3ZNM57X7BO5JKE"],
        vec!["role", "duplicate", "role/x", "Copy"],
        vec!["role", "duplicate", "role-MCXBVCRC56AF3ZNM57X7BO5JKE", " "],
        vec![
            "role",
            "duplicate",
            "role-MCXBVCRC56AF3ZNM57X7BO5JKE",
            "Copy",
            "--add-rule",
            "tcp/0",
        ],
        vec![
            "route",
            "create",
            "Office",
            "--router",
            "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
        ],
        vec![
            "route",
            "create",
            "Office",
            "--router",
            "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
            "--cidr",
            "10.0.0.0/8",
            "--rule",
            "tcp/22",
        ],
        vec!["route", "edit", "route-YD7TPBTG7LCK3B7WUHZV3MP4VA"],
        vec![
            "route",
            "edit",
            "route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
            "--clear-cidrs",
        ],
        vec![
            "route",
            "edit",
            "route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
            "--add-cidr",
            "10.0.0.0/8",
            "--add-not-installed",
            "10.0.0.0/8",
        ],
    ] {
        let out = dn(&url, &args);
        assert!(!out.status.success(), "{args:?}: {out:?}");
    }
    assert!(requests(&seen).is_empty());
}

const ROUTE: &str = r#"{"data":{"id":"route-YD7TPBTG7LCK3B7WUHZV3MP4VA","name":"Office LAN",
  "description":"to the printers","routerHostID":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
  "routableCIDRs":{"192.168.14.0/26":{"install":true},"10.9.0.0/16":{"install":false}},
  "firewallRules":[
    {"localCIDR":"192.168.14.56/32","protocol":"TCP","portRange":{"from":22,"to":22},
     "allowedRoleID":"role-4422IV4X6SJS6PO5PWQUEOLXAE","allowedTags":null,"description":"ssh"},
    {"localCIDR":"192.168.14.0/26","protocol":"ICMP","portRange":null,
     "allowedRoleID":null,"allowedTags":["site:hou"],"description":"ping"}]},"metadata":{}}"#;

const ROUTE_NO_ROUTER: &str = r#"{"data":{"id":"route-SUFN7H7Z4OLWAQ5KUU522Q3BPA","name":"Lab",
  "description":"","routerHostID":null,
  "routableCIDRs":{"10.0.0.0/8":{"install":true}},
  "firewallRules":[]},"metadata":{}}"#;

const ROUTE_BAD_LOCAL_CIDR: &str = r#"{"data":{"id":"route-YD7TPBTG7LCK3B7WUHZV3MP4VA","name":"Office LAN",
  "description":"","routerHostID":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
  "routableCIDRs":{"192.168.14.0/26":{"install":true}},
  "firewallRules":[
    {"protocol":"TCP","portRange":{"from":22,"to":22},"allowedRoleID":null,
     "allowedTags":null,"description":"missing localCIDR"}]},"metadata":{}}"#;

const ROUTE_BAD_CIDR_VALUE: &str = r#"{"data":{"id":"route-YD7TPBTG7LCK3B7WUHZV3MP4VA","name":"Office LAN",
  "description":"","routerHostID":"host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
  "routableCIDRs":{"192.168.14.0/26":false},
  "firewallRules":[]},"metadata":{}}"#;

#[test]
fn route_create_posts_router_cidrs_and_parsed_rules() {
    let (url, seen) = serve(ROUTE);
    let out = dn(
        &url,
        &[
            "--json",
            "route",
            "create",
            "Office LAN",
            "--description",
            "to the printers",
            "--router",
            "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
            "--cidr",
            "192.168.14.0/26",
            "--not-installed",
            "10.9.0.0/16",
            "--rule",
            "tcp/22,local=192.168.14.56/32,from=role-4422IV4X6SJS6PO5PWQUEOLXAE,desc=ssh",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let want = json!({
        "name": "Office LAN",
        "description": "to the printers",
        "routerHostID": "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
        "routableCIDRs": {
            "192.168.14.0/26": {"install": true},
            "10.9.0.0/16": {"install": false},
        },
        "firewallRules": [{
            "protocol": "TCP",
            "portRange": {"from": 22, "to": 22},
            "localCIDR": "192.168.14.56/32",
            "allowedRoleID": "role-4422IV4X6SJS6PO5PWQUEOLXAE",
            "allowedTags": null,
            "description": "ssh",
        }],
    });
    assert_eq!(
        requests(&seen),
        [("POST".to_string(), "/v1/routes".to_string(), want)]
    );
}

#[test]
fn route_edit_reads_updates_install_flag_and_rules_then_puts() {
    let (url, seen) = serve(ROUTE);
    let out = dn(
        &url,
        &[
            "--json",
            "route",
            "edit",
            "route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
            "--add-not-installed",
            "192.168.14.0/26",
            "--remove-cidr",
            "10.9.0.0/16",
            "--remove-rule",
            "icmp,local=192.168.14.0/26,tag=site:hou",
            "--add-rule",
            "tcp/22,local=192.168.14.56/32,from=role-4422IV4X6SJS6PO5PWQUEOLXAE,desc=ssh updated",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(seen.len(), 2);
    assert_eq!(
        (seen[0].0.as_str(), seen[0].1.as_str()),
        ("GET", "/v1/routes/route-YD7TPBTG7LCK3B7WUHZV3MP4VA")
    );
    assert_eq!(
        (seen[1].0.as_str(), seen[1].1.as_str()),
        ("PUT", "/v1/routes/route-YD7TPBTG7LCK3B7WUHZV3MP4VA")
    );
    assert_eq!(
        seen[1].2,
        json!({
            "name": "Office LAN",
            "description": "to the printers",
            "routerHostID": "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
            "routableCIDRs": {
                "192.168.14.0/26": {"install": false},
            },
            "firewallRules": [{
                "localCIDR": "192.168.14.56/32",
                "protocol": "TCP",
                "portRange": {"from": 22, "to": 22},
                "allowedRoleID": "role-4422IV4X6SJS6PO5PWQUEOLXAE",
                "allowedTags": null,
                "description": "ssh updated",
            }],
        })
    );
}

#[test]
fn route_edit_clear_cidrs_replaces_with_added_cidrs() {
    let (url, seen) = serve(ROUTE);
    let out = dn(
        &url,
        &[
            "--json",
            "route",
            "edit",
            "route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
            "--clear-cidrs",
            "--add-cidr",
            "172.16.0.0/12",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].0, "PUT");
    assert_eq!(
        seen[1].2["routableCIDRs"],
        json!({"172.16.0.0/12": {"install": true}})
    );
}

#[test]
fn route_edit_can_assign_router_when_stored_router_is_null() {
    let (url, seen) = serve(ROUTE_NO_ROUTER);
    let out = dn(
        &url,
        &[
            "--json",
            "route",
            "edit",
            "route-SUFN7H7Z4OLWAQ5KUU522Q3BPA",
            "--router",
            "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let seen = requests(&seen);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].0, "PUT");
    assert_eq!(seen[1].2["routerHostID"], "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI");
}

#[test]
fn route_edit_that_changes_nothing_only_reads() {
    let (url, seen) = serve(ROUTE);
    let out = dn(
        &url,
        &[
            "route",
            "edit",
            "route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
            "--clear-cidrs",
            "--add-not-installed",
            "10.9.0.0/16",
            "--add-cidr",
            "192.168.14.0/26",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(requests(&seen).len(), 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing changed"));
}

#[test]
fn route_edit_refuses_to_write_over_unreadable_route_fields() {
    for (fixture, want) in [
        (ROUTE_BAD_LOCAL_CIDR, "localCIDR"),
        (ROUTE_BAD_CIDR_VALUE, "routableCIDRs"),
    ] {
        let (url, seen) = serve(fixture);
        let out = dn(
            &url,
            &[
                "route",
                "edit",
                "route-YD7TPBTG7LCK3B7WUHZV3MP4VA",
                "--description",
                "updated",
            ],
        );
        assert!(!out.status.success(), "{want}: {out:?}");
        assert_eq!(requests(&seen).len(), 1, "{want}: read only, no PUT");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(want),
            "{want}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
