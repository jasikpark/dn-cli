//! `route list` and `route get`: the routes hosts can subscribe to through
//! their tags, each a router host plus the IPv4 ranges it forwards for.

use std::collections::HashMap;

use anyhow::{anyhow, bail};
use serde_json::{Value, json};

use super::firewall::{
    checked_firewall_rules, compare_firewall_rules, firewall_rule_row, is_allow_everything_rule,
    print_rule_holder, rule_role_names,
};
use super::hosts::parse_tag;
use super::rules::{RuleEdits, apply_rule_edits, parse_ports};
use crate::api::Client;
use crate::cli::{PageArgs, RouteCreateArgs, RouteDeleteArgs, RouteEditArgs, RouteGetArgs};
use crate::commands::delete::{DeleteTarget, Described, confirm_and_delete};
use crate::ids::validate_id;
use crate::output::{
    OutputMode, count_field, data_object, print_list, render_details, render_table,
    sanitize_for_display, str_field,
};

const MAX_ROUTABLE_CIDRS: usize = 20;

/// The grammar for `--rule` on `route create` / `route edit`: same as the
/// role rule spec, plus `local=` — the IPv4 CIDR the rule applies to.
pub const ROUTE_RULE_SPEC_HELP: &str = "\
A route firewall rule: PROTO[/PORTS][,local=CIDR][,from=ROLE_ID][,tag=KEY:VALUE]...[,desc=TEXT]

PROTO is any, tcp, udp or icmp. PORTS is one port (22) or a range (8000-9000); \
leave it off to allow every port (icmp takes none). local= is the IPv4 CIDR \
the rule applies to; it is required (use 0.0.0.0/0 to apply to all). from= allows \
only hosts with that role; tag= (repeatable) only hosts carrying every tag \
given; leave both off to allow all hosts. desc= must come last and may \
contain commas. A tag whose value contains a comma can't be written in a spec.

Examples:
  tcp/22,local=192.168.14.0/26
  udp/53,local=0.0.0.0/0,from=role-B2RPGZ2TEPSZO5EGJJAX5LNN7M,desc=dns";

/// Validate an IPv4 CIDR: four dotted octets and a 0–32 prefix.
fn validate_ipv4_cidr(flag: &str, cidr: &str) -> anyhow::Result<()> {
    let cidr = cidr.trim();
    let (addr, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("{flag}: {cidr:?} is not an IPv4 CIDR"))?;
    let octets: Vec<&str> = addr.split('.').collect();
    if octets.len() != 4 {
        anyhow::bail!("{flag}: {cidr:?} is not an IPv4 CIDR");
    }
    for o in &octets {
        let n: u32 = o
            .parse()
            .ok()
            .filter(|n| *n <= 255)
            .ok_or_else(|| anyhow!("{flag}: {cidr:?} has an octet out of range"))?;
        let _ = n;
    }
    let p: u32 = prefix
        .parse()
        .ok()
        .filter(|p| *p <= 32)
        .ok_or_else(|| anyhow!("{flag}: {cidr:?} has a prefix out of range"))?;
    let _ = p;
    Ok(())
}

/// Parse one route rule spec into the API's `FirewallRuleWithCIDR` object,
/// with every field present. `local=` is required — a rule this code can't
/// read would otherwise render as applying to every range.
fn parse_route_rule_spec(spec: &str) -> anyhow::Result<Value> {
    let spec = spec.trim();
    if spec.is_empty() {
        bail!("rule must not be empty");
    }
    let (head, mut rest) = match spec.split_once(',') {
        Some((head, rest)) => (head.trim(), rest.trim_start()),
        None => (spec, ""),
    };
    let (proto, ports) = match head.split_once('/') {
        Some((proto, ports)) => (proto.trim(), Some(ports.trim())),
        None => (head, None),
    };
    let protocol = match proto.to_ascii_uppercase().as_str() {
        p @ ("ANY" | "TCP" | "UDP" | "ICMP") => p.to_string(),
        _ => bail!("protocol {proto:?} is not any, tcp, udp or icmp"),
    };
    let port_range = match ports {
        None => Value::Null,
        Some("") => bail!("ports after / must not be empty"),
        Some(ports) => parse_ports(ports)?,
    };
    if protocol == "ICMP" && !port_range.is_null() {
        bail!("an icmp rule takes no ports");
    }

    let mut local_cidr: Option<String> = None;
    let mut role = Value::Null;
    let mut tags: Vec<String> = Vec::new();
    let mut description = String::new();
    let mut seen: Vec<String> = Vec::new();
    while !rest.is_empty() {
        let (key, after) = rest
            .split_once('=')
            .ok_or_else(|| anyhow!("expected local=, from=, tag= or desc=, got {rest:?}"))?;
        let key = key.trim();
        if key != "tag" && seen.iter().any(|s| s == key) {
            bail!("{key}= given twice");
        }
        let (value, next) = if key == "desc" {
            (after.trim(), "")
        } else {
            match after.split_once(',') {
                Some((value, next)) => (value.trim(), next.trim_start()),
                None => (after.trim(), ""),
            }
        };
        if value.is_empty() {
            bail!("{key}= must not be empty");
        }
        match key {
            "local" => {
                validate_ipv4_cidr("local=", value)?;
                local_cidr = Some(value.to_string());
            }
            "from" => {
                validate_id("role", value).map_err(|e| anyhow!("from=: {e}"))?;
                role = json!(value);
            }
            "tag" => {
                parse_tag(value).map_err(|e| anyhow!("tag=: {e}"))?;
                if !tags.iter().any(|t| t == value) {
                    tags.push(value.to_string());
                }
            }
            "desc" => {
                if value.chars().count() > 255 {
                    bail!("desc= must be at most 255 characters");
                }
                description = value.to_string();
            }
            other => bail!("unknown rule field {other:?}; expected local=, from=, tag= or desc="),
        }
        seen.push(key.to_string());
        rest = next;
    }

    let local_cidr = local_cidr.ok_or_else(|| anyhow!("local= must not be omitted"))?;

    Ok(json!({
        "protocol": protocol,
        "portRange": port_range,
        "localCIDR": local_cidr,
        "allowedRoleID": role,
        "allowedTags": if tags.is_empty() { Value::Null } else { json!(tags) },
        "description": description,
    }))
}

/// Validate the CIDR flags, rejecting duplicates and invalid CIDRs.
fn check_cidr_flags(args: &[String], flag: &str) -> anyhow::Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for c in args {
        let c = c.trim();
        validate_ipv4_cidr(flag, c)?;
        if !seen.insert(c.to_string()) {
            bail!("{flag} {c:?} given twice");
        }
    }
    Ok(())
}

/// The route's current `routableCIDRs`, checked field by field the way the
/// rule table checks rules before rendering.
fn current_routable_cidrs(data: &Value) -> anyhow::Result<Vec<(String, bool)>> {
    let map = match data.get("routableCIDRs") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Object(m)) => m,
        Some(_) => bail!("unexpected response: routableCIDRs is not an object"),
    };
    if map.len() > MAX_ROUTABLE_CIDRS {
        bail!(
            "unexpected response: routableCIDRs has {} entries (max {MAX_ROUTABLE_CIDRS})",
            map.len()
        );
    }
    map.iter()
        .map(|(cidr, v)| {
            validate_ipv4_cidr("routableCIDRs", cidr)?;
            let install = match v.get("install") {
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    bail!("unexpected response: routableCIDRs {cidr:?} install is not a bool")
                }
                None => true,
            };
            Ok((cidr.to_string(), install))
        })
        .collect()
}

fn routable_cidrs_object(entries: &[(String, bool)]) -> Value {
    let mut map = serde_json::Map::new();
    for (cidr, install) in entries {
        map.insert(cidr.clone(), json!({ "install": install }));
    }
    Value::Object(map)
}

fn route_rule_edits(args: &RouteEditArgs) -> anyhow::Result<RuleEdits> {
    Ok(RuleEdits {
        clear: args.rules.clear_rules,
        remove: args
            .rules
            .remove_rule
            .iter()
            .map(|s| parse_route_rule_spec(s).map_err(|e| anyhow!("--remove-rule {s:?}: {e}")))
            .collect::<anyhow::Result<Vec<_>>>()?,
        add: args
            .rules
            .add_rule
            .iter()
            .map(|s| parse_route_rule_spec(s).map_err(|e| anyhow!("--add-rule {s:?}: {e}")))
            .collect::<anyhow::Result<Vec<_>>>()?,
    })
}

fn has_route_edits(args: &RouteEditArgs) -> bool {
    args.name.is_some()
        || args.router.is_some()
        || args.clear_cidrs
        || !args.add_cidr.is_empty()
        || !args.add_not_installed.is_empty()
        || !args.remove_cidr.is_empty()
        || args.rules.clear_rules
        || !args.rules.add_rule.is_empty()
        || !args.rules.remove_rule.is_empty()
}

/// Preflight for `route create`: the body is parsed here so a typo fails
/// before credentials are resolved.
pub fn validate_route_create_preflight(args: &RouteCreateArgs) -> anyhow::Result<()> {
    let name = args.name.trim();
    if name.is_empty() || name.chars().count() > 50 {
        bail!("route name must be 1 to 50 characters");
    }
    crate::commands::firewall_edit::check_description(args.description.as_deref())?;
    validate_id("host", args.router.trim())?;
    check_cidr_flags(&args.cidr, "--cidr")?;
    check_cidr_flags(&args.not_installed, "--not-installed")?;
    let mut all: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for c in args.cidr.iter().chain(args.not_installed.iter()) {
        let c = c.trim();
        if !all.insert(c.to_string()) {
            bail!("CIDR {c:?} given in both --cidr and --not-installed");
        }
    }
    for spec in &args.rules {
        parse_route_rule_spec(spec).map_err(|e| anyhow!("--rule {spec:?}: {e}"))?;
    }
    Ok(())
}

/// Preflight for `route edit`.
pub fn validate_route_edit_preflight(args: &RouteEditArgs) -> anyhow::Result<()> {
    validate_id("route", args.route_id.trim())?;
    if args.description.is_none() && !has_route_edits(args) {
        bail!(
            "nothing to edit — pass --name, --description, --router, --add-cidr, --add-not-installed, \
             --remove-cidr, --clear-cidrs, --add-rule, --remove-rule, or --clear-rules"
        );
    }
    if let Some(name) = &args.name {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 50 {
            bail!("route name must be 1 to 50 characters");
        }
    }
    crate::commands::firewall_edit::check_description(args.description.as_deref())?;
    if let Some(router) = &args.router {
        validate_id("host", router.trim())?;
    }
    check_cidr_flags(&args.add_cidr, "--add-cidr")?;
    check_cidr_flags(&args.add_not_installed, "--add-not-installed")?;
    check_cidr_flags(&args.remove_cidr, "--remove-cidr")?;
    if args.clear_cidrs
        && (!args.add_cidr.is_empty()
            || !args.add_not_installed.is_empty()
            || !args.remove_cidr.is_empty())
    {
        bail!(
            "--clear-cidrs cannot be combined with --add-cidr, --add-not-installed or --remove-cidr"
        );
    }
    route_rule_edits(args)?;
    Ok(())
}

/// Preflight for `route delete`.
pub fn validate_route_delete_preflight(args: &RouteDeleteArgs) -> anyhow::Result<()> {
    validate_id("route", args.route_id.trim())?;
    Ok(())
}

pub fn routes_create(
    client: &Client,
    args: &RouteCreateArgs,
    output: OutputMode,
) -> anyhow::Result<()> {
    let mut entries: Vec<(String, bool)> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for c in &args.cidr {
        let c = c.trim();
        if seen.insert(c.to_string()) {
            entries.push((c.to_string(), true));
        }
    }
    for c in &args.not_installed {
        let c = c.trim();
        if seen.insert(c.to_string()) {
            entries.push((c.to_string(), false));
        }
    }
    if entries.is_empty() {
        bail!("at least one --cidr is required");
    }
    let rules: Vec<Value> = args
        .rules
        .iter()
        .map(|s| parse_route_rule_spec(s).map_err(|e| anyhow!("--rule {s:?}: {e}")))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let body = json!({
        "name": args.name.trim(),
        "description": args.description.as_deref().unwrap_or("").trim(),
        "routerHostID": args.router.trim(),
        "routableCIDRs": routable_cidrs_object(&entries),
        "firewallRules": rules,
    });
    let res = client.create_route(&body)?;
    output.emit(&res, |res| {
        let data = data_object(res, "route")?;
        println!("Created route");
        print!("{}", render_route(data, &rule_role_names(client, data))?);
        Ok(())
    })
}

pub fn routes_edit(
    client: &Client,
    args: &RouteEditArgs,
    output: OutputMode,
) -> anyhow::Result<()> {
    let id = args.route_id.trim();
    validate_id("route", id)?;
    let res = client.get_route(id)?;
    let data = data_object(&res, "route")?;

    let current_entries = current_routable_cidrs(data)?;
    let stored_name = str_field(data, "name").to_string();
    let stored_description = data
        .get("description")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("unexpected response: description missing or not a string"))?
        .to_string();
    let stored_router = data
        .get("routerHostID")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("unexpected response: routerHostID missing or not a string"))?
        .to_string();
    let current_rules = checked_firewall_rules(data)?;

    let name = args
        .name
        .as_deref()
        .map_or(stored_name.clone(), |n| n.trim().to_string());
    let description = args
        .description
        .as_deref()
        .map_or_else(|| stored_description.clone(), |d| d.trim().to_string());
    let router = args
        .router
        .as_deref()
        .map_or_else(|| stored_router.clone(), |r| r.trim().to_string());

    let mut entries = if args.clear_cidrs {
        Vec::new()
    } else {
        current_entries.clone()
    };
    for gone in trimmed(&args.remove_cidr) {
        let before = entries.len();
        entries.retain(|(c, _)| c != gone);
        if entries.len() == before && output == OutputMode::Human {
            eprintln!("warning: the route does not carry CIDR \"{gone}\"");
        }
    }
    for (cidr, install) in args
        .add_cidr
        .iter()
        .map(|c| (c.trim().to_string(), true))
        .chain(
            args.add_not_installed
                .iter()
                .map(|c| (c.trim().to_string(), false)),
        )
    {
        if !entries.iter().any(|(c, _)| c == &cidr) {
            entries.push((cidr, install));
        }
    }
    if entries.is_empty() {
        bail!("a route must carry at least one routable CIDR");
    }

    let (rules, unmatched) = apply_rule_edits(current_rules, &route_rule_edits(args)?);
    warn_unmatched(output, "--remove-rule", &args.rules.remove_rule, &unmatched);

    let unchanged = name == stored_name
        && description == stored_description
        && router == stored_router
        && entries == current_entries
        && rules == *current_rules;
    let body = json!({
        "name": name,
        "description": description,
        "routerHostID": router,
        "routableCIDRs": routable_cidrs_object(&entries),
        "firewallRules": rules,
    });

    let updated = match (unchanged, output) {
        (true, OutputMode::Human) => {
            eprintln!("nothing changed — skipping update");
            return Ok(());
        }
        (true, OutputMode::Json) => res,
        (false, _) => client.update_route(id, &body)?,
    };
    output.emit(&updated, |updated| {
        let data = data_object(updated, "route")?;
        println!("Updated route");
        print!("{}", render_route(data, &rule_role_names(client, data))?);
        Ok(())
    })
}

pub fn routes_delete(
    client: &Client,
    args: &RouteDeleteArgs,
    output: OutputMode,
) -> anyhow::Result<()> {
    let id = args.route_id.trim();
    validate_id("route", id)?;
    let target = DeleteTarget {
        kind: "route",
        id,
        json_key: "id",
        read_scope: "routes:read",
        named: true,
    };
    confirm_and_delete(
        &target,
        args.yes,
        output,
        || {
            let data = &client.get_route(id)?["data"];
            Ok(Described {
                name: sanitize_for_display(str_field(data, "name")),
                detail: routable_cidrs(data).join(", "),
            })
        },
        || client.delete_route(id),
    )
}

/// Say which `--remove-rule` specs matched nothing, in human mode only.
fn warn_unmatched(output: OutputMode, flag: &str, specs: &[String], unmatched: &[usize]) {
    if output == OutputMode::Human {
        for i in unmatched {
            eprintln!(
                "warning: no rule matched {flag} \"{}\"",
                sanitize_for_display(&specs[*i])
            );
        }
    }
}

fn trimmed(values: &[String]) -> Vec<&str> {
    values.iter().map(|v| v.trim()).collect()
}

pub fn routes_list(client: &Client, page: &PageArgs, output: OutputMode) -> anyhow::Result<()> {
    let headers = ["ID", "NAME", "ROUTER HOST", "CIDRS", "RULES", "DESCRIPTION"];
    print_list(
        &client.list_routes(page)?,
        output,
        "No routes found.",
        &headers,
        |rows| {
            rows.iter()
                .map(|row| {
                    vec![
                        str_field(row, "id").to_string(),
                        str_field(row, "name").to_string(),
                        str_field(row, "routerHostID").to_string(),
                        routable_cidrs(row).join(", "),
                        count_field(row, "firewallRulesCount"),
                        str_field(row, "description").to_string(),
                    ]
                })
                .collect()
        },
    )
}

pub fn routes_get(client: &Client, args: &RouteGetArgs, output: OutputMode) -> anyhow::Result<()> {
    let id = args.route_id.trim();
    validate_id("route", id)?;
    print_rule_holder(
        client,
        &client.get_route(id)?,
        output,
        "route",
        render_route,
    )
}

/// The route's `routableCIDRs` keys, each marked when hosts don't install
/// it (`install: false` means the range is only reachable, not routed on
/// the subscribing host). Keys come back in API order.
fn routable_cidrs(data: &Value) -> Vec<String> {
    data.get("routableCIDRs")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(
            |(cidr, v)| match v.get("install").and_then(Value::as_bool) {
                Some(false) => format!("{cidr} (not installed)"),
                _ => cidr.to_string(),
            },
        )
        .collect()
}

/// Render a route: its name, router host, routable ranges, then the inbound
/// rules its router accepts on each local range, laid out like a role's
/// rules with a LOCAL CIDR column in front. The same strictness applies:
/// a rule this code can't read is an error, not a wider rule.
fn render_route(data: &Value, role_names: &HashMap<String, String>) -> anyhow::Result<String> {
    let rules = checked_firewall_rules(data)?;
    // The shared check covers the rule's source and ports; a route rule
    // also has a destination, which a blank cell would misreport as "all".
    for (i, rule) in rules.iter().enumerate() {
        if rule
            .get("localCIDR")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            anyhow::bail!(
                "unexpected response: firewall rule {i}: localCIDR missing or not a string"
            );
        }
    }

    let id = sanitize_for_display(str_field(data, "id"));
    let mut out = match sanitize_for_display(str_field(data, "name")) {
        name if name.trim().is_empty() => format!("{id}\n"),
        name => format!("{name} ({id})\n"),
    };
    out.push_str(&render_details(&[
        ("Description", str_field(data, "description").to_string()),
        ("ID", id),
        (
            "Router host",
            match data.get("routerHostID").and_then(Value::as_str) {
                Some(host) => host.to_string(),
                None => "none".to_string(),
            },
        ),
        ("Routable CIDRs", routable_cidrs(data).join(", ")),
        ("Created", str_field(data, "createdAt").to_string()),
    ]));

    if rules.is_empty() {
        out.push_str(
            "\nNo firewall rules: the router host accepts no inbound traffic for these ranges.\n",
        );
        return Ok(out);
    }
    if rules.iter().any(is_allow_everything_rule) {
        out.push_str(
            "\nWarning: a rule allows all hosts on any protocol and port into its local CIDR.\n",
        );
    }
    let mut sorted: Vec<&Value> = rules.iter().collect();
    sorted.sort_by(|a, b| {
        let cidr = |r: &Value| r["localCIDR"].as_str().unwrap_or_default().to_string();
        cidr(a)
            .cmp(&cidr(b))
            .then_with(|| compare_firewall_rules(a, b))
    });
    let rows: Vec<Vec<String>> = sorted
        .into_iter()
        .map(|rule| {
            let mut row = vec![str_field(rule, "localCIDR").to_string()];
            row.extend(firewall_rule_row(rule, role_names));
            row
        })
        .collect();
    out.push('\n');
    out.push_str(&render_table(
        &[
            "LOCAL CIDR",
            "ALLOWED HOSTS",
            "PROTOCOL",
            "PORTS",
            "DESCRIPTION",
        ],
        &rows,
    ));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::rules::rules_match;
    use serde_json::json;

    fn create_args(
        name: &str,
        router: &str,
        cidrs: &[&str],
        not_installed: &[&str],
        rules: &[&str],
    ) -> RouteCreateArgs {
        RouteCreateArgs {
            name: name.to_string(),
            description: None,
            router: router.to_string(),
            cidr: cidrs.iter().map(|s| s.to_string()).collect(),
            not_installed: not_installed.iter().map(|s| s.to_string()).collect(),
            rules: rules.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn route_rule_spec_requires_local_and_validates_cidr() {
        assert!(
            parse_route_rule_spec("tcp/22")
                .unwrap_err()
                .to_string()
                .contains("local= must not be omitted")
        );
        assert!(
            parse_route_rule_spec("tcp/22,local=999.0.0.0/8")
                .unwrap_err()
                .to_string()
                .contains("octet out of range")
        );
        assert!(
            parse_route_rule_spec("tcp/22,local=10.0.0.0/33")
                .unwrap_err()
                .to_string()
                .contains("prefix out of range")
        );
        assert!(
            parse_route_rule_spec("icmp/8,local=10.0.0.0/8")
                .unwrap_err()
                .to_string()
                .contains("takes no ports")
        );
        let rule = parse_route_rule_spec("tcp/22,local=192.168.14.0/26,desc=ssh").unwrap();
        assert_eq!(rule["localCIDR"], "192.168.14.0/26");
        assert_eq!(rule["description"], "ssh");
    }

    #[test]
    fn create_preflight_checks_name_host_and_cidrs() {
        assert!(
            validate_route_create_preflight(&create_args(
                "",
                "host-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                &["10.0.0.0/8"],
                &[],
                &[]
            ))
            .is_err()
        );
        assert!(
            validate_route_create_preflight(&create_args(
                "ok",
                "host-bad/id",
                &["10.0.0.0/8"],
                &[],
                &[]
            ))
            .is_err()
        );
        assert!(
            validate_route_create_preflight(&create_args(
                "ok",
                "host-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                &["10.0.0.0/33"],
                &[],
                &[]
            ))
            .is_err()
        );
        assert!(
            validate_route_create_preflight(&create_args(
                "ok",
                "host-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                &["10.0.0.0/8"],
                &["10.0.0.0/8"],
                &[]
            ))
            .is_err()
        );
        assert!(
            validate_route_create_preflight(&create_args(
                "ok",
                "host-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                &["10.0.0.0/8"],
                &[],
                &["tcp/22"]
            ))
            .is_err()
        );
        assert!(
            validate_route_create_preflight(&create_args(
                "ok",
                "host-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                &["10.0.0.0/8"],
                &[],
                &["tcp/22,local=0.0.0.0/0"]
            ))
            .is_ok()
        );
    }

    #[test]
    fn current_routable_cidrs_rejects_bad_shapes() {
        assert!(current_routable_cidrs(&json!({"routableCIDRs": "nope"})).is_err());
        assert!(
            current_routable_cidrs(&json!({"routableCIDRs": {"bad": {"install": true}}})).is_err()
        );
        assert!(
            current_routable_cidrs(&json!({"routableCIDRs": {"10.0.0.0/8": {"install": "yes"}}}))
                .is_err()
        );
        assert_eq!(
            current_routable_cidrs(
                &json!({"routableCIDRs": {"10.0.0.0/8": {"install": false}, "192.168.0.0/16": {}}})
            )
            .unwrap(),
            [
                ("10.0.0.0/8".to_string(), false),
                ("192.168.0.0/16".to_string(), true)
            ]
        );
    }

    #[test]
    fn rules_match_compares_local_cidr() {
        let a = json!({"protocol":"TCP","portRange":{"from":22,"to":22},"localCIDR":"10.0.0.0/8","allowedRoleID":null,"allowedTags":null,"description":"a"});
        let b = json!({"protocol":"TCP","portRange":{"from":22,"to":22},"localCIDR":"10.0.0.0/8","allowedRoleID":null,"allowedTags":null,"description":"b"});
        let c = json!({"protocol":"TCP","portRange":{"from":22,"to":22},"localCIDR":"11.0.0.0/8","allowedRoleID":null,"allowedTags":null,"description":"a"});
        assert!(rules_match(&a, &b));
        assert!(!rules_match(&a, &c));
    }

    #[test]
    fn routable_cidrs_marks_ranges_hosts_do_not_install() {
        let data = json!({"routableCIDRs": {
            "192.168.14.0/26": {"install": true},
            "10.0.0.0/8": {"install": false},
            "172.16.0.0/12": {}
        }});
        assert_eq!(
            routable_cidrs(&data),
            [
                "192.168.14.0/26",
                "10.0.0.0/8 (not installed)",
                "172.16.0.0/12"
            ]
        );
        assert!(routable_cidrs(&json!({})).is_empty());
    }

    #[test]
    fn render_route_lists_ranges_then_rules_by_local_cidr() {
        let data = json!({"id": "route-WWEWSRIBWD77UALE2F3BIOXCFM", "name": "Office LAN", "description": "to the printers",
        "routerHostID": "host-ESTNM4GWPFZRIZVV3WT63CHS4E", "createdAt": "2024-03-15T13:59:09Z",
        "routableCIDRs": {"192.168.14.0/26": {"install": true}},
        "firewallRules": [
            {"localCIDR": "192.168.14.56/32", "protocol": "TCP", "portRange": {"from": 22, "to": 22},
             "allowedRoleID": "role-TBY4VAJYZPCHTUL7AEEJSBZA6I", "allowedTags": null, "description": "ssh to the printer"},
            {"localCIDR": "192.168.14.0/26", "protocol": "ICMP", "portRange": null,
             "allowedRoleID": null, "allowedTags": null, "description": "ping"}
        ]});
        let names = HashMap::from([(
            "role-TBY4VAJYZPCHTUL7AEEJSBZA6I".to_string(),
            "Admins".to_string(),
        )]);
        let shown = render_route(&data, &names).unwrap();
        assert!(
            shown.starts_with("Office LAN (route-WWEWSRIBWD77UALE2F3BIOXCFM)\n"),
            "{shown}"
        );
        assert!(
            shown.contains("Router host:     host-ESTNM4GWPFZRIZVV3WT63CHS4E\n"),
            "{shown}"
        );
        assert!(
            shown.contains("Routable CIDRs:  192.168.14.0/26\n"),
            "{shown}"
        );
        let ping = shown.find("192.168.14.0/26   All hosts").unwrap();
        let ssh = shown.find("192.168.14.56/32  \"Admins\" hosts").unwrap();
        assert!(ping < ssh, "{shown}");
    }

    #[test]
    fn render_route_without_a_router_or_rules_says_so() {
        let data = json!({"id": "route-WWEWSRIBWD77UALE2F3BIOXCFM", "name": "", "description": "", "routerHostID": null,
            "routableCIDRs": {}, "firewallRules": []});
        let shown = render_route(&data, &HashMap::new()).unwrap();
        assert!(
            shown.starts_with("route-WWEWSRIBWD77UALE2F3BIOXCFM\n"),
            "{shown}"
        );
        assert!(shown.contains("Router host:  none\n"), "{shown}");
        assert!(shown.contains("No firewall rules"), "{shown}");
    }

    #[test]
    fn render_route_refuses_a_rule_it_cannot_read() {
        let rule = |local: serde_json::Value| {
            let mut r = json!({"protocol": "TCP", "portRange": null, "allowedRoleID": null,
                               "allowedTags": null, "description": ""});
            if !local.is_null() {
                r["localCIDR"] = local;
            }
            json!({"id": "route-WWEWSRIBWD77UALE2F3BIOXCFM", "firewallRules": [r]})
        };
        assert!(render_route(&rule(json!("10.0.0.0/8")), &HashMap::new()).is_ok());
        for bad in [
            json!({"id": "route-WWEWSRIBWD77UALE2F3BIOXCFM", "firewallRules": [{"protocol": "FOO"}]}),
            rule(json!(null)),
            rule(json!("")),
            rule(json!(7)),
        ] {
            let err = render_route(&bad, &HashMap::new()).unwrap_err().to_string();
            assert!(
                err.contains("unexpected response: firewall rule 0"),
                "{err}"
            );
        }
    }
}
