//! Route commands: `route list`, `route get`, `route create`, `route edit`,
//! and `route delete`. Each route is a router host plus the IPv4 ranges it
//! forwards for.

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;

use anyhow::{anyhow, bail};
use serde_json::{Map, Value, json};

use super::firewall::{
    checked_firewall_rules, compare_firewall_rules, firewall_rule_row, is_allow_everything_rule,
    print_rule_holder, rule_role_names,
};
use super::firewall_edit::{check_description, warn_unmatched};
use super::rules::{RuleEdits, apply_rule_edits, parse_route_rule_spec};
use crate::api::Client;
use crate::cli::{PageArgs, RouteCreateArgs, RouteDeleteArgs, RouteEditArgs, RouteGetArgs};
use crate::commands::delete::{DeleteTarget, Described, confirm_and_delete};
use crate::ids::validate_id;
use crate::output::{
    OutputMode, count_field, data_object, print_list, sanitize_for_display, str_field,
};

const MAX_ROUTE_NAME_CHARS: usize = 50;

/// Validate an IPv4 CIDR: a canonical dotted-quad address and a 0–32 prefix.
pub(crate) fn validate_ipv4_cidr(flag: &str, cidr: &str) -> anyhow::Result<()> {
    let cidr = cidr.trim();
    let shown = sanitize_for_display(cidr);
    let (addr, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("{flag}: {shown:?} is not an IPv4 CIDR"))?;
    if addr.parse::<Ipv4Addr>().is_err() {
        bail!("{flag}: {shown:?} is not a valid IPv4 address");
    }
    let valid_prefix = !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && !(prefix.len() > 1 && prefix.starts_with('0'))
        && prefix.parse::<u8>().is_ok_and(|p| p <= 32);
    if !valid_prefix {
        bail!("{flag}: {shown:?} has a prefix out of range");
    }
    Ok(())
}

/// Validate the CIDR flags, rejecting duplicates and invalid CIDRs.
fn check_cidr_flags(args: &[String], flag: &str) -> anyhow::Result<()> {
    let mut seen = BTreeSet::new();
    for c in args {
        let c = c.trim();
        validate_ipv4_cidr(flag, c)?;
        if !seen.insert(c.to_string()) {
            bail!("{flag} {c:?} given twice");
        }
    }
    Ok(())
}

/// Validate an installed/not-installed pair of CIDR flags, rejecting duplicates
/// within either flag or overlap between them.
fn check_cidr_pair(
    installed: &[String],
    installed_flag: &str,
    not_installed: &[String],
    not_installed_flag: &str,
) -> anyhow::Result<()> {
    check_cidr_flags(installed, installed_flag)?;
    check_cidr_flags(not_installed, not_installed_flag)?;
    let installed_set: BTreeSet<&str> = installed.iter().map(|c| c.trim()).collect();
    for c in not_installed {
        let c = c.trim();
        if installed_set.contains(c) {
            bail!("CIDR {c:?} given in both {installed_flag} and {not_installed_flag}");
        }
    }
    Ok(())
}

/// The route's `firewallRules`, checked for every field including `localCIDR`.
/// A missing or malformed `localCIDR` would render or match as "every range",
/// so both `route get` and `route edit` fail on it instead.
fn checked_route_firewall_rules(data: &Value) -> anyhow::Result<&Vec<Value>> {
    let rules = checked_firewall_rules(data)?;
    for (i, rule) in rules.iter().enumerate() {
        if rule
            .get("localCIDR")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            bail!("unexpected response: firewall rule {i}: localCIDR missing or not a string");
        }
    }
    Ok(rules)
}

/// The route's current `routableCIDRs`, validated so a read-modify-write edit
/// never writes a guess over an unexpected shape.
fn current_routable_cidrs(data: &Value) -> anyhow::Result<Map<String, Value>> {
    let map = match data.get("routableCIDRs") {
        None | Some(Value::Null) => return Ok(Map::new()),
        Some(Value::Object(m)) => m,
        Some(_) => bail!("unexpected response: routableCIDRs is not an object"),
    };
    let mut out = Map::with_capacity(map.len());
    for (cidr, v) in map {
        validate_ipv4_cidr("routableCIDRs", cidr)?;
        let Some(obj) = v.as_object() else {
            bail!("unexpected response: routableCIDRs {cidr:?} is not an object");
        };
        if let Some(install) = obj.get("install")
            && !install.is_boolean()
        {
            bail!("unexpected response: routableCIDRs {cidr:?} install is not a bool");
        }
        out.insert(cidr.clone(), v.clone());
    }
    Ok(out)
}

/// Order-independent equality for `routableCIDRs` maps: `serde_json::Map` with
/// `preserve_order` compares entries by value regardless of key order, which is
/// what the API's JSON object semantics require.
fn maps_equal(a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
    a.len() == b.len() && a.iter().all(|(k, v)| b.get(k) == Some(v))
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
        || args.description.is_some()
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
    if name.is_empty() || name.chars().count() > MAX_ROUTE_NAME_CHARS {
        bail!("route name must be 1 to {MAX_ROUTE_NAME_CHARS} characters");
    }
    check_description(args.description.as_deref())?;
    validate_id("host", args.router.trim())?;
    check_cidr_pair(&args.cidr, "--cidr", &args.not_installed, "--not-installed")?;
    if args.cidr.is_empty() && args.not_installed.is_empty() {
        bail!("at least one --cidr or --not-installed is required");
    }
    for spec in &args.rules {
        parse_route_rule_spec(spec).map_err(|e| anyhow!("--rule {spec:?}: {e}"))?;
    }
    Ok(())
}

/// Preflight for `route edit`.
pub fn validate_route_edit_preflight(args: &RouteEditArgs) -> anyhow::Result<()> {
    validate_id("route", args.route_id.trim())?;
    if !has_route_edits(args) {
        bail!(
            "nothing to edit — pass --name, --description, --router, --add-cidr, --add-not-installed, \
             --remove-cidr, --clear-cidrs, --add-rule, --remove-rule, or --clear-rules"
        );
    }
    if let Some(name) = &args.name {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_ROUTE_NAME_CHARS {
            bail!("route name must be 1 to {MAX_ROUTE_NAME_CHARS} characters");
        }
    }
    check_description(args.description.as_deref())?;
    if let Some(router) = &args.router {
        validate_id("host", router.trim())?;
    }
    check_cidr_pair(
        &args.add_cidr,
        "--add-cidr",
        &args.add_not_installed,
        "--add-not-installed",
    )?;
    check_cidr_flags(&args.remove_cidr, "--remove-cidr")?;
    if args.clear_cidrs && !args.remove_cidr.is_empty() {
        bail!("--clear-cidrs cannot be combined with --remove-cidr");
    }
    if args.clear_cidrs && args.add_cidr.is_empty() && args.add_not_installed.is_empty() {
        bail!("--clear-cidrs requires at least one --add-cidr or --add-not-installed");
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
    let mut cidrs = Map::new();
    for c in &args.cidr {
        cidrs.insert(c.trim().to_string(), json!({ "install": true }));
    }
    for c in &args.not_installed {
        cidrs.insert(c.trim().to_string(), json!({ "install": false }));
    }
    if cidrs.is_empty() {
        bail!("at least one --cidr or --not-installed is required");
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
        "routableCIDRs": Value::Object(cidrs),
        "firewallRules": rules,
    });
    let res = client.create_route(&body)?;
    output.emit(&res, |res| {
        let data = data_object(res, "route")?;
        println!("Created route");
        print!(
            "{}",
            render_route(data, &rule_role_names(client, data), output)?
        );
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
    let stored_name = data
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("unexpected response: name missing or not a string"))?
        .to_string();
    let stored_description = data
        .get("description")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("unexpected response: description missing or not a string"))?
        .to_string();
    let stored_router = match data.get("routerHostID") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) => None,
        _ => bail!("unexpected response: routerHostID missing or not a string or null"),
    };
    let current_rules = checked_route_firewall_rules(data)?;

    let name = args
        .name
        .as_deref()
        .map_or_else(|| stored_name.clone(), |n| n.trim().to_string());
    let description = args
        .description
        .as_deref()
        .map_or_else(|| stored_description.clone(), |d| d.trim().to_string());
    let router = args
        .router
        .as_deref()
        .map_or_else(|| stored_router.clone(), |r| Some(r.trim().to_string()));

    let mut entries = if args.clear_cidrs {
        Map::new()
    } else {
        current_entries.clone()
    };
    for gone in args.remove_cidr.iter().map(|c| c.trim()) {
        if entries.shift_remove(gone).is_none()
            && matches!(output, OutputMode::Human | OutputMode::Plain)
        {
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
        match entries.get_mut(&cidr).and_then(Value::as_object_mut) {
            Some(existing) => {
                // Omitted `install` means `true`; only rewrite when the effective
                // flag changes so a no-op re-add doesn't trigger a PUT.
                let current_install = existing
                    .get("install")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if current_install != install {
                    existing.insert("install".into(), json!(install));
                }
            }
            None => {
                entries.insert(cidr, json!({ "install": install }));
            }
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
        && maps_equal(&entries, &current_entries)
        && rules == *current_rules;
    let body = json!({
        "name": name,
        "description": description,
        "routerHostID": router,
        "routableCIDRs": Value::Object(entries),
        "firewallRules": rules,
    });

    let updated = match (unchanged, output) {
        (true, OutputMode::Human | OutputMode::Plain) => {
            eprintln!("nothing changed — skipping update");
            return Ok(());
        }
        (true, OutputMode::Json) => res,
        (false, _) => client.update_route(id, &body)?,
    };
    output.emit(&updated, |updated| {
        let data = data_object(updated, "route")?;
        println!("Updated route");
        print!(
            "{}",
            render_route(data, &rule_role_names(client, data), output)?
        );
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
                detail: sanitize_for_display(&routable_cidrs(data).join(", ")),
            })
        },
        || client.delete_route(id),
    )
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
        |data, names| render_route(data, names, output),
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
fn render_route(
    data: &Value,
    role_names: &HashMap<String, String>,
    output: OutputMode,
) -> anyhow::Result<String> {
    let rules = checked_route_firewall_rules(data)?;

    let id = sanitize_for_display(str_field(data, "id"));
    let mut out = match sanitize_for_display(str_field(data, "name")) {
        name if name.trim().is_empty() => format!("{id}\n"),
        name => format!("{name} ({id})\n"),
    };
    out.push_str(&output.render_details(&[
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
    out.push_str(&output.render_table(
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
    use crate::cli::RouteRuleEditArgs;
    use crate::commands::rules::{parse_rule_spec, rules_match};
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

    fn edit_args(id: &str) -> RouteEditArgs {
        RouteEditArgs {
            route_id: id.to_string(),
            name: None,
            description: None,
            router: None,
            add_cidr: Vec::new(),
            add_not_installed: Vec::new(),
            remove_cidr: Vec::new(),
            clear_cidrs: false,
            rules: RouteRuleEditArgs::default(),
        }
    }

    #[test]
    fn validate_ipv4_cidr_requires_canonical_ipv4_and_prefix() {
        for ok in ["0.0.0.0/0", "10.0.0.0/8", "192.168.14.56/32"] {
            assert!(validate_ipv4_cidr("--cidr", ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "10.0.0.0",
            "999.0.0.0/8",
            "+10.0.0.0/8",
            "01.0.0.0/8",
            "10.0.0.0/33",
            "10.0.0.0/+8",
            "10.0.0.0/08",
            "10.0.0.0/",
            "fd00::/64",
        ] {
            assert!(validate_ipv4_cidr("--cidr", bad).is_err(), "{bad:?}");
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
                .contains("not a valid IPv4 address")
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
        // Role/tag rule parser must continue rejecting `local=`.
        assert!(
            parse_rule_spec("tcp/22,local=10.0.0.0/8")
                .unwrap_err()
                .to_string()
                .contains("unknown rule field")
        );
        let rule = parse_route_rule_spec("tcp/22,local=192.168.14.0/26,desc=ssh").unwrap();
        assert_eq!(rule["localCIDR"], "192.168.14.0/26");
        assert_eq!(rule["description"], "ssh");
    }

    #[test]
    fn create_preflight_checks_name_host_and_cidrs() {
        let host = "host-ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        assert!(
            validate_route_create_preflight(&create_args("", host, &["10.0.0.0/8"], &[], &[]))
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
        assert!(validate_route_create_preflight(&create_args("ok", host, &[], &[], &[])).is_err());
        assert!(
            validate_route_create_preflight(&create_args("ok", host, &["10.0.0.0/33"], &[], &[]))
                .is_err()
        );
        assert!(
            validate_route_create_preflight(&create_args(
                "ok",
                host,
                &["10.0.0.0/8"],
                &["10.0.0.0/8"],
                &[]
            ))
            .is_err()
        );
        assert!(
            validate_route_create_preflight(&create_args(
                "ok",
                host,
                &["10.0.0.0/8"],
                &[],
                &["tcp/22"]
            ))
            .is_err()
        );
        assert!(
            validate_route_create_preflight(&create_args("ok", host, &[], &["10.0.0.0/8"], &[]))
                .is_ok()
        );
        assert!(
            validate_route_create_preflight(&create_args(
                "ok",
                host,
                &["10.0.0.0/8"],
                &[],
                &["tcp/22,local=0.0.0.0/0"]
            ))
            .is_ok()
        );
    }

    #[test]
    fn edit_preflight_checks_clear_cidrs_and_overlaps() {
        let id = "route-WWEWSRIBWD77UALE2F3BIOXCFM";
        // No edits at all fails.
        assert!(validate_route_edit_preflight(&edit_args(id)).is_err());

        // `--clear-cidrs` alone leaves an empty route, so preflight rejects it.
        let mut clear_only = edit_args(id);
        clear_only.clear_cidrs = true;
        assert!(
            validate_route_edit_preflight(&clear_only)
                .unwrap_err()
                .to_string()
                .contains("--clear-cidrs requires at least one")
        );

        // `--clear-cidrs` with `--add-cidr` or `--add-not-installed` is valid.
        let mut replace = edit_args(id);
        replace.clear_cidrs = true;
        replace.add_cidr = vec!["10.0.0.0/8".into()];
        assert!(validate_route_edit_preflight(&replace).is_ok());

        // Overlap between `--add-cidr` and `--add-not-installed` fails.
        let mut overlap = edit_args(id);
        overlap.add_cidr = vec!["10.0.0.0/8".into()];
        overlap.add_not_installed = vec!["10.0.0.0/8".into()];
        assert!(
            validate_route_edit_preflight(&overlap)
                .unwrap_err()
                .to_string()
                .contains("given in both --add-cidr and --add-not-installed")
        );
    }

    #[test]
    fn current_routable_cidrs_rejects_bad_shapes() {
        assert!(current_routable_cidrs(&json!({"routableCIDRs": "nope"})).is_err());
        assert!(
            current_routable_cidrs(&json!({"routableCIDRs": {"bad": {"install": true}}})).is_err()
        );
        assert!(current_routable_cidrs(&json!({"routableCIDRs": {"10.0.0.0/8": false}})).is_err());
        assert!(
            current_routable_cidrs(&json!({"routableCIDRs": {"10.0.0.0/8": {"install": "yes"}}}))
                .is_err()
        );
        let parsed = current_routable_cidrs(&json!({
            "routableCIDRs": {
                "10.0.0.0/8": {"install": false},
                "192.168.0.0/16": {}
            }
        }))
        .unwrap();
        assert_eq!(parsed["10.0.0.0/8"], json!({"install": false}));
        assert_eq!(parsed["192.168.0.0/16"], json!({}));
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
        let shown = render_route(&data, &names, OutputMode::Plain).unwrap();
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
        let shown = render_route(&data, &HashMap::new(), OutputMode::Plain).unwrap();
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
        assert!(
            render_route(
                &rule(json!("10.0.0.0/8")),
                &HashMap::new(),
                OutputMode::Plain
            )
            .is_ok()
        );
        for bad in [
            json!({"id": "route-WWEWSRIBWD77UALE2F3BIOXCFM", "firewallRules": [{"protocol": "FOO"}]}),
            rule(json!(null)),
            rule(json!("")),
            rule(json!(7)),
        ] {
            let err = render_route(&bad, &HashMap::new(), OutputMode::Plain)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unexpected response: firewall rule 0"),
                "{err}"
            );
        }
    }
}
