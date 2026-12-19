//! `role create` / `role edit` / `role duplicate` and `tag create` /
//! `tag edit`.
//!
//! A role is edited by read-modify-write: `PUT /v1/roles/{id}` replaces
//! the whole role (a field left out is reset), so the current role is read
//! first and sent back with the changes applied. A tag has a partial
//! `PATCH /v1/tags/{tag}`, so only the fields that actually change are
//! sent, and config overrides are never touched. A role is duplicated by
//! reading it and posting its description and rules as a new role.

use anyhow::{Context, anyhow, bail};
use serde_json::{Map, Value, json};

use super::firewall::{checked_firewall_rules, render_role, render_tag, rule_role_names};
use super::hosts::parse_tag;
use super::rules::{
    RuleEdits, SELF_ROLE, allows_self, apply_rule_edits, parse_role_rule_spec, parse_rule_spec,
    resolve_self,
};
use crate::api::Client;
use crate::cli::{
    RoleCreateArgs, RoleDuplicateArgs, RoleEditArgs, RuleEditArgs, TagCreateArgs, TagEditArgs,
};
use crate::ids::validate_id;
use crate::output::{OutputMode, data_object, sanitize_for_display};

const MAX_DESCRIPTION_CHARS: usize = 255;
const MAX_ROLE_NAME_CHARS: usize = 50;

pub fn validate_role_create_preflight(args: &RoleCreateArgs) -> anyhow::Result<()> {
    check_role_name(&args.name)?;
    check_description(args.description.as_deref())?;
    parse_specs(Holder::Role, "--rule", &args.rules)?;
    Ok(())
}

pub fn validate_role_edit_preflight(args: &RoleEditArgs) -> anyhow::Result<()> {
    validate_id("role", args.role_id.trim())?;
    if args.description.is_none() && !has_rule_edits(&args.rules) {
        bail!("nothing to edit — pass --description, --add-rule, --remove-rule, or --clear-rules");
    }
    check_description(args.description.as_deref())?;
    rule_edits(Holder::Role, &args.rules)?;
    Ok(())
}

pub fn validate_role_duplicate_preflight(args: &RoleDuplicateArgs) -> anyhow::Result<()> {
    validate_id("role", args.role_id.trim())?;
    check_role_name(&args.name)?;
    check_description(args.description.as_deref())?;
    rule_edits(Holder::Role, &args.rules)?;
    Ok(())
}

fn check_role_name(name: &str) -> anyhow::Result<()> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_ROLE_NAME_CHARS {
        bail!("role name must be 1 to {MAX_ROLE_NAME_CHARS} characters");
    }
    Ok(())
}

pub fn validate_tag_create_preflight(args: &TagCreateArgs) -> anyhow::Result<()> {
    parse_tag(args.tag.trim())?;
    check_description(args.description.as_deref())?;
    parse_specs(Holder::Tag, "--rule", &args.rules)?;
    check_routes("--route", &args.routes)?;
    check_neighbour("--before", args.before.as_deref())?;
    check_neighbour("--after", args.after.as_deref())?;
    Ok(())
}

pub fn validate_tag_edit_preflight(args: &TagEditArgs) -> anyhow::Result<()> {
    parse_tag(args.tag.trim())?;
    if args.description.is_none()
        && !has_rule_edits(&args.rules)
        && !has_route_edits(args)
        && args.before.is_none()
        && args.after.is_none()
    {
        bail!(
            "nothing to edit — pass --description, --add-rule, --remove-rule, --clear-rules, \
             --add-route, --remove-route, --clear-routes, --before, or --after"
        );
    }
    check_description(args.description.as_deref())?;
    rule_edits(Holder::Tag, &args.rules)?;
    check_routes("--add-route", &args.add_route)?;
    check_routes("--remove-route", &args.remove_route)?;
    check_neighbour("--before", args.before.as_deref())?;
    check_neighbour("--after", args.after.as_deref())?;
    Ok(())
}

pub(crate) fn check_description(description: Option<&str>) -> anyhow::Result<()> {
    if let Some(d) = description
        && d.chars().count() > MAX_DESCRIPTION_CHARS
    {
        bail!("--description must be at most {MAX_DESCRIPTION_CHARS} characters");
    }
    Ok(())
}

fn check_routes(flag: &str, routes: &[String]) -> anyhow::Result<()> {
    for route in routes {
        validate_id("route", route.trim()).map_err(|e| anyhow!("{flag}: {e}"))?;
    }
    Ok(())
}

fn check_neighbour(flag: &str, tag: Option<&str>) -> anyhow::Result<()> {
    if let Some(tag) = tag {
        parse_tag(tag.trim()).map_err(|e| anyhow!("{flag}: {e}"))?;
    }
    Ok(())
}

/// Which rule grammar a command takes: a role's own rules may say
/// `from=self`, a tag's may not.
#[derive(Clone, Copy)]
enum Holder {
    Role,
    Tag,
}

fn parse_specs(holder: Holder, flag: &str, specs: &[String]) -> anyhow::Result<Vec<Value>> {
    let parse = match holder {
        Holder::Role => parse_role_rule_spec,
        Holder::Tag => parse_rule_spec,
    };
    specs
        .iter()
        .map(|spec| parse(spec).map_err(|e| anyhow!("{flag} {spec:?}: {e}")))
        .collect()
}

fn has_rule_edits(args: &RuleEditArgs) -> bool {
    args.clear_rules || !args.add_rule.is_empty() || !args.remove_rule.is_empty()
}

fn has_route_edits(args: &TagEditArgs) -> bool {
    args.clear_routes || !args.add_route.is_empty() || !args.remove_route.is_empty()
}

fn rule_edits(holder: Holder, args: &RuleEditArgs) -> anyhow::Result<RuleEdits> {
    Ok(RuleEdits {
        clear: args.clear_rules,
        remove: parse_specs(holder, "--remove-rule", &args.remove_rule)?,
        add: parse_specs(holder, "--add-rule", &args.add_rule)?,
    })
}

/// The current `firewallRules`, checked field by field the way the rule
/// table checks them before rendering. A write built on a rule this code
/// can't read (a tag list that isn't a list, a role id that isn't a
/// string) could drop a restriction the API holds, so it fails instead.
fn current_rules(data: &Value) -> anyhow::Result<&Vec<Value>> {
    checked_firewall_rules(data)
}

/// The current `description`, failing when it isn't a string: a role edit
/// writes it back, and a tag edit compares against it.
fn current_description(data: &Value) -> anyhow::Result<&str> {
    data.get("description")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("unexpected response: description missing or not a string"))
}

/// The current `routeSubscriptions` as ids, failing on anything that
/// isn't a list of strings rather than quietly dropping entries from the
/// list written back.
fn current_routes(data: &Value) -> anyhow::Result<Vec<String>> {
    let routes = match data.get("routeSubscriptions") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(routes)) => routes,
        Some(_) => bail!("unexpected response: routeSubscriptions is not a list"),
    };
    routes
        .iter()
        .map(|r| {
            r.as_str().map(str::to_string).ok_or_else(|| {
                anyhow!("unexpected response: routeSubscriptions has a non-string entry")
            })
        })
        .collect()
}

/// Say which `--remove-rule` specs matched nothing, in human or plain mode.
pub(crate) fn warn_unmatched(
    output: OutputMode,
    flag: &str,
    specs: &[String],
    unmatched: &[usize],
) {
    if matches!(output, OutputMode::Human | OutputMode::Plain) {
        for i in unmatched {
            eprintln!(
                "warning: no rule matched {flag} \"{}\"",
                sanitize_for_display(&specs[*i])
            );
        }
    }
}

pub fn roles_create(
    client: &Client,
    args: &RoleCreateArgs,
    output: OutputMode,
) -> anyhow::Result<()> {
    let res = create_role(
        client,
        args.name.trim(),
        args.description.as_deref().unwrap_or("").trim(),
        parse_specs(Holder::Role, "--rule", &args.rules)?,
    )?;
    output.emit(&res, |res| {
        let data = data_object(res, "role")?;
        println!("Created role");
        print!(
            "{}",
            render_role(data, &rule_role_names(client, data), output)?
        );
        Ok(())
    })
}

pub fn roles_edit(client: &Client, args: &RoleEditArgs, output: OutputMode) -> anyhow::Result<()> {
    let id = args.role_id.trim();
    let res = client.get_role(id)?;
    let data = data_object(&res, "role")?;
    let current = current_rules(data)?;

    let mut edits = rule_edits(Holder::Role, &args.rules)?;
    resolve_self(&mut edits.remove, id);
    resolve_self(&mut edits.add, id);
    let (rules, unmatched) = apply_rule_edits(current, &edits);
    warn_unmatched(output, "--remove-rule", &args.rules.remove_rule, &unmatched);
    let stored_description = current_description(data)?;
    let description = args
        .description
        .as_deref()
        .map_or(stored_description, str::trim);
    let unchanged = description == stored_description && rules == *current;
    let body = json!({ "description": description, "firewallRules": rules });

    // A no-op edit still echoes the role under `--json`, so a script sees
    // the same shape either way; a human just hears nothing happened.
    let updated = match (unchanged, output) {
        (true, OutputMode::Human | OutputMode::Plain) => {
            eprintln!("nothing changed — skipping update");
            return Ok(());
        }
        (true, OutputMode::Json) => res,
        (false, _) => client.update_role(id, &body)?,
    };
    output.emit(&updated, |updated| {
        let data = data_object(updated, "role")?;
        println!("Updated role");
        print!(
            "{}",
            render_role(data, &rule_role_names(client, data), output)?
        );
        Ok(())
    })
}

pub fn roles_duplicate(
    client: &Client,
    args: &RoleDuplicateArgs,
    output: OutputMode,
) -> anyhow::Result<()> {
    let source_id = args.role_id.trim();
    let res = client.get_role(source_id)?;
    let data = data_object(&res, "role")?;
    let mut copied = current_rules(data)?.clone();
    let mut edits = rule_edits(Holder::Role, &args.rules)?;
    let from_source = |r: &Value| r["allowedRoleID"].as_str() == Some(source_id);
    if args.retarget_self {
        for rule in copied
            .iter_mut()
            .chain(&mut edits.remove)
            .filter(|r| from_source(r))
        {
            rule["allowedRoleID"] = json!(SELF_ROLE);
        }
    }

    let (rules, unmatched) = apply_rule_edits(&copied, &edits);
    warn_unmatched(output, "--remove-rule", &args.rules.remove_rule, &unmatched);
    let description = match &args.description {
        Some(d) => d.trim(),
        None => current_description(data)?,
    };
    let still_from_source = rules.iter().filter(|r| from_source(r)).count();
    let source = match data.get("name").and_then(Value::as_str) {
        Some(name) if !name.trim().is_empty() => {
            format!("{} ({source_id})", sanitize_for_display(name))
        }
        _ => source_id.to_string(),
    };
    let created = create_role(client, args.name.trim(), description, rules)?;
    output.emit(&created, |created| {
        let data = data_object(created, "role")?;
        println!("Created role, copied from {source}");
        print!(
            "{}",
            render_role(data, &rule_role_names(client, data), output)?
        );
        if still_from_source > 0 {
            if args.retarget_self {
                eprintln!(
                    "note: {still_from_source} rule(s) allow traffic from {source_id}, not from \
                     the new role."
                );
            } else {
                eprintln!(
                    "note: {still_from_source} rule(s) still allow traffic from {source_id}, not \
                     from the new role. Pass --retarget-self to point them at the new role instead."
                );
            }
        }
        Ok(())
    })
}

/// Create a role whose rules may allow `from=self`. The new role's id isn't
/// known until the API returns it, so such rules are left out of the create
/// and added by a second write; until then the role allows less, never more.
fn create_role(
    client: &Client,
    name: &str,
    description: &str,
    mut rules: Vec<Value>,
) -> anyhow::Result<Value> {
    let without_self: Vec<Value> = rules.iter().filter(|r| !allows_self(r)).cloned().collect();
    let body = json!({
        "name": name,
        "description": description,
        "firewallRules": without_self,
    });
    let created = client.create_role(&body)?;
    if without_self.len() == rules.len() {
        return Ok(created);
    }
    let id = data_object(&created, "role")?
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("unexpected response: created role has no id"))?
        .to_string();
    validate_id("role", &id).context("unexpected response: created role id")?;
    resolve_self(&mut rules, &id);
    let body = json!({ "description": description, "firewallRules": rules });
    client.update_role(&id, &body).with_context(|| {
        format!(
            "created role {id} without its from=self rules, but adding them failed \
             (retry with `dn role edit {id} --add-rule ...`)"
        )
    })
}

pub fn tags_create(
    client: &Client,
    args: &TagCreateArgs,
    output: OutputMode,
) -> anyhow::Result<()> {
    let name = args.tag.trim();
    let mut body = Map::new();
    body.insert("name".into(), json!(name));
    if let Some(d) = &args.description {
        body.insert("description".into(), json!(d.trim()));
    }
    let rules = parse_specs(Holder::Tag, "--rule", &args.rules)?;
    if !rules.is_empty() {
        body.insert("firewallRules".into(), json!(rules));
    }
    if !args.routes.is_empty() {
        body.insert("routeSubscriptions".into(), json!(trimmed(&args.routes)));
    }
    if let Some(before) = &args.before {
        body.insert("before".into(), json!(before.trim()));
    }
    if let Some(after) = &args.after {
        body.insert("after".into(), json!(after.trim()));
    }
    let res = client.create_tag(&Value::Object(body))?;
    output.emit(&res, |res| {
        let data = data_object(res, "tag")?;
        println!("Created tag");
        print!(
            "{}",
            render_tag(data, name, &rule_role_names(client, data), output)?
        );
        Ok(())
    })
}

pub fn tags_edit(client: &Client, args: &TagEditArgs, output: OutputMode) -> anyhow::Result<()> {
    let name = args.tag.trim();
    let res = client.get_tag(name)?;
    let data = data_object(&res, "tag")?;
    let mut body = Map::new();

    if let Some(d) = &args.description
        && d.trim() != current_description(data)?
    {
        body.insert("description".into(), json!(d.trim()));
    }
    if has_rule_edits(&args.rules) {
        let current = current_rules(data)?;
        let (rules, unmatched) = apply_rule_edits(current, &rule_edits(Holder::Tag, &args.rules)?);
        warn_unmatched(output, "--remove-rule", &args.rules.remove_rule, &unmatched);
        if rules != *current {
            body.insert("firewallRules".into(), json!(rules));
        }
    }
    if has_route_edits(args) {
        let current = current_routes(data)?;
        let mut routes = if args.clear_routes {
            Vec::new()
        } else {
            current.clone()
        };
        for gone in trimmed(&args.remove_route) {
            let before = routes.len();
            routes.retain(|r| r != gone);
            if routes.len() == before && matches!(output, OutputMode::Human | OutputMode::Plain) {
                eprintln!("warning: the tag was not subscribed to route \"{gone}\"");
            }
        }
        for new in trimmed(&args.add_route) {
            if !routes.iter().any(|r| r == new) {
                routes.push(new.to_string());
            }
        }
        if routes != current {
            body.insert("routeSubscriptions".into(), json!(routes));
        }
    }
    if let Some(before) = &args.before {
        body.insert("before".into(), json!(before.trim()));
    }
    if let Some(after) = &args.after {
        body.insert("after".into(), json!(after.trim()));
    }

    let updated = match (body.is_empty(), output) {
        (true, OutputMode::Human | OutputMode::Plain) => {
            eprintln!("nothing changed — skipping update");
            return Ok(());
        }
        (true, OutputMode::Json) => res,
        (false, _) => client.patch_tag(name, &Value::Object(body))?,
    };
    output.emit(&updated, |updated| {
        let data = data_object(updated, "tag")?;
        println!("Updated tag");
        print!(
            "{}",
            render_tag(data, name, &rule_role_names(client, data), output)?
        );
        Ok(())
    })
}

fn trimmed(values: &[String]) -> Vec<&str> {
    values.iter().map(|v| v.trim()).collect()
}
