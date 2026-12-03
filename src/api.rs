use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};
use ureq::Body;
use ureq::http::Response;
use ureq::tls::{TlsConfig, TlsProvider};

use crate::cli::PageArgs;
use crate::config::Config;

const MAX_RETRIES: u32 = 3;

/// How long one request may take, connecting through reading the body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Minimal client for the Defined Networking REST API.
///
/// Endpoints are version-prefixed (`/v1/`, `/v2/`) per-verb; callers pass the
/// full versioned path. Every verb reports a non-2xx response as a typed
/// [`ApiError`] rather than a flattened string.
pub struct Client {
    config: Config,
    agent: ureq::Agent,
}

/// A non-2xx response from the Defined API, carried as a typed error so the
/// `--json` (agent) path can serialize the structured fields rather than a
/// flattened string. `Display` is the human (stderr) rendering.
#[derive(Debug, Serialize)]
pub struct ApiError {
    pub status: u16,
    /// Always present (`null` when the response had no `X-Request-ID`), so
    /// every `--json` error envelope carries the same keys.
    pub request_id: Option<String>,
    /// Never empty: a body without the expected `{errors:[...]}` shape (e.g. an
    /// upstream proxy 502 or an empty 401) becomes one `ERR_HTTP_<status>`
    /// entry carrying the raw body, so callers can always read `errors[0]`.
    pub errors: Vec<ApiErrorDetail>,
}

/// One entry from the Defined API error envelope: `{ code, message, path? }`.
#[derive(Debug, Serialize)]
pub struct ApiErrorDetail {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl ApiError {
    fn from_response(status: u16, body: &str, request_id: Option<String>) -> Self {
        let mut errors = serde_json::from_str::<Value>(body)
            .ok()
            .as_ref()
            .and_then(|v| v.get("errors"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(ApiErrorDetail::from_value)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        if errors.is_empty() {
            let trimmed = body.trim();
            errors.push(ApiErrorDetail {
                code: format!("ERR_HTTP_{status}"),
                message: if trimmed.is_empty() {
                    "(no response body)".to_string()
                } else {
                    trimmed.to_string()
                },
                path: None,
            });
        }

        ApiError {
            status,
            request_id,
            errors,
        }
    }
}

impl ApiErrorDetail {
    fn from_value(value: &Value) -> Self {
        let field = |key| value.get(key).and_then(Value::as_str);
        ApiErrorDetail {
            code: field("code").unwrap_or("ERR_UNKNOWN").to_string(),
            message: field("message").unwrap_or("(no message)").to_string(),
            path: field("path").map(str::to_owned),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Defined API error (HTTP {})", self.status)?;

        for err in &self.errors {
            match &err.path {
                Some(path) => write!(f, "\n  {}: {} [{}]", err.code, err.message, path)?,
                None => write!(f, "\n  {}: {}", err.code, err.message)?,
            }
        }

        if let Some(id) = &self.request_id {
            write!(f, "\n  request id: {id}")?;
        }

        Ok(())
    }
}

impl std::error::Error for ApiError {}

/// The repository URL names this unofficial client, so its traffic can't be
/// mistaken for a first-party `dn-cli`.
const USER_AGENT: &str = concat!(
    "dn-cli/",
    env!("CARGO_PKG_VERSION"),
    " (+",
    env!("CARGO_PKG_REPOSITORY"),
    ")"
);

impl Client {
    pub fn new(config: Config) -> Self {
        // ureq is built with `rustls-no-provider`, so hand it aws-lc-rs directly
        // to negotiate X25519MLKEM768 first (falling back to classical KX).
        let tls_config = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();
        // Disable ureq's default "non-2xx is an Error::StatusCode" behavior so
        // error responses arrive as Ok(_) and we can read the DN error body
        // (Error::StatusCode carries only the numeric code, never the body).
        let mut builder = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(REQUEST_TIMEOUT))
            .tls_config(tls_config)
            .user_agent(USER_AGENT);
        // `check_api_url` allows plain http:// only to this machine, and a
        // proxy named in the environment would carry the key off it in clear.
        if config.api_url.starts_with("http://") {
            builder = builder.proxy(None);
        }
        let agent: ureq::Agent = builder.build().into();
        Self { config, agent }
    }

    /// Send, sleeping and trying again on a 429 up to [`MAX_RETRIES`] times.
    /// With a `deadline`, a 429 whose delay would sleep past it returns
    /// [`RateLimitedPastDeadline`] instead of sleeping.
    fn call_with_retry(
        &self,
        deadline: Option<Instant>,
        send: impl Fn() -> Result<Response<Body>, ureq::Error>,
    ) -> Result<Response<Body>> {
        for attempt in 0..MAX_RETRIES {
            let res = send().context("request to Defined API failed")?;
            if res.status().as_u16() != 429 {
                return Ok(res);
            }
            let delay = retry_delay(&res, attempt);
            if deadline.is_some_and(|d| delay >= time_left(d)) {
                return Err(RateLimitedPastDeadline.into());
            }
            eprintln!(
                "rate limited, retrying in {:.1}s ({}/{MAX_RETRIES})...",
                delay.as_secs_f64(),
                attempt + 1
            );
            std::thread::sleep(delay);
        }
        let res = send().context("request to Defined API failed")?;
        if res.status().as_u16() == 429
            && deadline.is_some_and(|d| retry_delay(&res, MAX_RETRIES) >= time_left(d))
        {
            return Err(RateLimitedPastDeadline.into());
        }
        Ok(res)
    }

    /// Send one request to a versioned path and fail on a non-2xx with a
    /// typed [`ApiError`]. `build` makes the request from the full URL and
    /// the `Authorization` value.
    fn send(
        &self,
        path: &str,
        build: impl Fn(&str, &str) -> Result<Response<Body>, ureq::Error>,
    ) -> Result<Response<Body>> {
        self.send_by(path, None, build)
    }

    /// [`Client::send`] that stops retrying a 429 at `deadline`.
    fn send_by(
        &self,
        path: &str,
        deadline: Option<Instant>,
        build: impl Fn(&str, &str) -> Result<Response<Body>, ureq::Error>,
    ) -> Result<Response<Body>> {
        let url = format!("{}{}", self.config.api_url, path);
        let auth = format!("Bearer {}", self.config.api_key);
        let mut res = self.call_with_retry(deadline, || build(&url, &auth))?;
        error_for_status(&mut res)?;
        Ok(res)
    }

    /// GET a versioned path and return the parsed JSON body.
    pub fn get(&self, path: &str) -> Result<Value> {
        self.get_with_query(path, &[])
    }

    /// GET a versioned path with query parameters, returning the parsed JSON
    /// body. ureq handles percent-encoding of the values.
    fn get_with_query(&self, path: &str, query: &[(&str, &str)]) -> Result<Value> {
        read_json(self.send(path, |url, auth| {
            let mut req = self.agent.get(url).header("Authorization", auth);
            for (key, value) in query {
                req = req.query(*key, *value);
            }
            req.call()
        })?)
    }

    /// One page of hosts (v2 endpoint — dual-stack `ipAddresses`), narrowed
    /// by `filters`: `filter.*` query parameters from `GET /v2/hosts`, such
    /// as `filter.roleID`, a repeated `filter.tag`, or `filter.search` (a
    /// case-insensitive substring match across name, IP addresses, role
    /// name, and tags). Needs the `hosts:list` scope.
    pub fn list_hosts(&self, filters: &[(&str, &str)], page: &PageArgs) -> Result<Value> {
        self.list_page("/v2/hosts", filters, page)
    }

    /// One page of roles.
    pub fn list_roles(&self, page: &PageArgs) -> Result<Value> {
        self.list_page("/v1/roles", &[], page)
    }

    /// Every role, following cursor pagination to completion, for resolving
    /// role ids to names.
    pub fn all_roles(&self) -> Result<Value> {
        self.list_all("/v1/roles", &[])
    }

    /// Fetch one role with its `firewallRules`, which `list_roles` only
    /// counts. Needs the `roles:read` scope.
    pub fn get_role(&self, id: &str) -> Result<Value> {
        self.get(&format!("/v1/roles/{id}"))
    }

    /// One page of tags. Tags list only on v2; `GET /v1/tags` answers 405.
    /// Needs the `tags:list` scope.
    pub fn list_tags(&self, page: &PageArgs) -> Result<Value> {
        // Highest priority first, matching the admin panel; the API sorts
        // tags by priority only, ascending unless asked otherwise.
        self.list_page("/v2/tags", &[("sortDirection", "desc")], page)
    }

    /// Fetch one tag (`key:value`) with its `firewallRules`, config
    /// overrides and route subscriptions. Needs the `tags:read` scope.
    pub fn get_tag(&self, name: &str) -> Result<Value> {
        self.get(&tag_path(name))
    }

    /// One page of routes (`routes:list`).
    pub fn list_routes(&self, page: &PageArgs) -> Result<Value> {
        self.list_page("/v1/routes", &[], page)
    }

    /// One route with its firewall rules (`routes:read`).
    pub fn get_route(&self, id: &str) -> Result<Value> {
        self.get(&format!("/v1/routes/{id}"))
    }

    /// Create a route (`routes:create`): the `POST /v1/routes` object.
    pub fn create_route(&self, body: &Value) -> Result<Value> {
        self.post_json("/v1/routes", body)
    }

    /// Replace a route's name, description, router host, routable ranges and
    /// firewall rules (`routes:update`). `PUT /v1/routes/{id}` resets any
    /// field left out, so callers read the route first and send it back.
    pub fn update_route(&self, id: &str, body: &Value) -> Result<Value> {
        read_json(self.send(&format!("/v1/routes/{id}"), |url, auth| {
            self.agent
                .put(url)
                .header("Authorization", auth)
                .send_json(body)
        })?)
    }

    /// Delete a route (`routes:delete`).
    pub fn delete_route(&self, id: &str) -> Result<()> {
        self.delete(&format!("/v1/routes/{id}"))
    }

    /// One page of join keys (`join-keys:list`). Tokens are never listed.
    pub fn list_join_keys(&self, page: &PageArgs) -> Result<Value> {
        self.list_page("/v1/join-keys", &[], page)
    }

    /// One join key without its token (`join-keys:read`).
    pub fn get_join_key(&self, id: &str) -> Result<Value> {
        self.get(&format!("/v1/join-keys/{id}"))
    }

    /// Create a join key (`join-keys:create`): the `POST /v1/join-keys`
    /// object. The response is the only place the `token` ever appears.
    pub fn create_join_key(&self, body: &Value) -> Result<Value> {
        self.post_json("/v1/join-keys", body)
    }

    /// Change a join key's name or expiry (`join-keys:update`).
    /// `PATCH /v1/join-keys/{id}` leaves out-of-body fields alone and ignores
    /// the ones that can't change (network, role, tags, prefixes).
    pub fn patch_join_key(&self, id: &str, body: &Value) -> Result<Value> {
        read_json(self.send(&format!("/v1/join-keys/{id}"), |url, auth| {
            self.agent
                .patch(url)
                .header("Authorization", auth)
                .send_json(body)
        })?)
    }

    /// Revoke a join key (`join-keys:delete`): machines can no longer enroll
    /// with it; hosts it already enrolled stay.
    pub fn delete_join_key(&self, id: &str) -> Result<()> {
        self.delete(&format!("/v1/join-keys/{id}"))
    }

    /// One page of networks.
    pub fn list_networks(&self, page: &PageArgs) -> Result<Value> {
        self.list_page("/v2/networks", &[], page)
    }

    /// Every network, following cursor pagination to completion; `hosts
    /// create` auto-picks from it when the account has exactly one network.
    pub fn all_networks(&self) -> Result<Value> {
        self.list_all("/v2/networks", &[])
    }

    /// One page of audit log entries, newest first. `params` carries the
    /// `filter.targetID` / `filter.targetType` pairs. Needs the
    /// `audit-logs:list` scope.
    pub fn list_audit_logs(&self, params: &[(&str, &str)], page: &PageArgs) -> Result<Value> {
        // The API sorts oldest first unless asked otherwise.
        let mut params = params.to_vec();
        params.push(("sortDirection", "desc"));
        self.list_page("/v1/audit-logs", &params, page)
    }

    /// Fetch the one page of a list endpoint that `page` names. The envelope
    /// passes through untouched, so `metadata` keeps `nextCursor` and
    /// `prevCursor` for the caller to resume from.
    fn list_page(&self, path: &str, params: &[(&str, &str)], page: &PageArgs) -> Result<Value> {
        let mut query = params.to_vec();
        if let Some(cursor) = &page.cursor {
            query.push(("cursor", cursor.as_str()));
        }
        let size = page.limit.to_string();
        query.push(("pageSize", &size));
        self.get_with_query(path, &query)
    }

    /// Walk a list endpoint's cursor to the end and return one merged
    /// envelope, carrying the last page's `metadata`. For lookups that need
    /// the whole set; user-facing lists fetch one page with [`Self::list_page`].
    fn list_all(&self, path: &str, params: &[(&str, &str)]) -> Result<Value> {
        let size = MAX_PAGE_SIZE.to_string();
        walk_pages(|cursor| {
            let mut query: Vec<(&str, &str)> = params.to_vec();
            if let Some(c) = cursor {
                query.push(("cursor", c));
            }
            query.push(("pageSize", &size));
            self.get_with_query(path, &query)
        })
    }

    /// Prove a key works without requiring any resource permissions.
    /// Individual commands report missing scopes when they are used.
    pub fn verify_key(&self) -> Result<()> {
        self.whoami().map(|_| ())
    }

    /// Who the key belongs to: the key itself and its organization. Needs no
    /// scope, and says nothing about which scopes the key has.
    pub fn whoami(&self) -> Result<Value> {
        self.get("/v2/whoami")
    }

    /// Fetch one network. `hosts create --network <id>` needs its `cidrs` to
    /// auto-assign an IPv4, since the API only does so when handed the
    /// network's own IPv4 prefix.
    pub fn get_network(&self, id: &str) -> Result<Value> {
        self.get(&format!("/v2/networks/{id}"))
    }

    /// Fetch one host (v2 — dual-stack `ipAddresses`), which needs the
    /// `hosts:read` scope. `hosts delete` reads the host first so the
    /// confirmation prompt can name what is about to be removed.
    pub fn get_host(&self, id: &str) -> Result<Value> {
        self.get(&format!("/v2/hosts/{id}"))
    }

    /// [`Client::get_host`] that gives up once `limit` has passed, retries
    /// included; `limit` over [`REQUEST_TIMEOUT`] still bounds each request
    /// by that. A 429 still unanswered then is the [`ApiError`].
    pub fn get_host_within(&self, id: &str, limit: Duration) -> Result<Value> {
        let deadline = deadline_after(limit);
        read_json(
            self.send_by(&format!("/v2/hosts/{id}"), Some(deadline), |url, auth| {
                self.agent
                    .get(url)
                    .config()
                    .timeout_global(Some(time_left(deadline).min(REQUEST_TIMEOUT)))
                    .build()
                    .header("Authorization", auth)
                    .call()
            })?,
        )
    }

    /// Update a host (v3). The body is the full host object — PUT is not
    /// field-partial, so callers GET first and send the modified whole.
    /// v2 network hosts require v3 for mutations.
    pub fn update_host(&self, id: &str, body: &Value) -> Result<Value> {
        read_json(self.send(&format!("/v3/hosts/{id}"), |url, auth| {
            self.agent
                .put(url)
                .header("Authorization", auth)
                .send_json(body)
        })?)
    }

    /// Create a role (`roles:create`). The body is the `POST /v1/roles`
    /// object: `name`, `description`, `firewallRules`.
    pub fn create_role(&self, body: &Value) -> Result<Value> {
        self.post_json("/v1/roles", body)
    }

    /// Replace a role's description and firewall rules (`roles:update`).
    /// `PUT /v1/roles/{id}` resets any field left out, so callers read the
    /// role first and send the whole thing back.
    pub fn update_role(&self, id: &str, body: &Value) -> Result<Value> {
        read_json(self.send(&format!("/v1/roles/{id}"), |url, auth| {
            self.agent
                .put(url)
                .header("Authorization", auth)
                .send_json(body)
        })?)
    }

    /// Create a tag (`tags:create`): the `POST /v1/tags` object.
    pub fn create_tag(&self, body: &Value) -> Result<Value> {
        self.post_json("/v1/tags", body)
    }

    /// Change some of a tag's fields (`tags:update`). `PATCH /v1/tags/{tag}`
    /// leaves out-of-body fields alone, unlike the role update.
    pub fn patch_tag(&self, name: &str, body: &Value) -> Result<Value> {
        read_json(self.send(&tag_path(name), |url, auth| {
            self.agent
                .patch(url)
                .header("Authorization", auth)
                .send_json(body)
        })?)
    }

    /// Block a host (`hosts:block`): it stays in the account but can't talk
    /// to the rest of the network until unblocked. Returns the updated host.
    pub fn block_host(&self, id: &str) -> Result<Value> {
        self.post_json(&format!("/v2/hosts/{id}/block"), &json!({}))
    }

    /// Unblock a host (`hosts:unblock`). Returns the updated host.
    pub fn unblock_host(&self, id: &str) -> Result<Value> {
        self.post_json(&format!("/v2/hosts/{id}/unblock"), &json!({}))
    }

    /// Issue a new enrollment code for an existing host (`hosts:enroll`).
    /// The API refuses a blocked host (`ERR_HOST_BLOCKED`) and one enrolled
    /// through an endpoint OIDC provider.
    pub fn create_enrollment_code(&self, id: &str, lifetime: Option<u64>) -> Result<Value> {
        let body = match lifetime {
            Some(secs) => json!({ "lifetimeSeconds": secs }),
            None => json!({}),
        };
        self.post_json(&format!("/v1/hosts/{id}/enrollment-code"), &body)
    }

    /// Run one debug command on a host's dnclient (`hosts:debug`). Every
    /// command but StreamLogs answers a single `{data}` once the host has.
    pub fn host_command(&self, id: &str, body: &Value) -> Result<Value> {
        self.post_json(&format!("/v1/hosts/{id}/command"), body)
    }

    /// StreamLogs: the same POST, but the response stays open while the host
    /// sends log lines, so it gets `limit` instead of [`REQUEST_TIMEOUT`], and
    /// the body comes back unread for the caller to take a line at a time.
    pub fn host_command_stream(
        &self,
        id: &str,
        body: &Value,
        limit: Duration,
    ) -> Result<impl std::io::Read + use<>> {
        let res = self.send(&format!("/v1/hosts/{id}/command"), |url, auth| {
            self.agent
                .post(url)
                .config()
                .timeout_global(Some(limit))
                .build()
                .header("Authorization", auth)
                .send_json(body)
        })?;
        Ok(res.into_body().into_reader())
    }

    fn post_json(&self, path: &str, body: &Value) -> Result<Value> {
        read_json(self.send(path, |url, auth| {
            self.agent
                .post(url)
                .header("Authorization", auth)
                .send_json(body)
        })?)
    }

    /// Delete a host, which needs the `hosts:delete` scope. v1 is the only
    /// version of the API with a host delete.
    pub fn delete_host(&self, id: &str) -> Result<()> {
        self.delete(&format!("/v1/hosts/{id}"))
    }

    /// Delete a role, which needs the `roles:delete` scope.
    pub fn delete_role(&self, id: &str) -> Result<()> {
        self.delete(&format!("/v1/roles/{id}"))
    }

    /// Delete a tag (`key:value`), which needs the `tags:delete` scope.
    pub fn delete_tag(&self, name: &str) -> Result<()> {
        self.delete(&tag_path(name))
    }

    /// Delete a network, which needs the `networks:delete` scope. Only v1
    /// has a network delete; the API refuses (`ERR_HAS_DEPENDENTS`) while
    /// the network still has hosts.
    pub fn delete_network(&self, id: &str) -> Result<()> {
        self.delete(&format!("/v1/networks/{id}"))
    }

    /// DELETE a versioned path. A 2xx carries an empty `{data, metadata}`
    /// envelope, so nothing is parsed.
    fn delete(&self, path: &str) -> Result<()> {
        self.send(path, |url, auth| {
            self.agent.delete(url).header("Authorization", auth).call()
        })
        .map(drop)
    }

    /// Create a host (or lighthouse / relay) AND its enrollment code in one
    /// transaction. Wraps `POST /v2/host-and-enrollment-code` — the coupled
    /// endpoint exists because the OTP-issuing surface is the natural pair of
    /// host creation, so callers don't have to chase a second request and
    /// reason about partial-failure cleanup.
    pub fn create_host_with_enrollment(&self, body: &Value) -> Result<Value> {
        read_json(self.send("/v2/host-and-enrollment-code", |url, auth| {
            self.agent
                .post(url)
                .header("Authorization", auth)
                .send_json(body)
        })?)
    }
}

/// Turn a non-2xx response into a typed [`ApiError`] carrying the API's
/// `{code, message, path}` entries, so the `--json` envelope can serialize
/// them directly. A successful response is left with its body unread, for the
/// caller to parse or ignore. `x-request-id` is worth surfacing on errors —
/// it's the handle support uses to find the request server-side.
fn error_for_status(res: &mut Response<Body>) -> Result<()> {
    let status = res.status();
    if status.is_success() {
        return Ok(());
    }

    let request_id = res
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = res.body_mut().read_to_string().unwrap_or_default();
    Err(ApiError::from_response(status.as_u16(), &body, request_id).into())
}

fn read_json(mut res: Response<Body>) -> Result<Value> {
    res.body_mut()
        .read_json()
        .context("failed to parse Defined API response as JSON")
}

/// `limit` from now, as a deadline. `host wait --timeout` accepts an
/// hours-denominated duration large enough that `Instant` + it would overflow
/// and panic, so an unrepresentable deadline falls back to [`REQUEST_TIMEOUT`].
fn deadline_after(limit: Duration) -> Instant {
    Instant::now()
        .checked_add(limit)
        .unwrap_or_else(|| Instant::now() + REQUEST_TIMEOUT)
}

/// A 429 whose backoff would sleep past a caller-supplied deadline, so
/// [`Client::get_host_within`] gave up instead of sleeping past it.
#[derive(Debug)]
pub struct RateLimitedPastDeadline;

impl fmt::Display for RateLimitedPastDeadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rate limited past wait deadline")
    }
}

impl std::error::Error for RateLimitedPastDeadline {}

/// Whether `err` is [`RateLimitedPastDeadline`].
pub fn is_rate_limited_past_deadline(err: &anyhow::Error) -> bool {
    err.downcast_ref::<RateLimitedPastDeadline>().is_some()
}

/// Whether `err` is a request that ran out its timeout, so a wait can report
/// `ERR_TIMEOUT` rather than the catch-all `ERR_LOCAL`. A different transport
/// failure (a refused connection, a reset) is not one.
pub fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<ureq::Error>()
            .is_some_and(|e| matches!(e, ureq::Error::Timeout(_)))
    })
}

/// The time until `deadline`, and at least a millisecond once it has passed,
/// so the result is always usable as a timeout.
fn time_left(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1))
}

fn retry_delay(res: &Response<Body>, attempt: u32) -> Duration {
    let header_val = res
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok());
    retry_delay_from(header_val, attempt, cheap_jitter())
}

/// Longest a retry waits, jitter included, whatever `Retry-After` asks for.
const MAX_RETRY_DELAY_SECS: f64 = 60.0;

fn retry_delay_from(header: Option<&str>, attempt: u32, jitter: f64) -> Duration {
    let from_header = header
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|s| s.is_finite() && *s >= 0.0);

    let base = from_header.unwrap_or_else(|| 2.0_f64.powi(attempt as i32));
    Duration::from_secs_f64((base + jitter * 0.5 * base).min(MAX_RETRY_DELAY_SECS))
}

fn cheap_jitter() -> f64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let mixed = nanos ^ std::process::id().wrapping_mul(2654435761);
    (mixed % 1000) as f64 / 1000.0
}

/// Pull the next-page cursor out of a list response's `metadata`, or `None`
/// when there are no more pages.
///
/// Per the Defined API's shared `PaginationMetadata`, the next-page cursor
/// comes back as `nextCursor` and is accompanied by a `hasNextPage` flag
/// (both present whether or not `includeCounts` was requested). We only
/// advance when `hasNextPage` is true *and* a non-empty cursor is present, so
/// a missing/false flag stops the walk cleanly. `cursor` is accepted as a
/// fallback purely as insurance against field-name drift.
pub fn next_cursor(metadata: Option<&Value>) -> Option<String> {
    let metadata = metadata?;
    if !metadata
        .get("hasNextPage")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }

    metadata
        .get("nextCursor")
        .or_else(|| metadata.get("cursor"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Fetch pages with `fetch` (given each page's cursor, `None` for the first)
/// until one reports no next page, and merge them into one `{ data, metadata }`
/// envelope carrying the last page's `metadata`.
///
/// A cursor is never fetched twice: a server that reports a next page but
/// hands back a cursor already seen (the same one, or one from further back
/// in a cycle) ends the walk with what was gathered so far. Better a short
/// result than a spin that never ends and grows without bound.
fn walk_pages(mut fetch: impl FnMut(Option<&str>) -> Result<Value>) -> Result<Value> {
    let mut data: Vec<Value> = Vec::new();
    let mut metadata = Value::Null;
    let mut seen: HashSet<String> = HashSet::new();
    let mut cursor: Option<String> = None;

    loop {
        let page = fetch(cursor.as_deref())?;

        if let Some(rows) = page.get("data").and_then(Value::as_array) {
            data.extend(rows.iter().cloned());
        }
        if let Some(m) = page.get("metadata") {
            metadata = m.clone();
        }

        match next_cursor(page.get("metadata")) {
            Some(next) if seen.insert(next.clone()) => cursor = Some(next),
            _ => break,
        }
    }

    Ok(json!({ "data": data, "metadata": metadata }))
}

/// The largest page the API serves; it clamps a bigger `pageSize` to this.
pub const MAX_PAGE_SIZE: u32 = 500;

fn tag_path(name: &str) -> String {
    format!("/v1/tags/{}", encode_path_segment(name))
}

/// Percent-encode one URL path segment: everything but RFC 3986 unreserved
/// characters and `:` (tag names are `key:value`). Tag values may hold any
/// character, so a raw `/`, `?`, `#` or `%` would otherwise
/// change which resource is requested.
fn encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_prefers_post_quantum_key_exchange() {
        let client = Client::new(Config {
            api_url: "https://api.defined.net".to_string(),
            api_key: "test-key".to_string(),
            profile: None,
        });
        let tls = client.agent.config().tls_config();
        assert_eq!(tls.provider(), TlsProvider::Rustls);
        let provider = tls
            .unversioned_rustls_crypto_provider()
            .as_ref()
            .expect("aws-lc-rs CryptoProvider must be explicitly configured");
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups.first().copied(),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "expected X25519MLKEM768 first, got {groups:?}"
        );
        assert!(
            groups.contains(&rustls::NamedGroup::X25519),
            "expected X25519 classical fallback in {groups:?}"
        );
    }

    #[test]
    fn deadline_after_a_huge_limit_does_not_overflow() {
        // `Instant::now() + Duration::MAX` panics; the deadline must not.
        let before = Instant::now();
        let deadline = deadline_after(Duration::MAX);
        assert!(deadline >= before);
        assert!(deadline <= Instant::now() + REQUEST_TIMEOUT + Duration::from_secs(1));
    }

    #[test]
    fn encode_path_segment_keeps_tag_colon_and_escapes_url_structure() {
        assert_eq!(encode_path_segment("env:prod"), "env:prod");
        assert_eq!(encode_path_segment("a:b/c?d#e%f"), "a:b%2Fc%3Fd%23e%25f");
        assert_eq!(encode_path_segment("k:é"), "k:%C3%A9");
    }

    #[test]
    fn tag_path_keeps_the_name_in_one_segment() {
        assert_eq!(
            tag_path("a:b/../../hosts"),
            "/v1/tags/a:b%2F..%2F..%2Fhosts"
        );
    }

    #[test]
    fn from_response_parses_structured_errors() {
        let body = r#"{"errors":[{"code":"ERR_BAD","message":"nope","path":"name"}]}"#;
        let err = ApiError::from_response(422, body, Some("req-1".into()));

        assert_eq!(err.status, 422);
        assert_eq!(err.request_id.as_deref(), Some("req-1"));
        assert_eq!(err.errors.len(), 1);
        assert_eq!(err.errors[0].code, "ERR_BAD");
        assert_eq!(err.errors[0].message, "nope");
        assert_eq!(err.errors[0].path.as_deref(), Some("name"));
    }

    #[test]
    fn from_response_defaults_missing_error_fields() {
        let err = ApiError::from_response(400, r#"{"errors":[{}]}"#, None);

        assert_eq!(err.errors.len(), 1);
        assert_eq!(err.errors[0].code, "ERR_UNKNOWN");
        assert_eq!(err.errors[0].message, "(no message)");
        assert!(err.errors[0].path.is_none());
    }

    #[test]
    fn from_response_wraps_a_non_envelope_body_in_one_error() {
        // e.g. an upstream proxy 502 returning HTML, not the DN error shape.
        let err = ApiError::from_response(502, "<html>Bad Gateway</html>", None);

        assert_eq!(err.errors.len(), 1);
        assert_eq!(err.errors[0].code, "ERR_HTTP_502");
        assert_eq!(err.errors[0].message, "<html>Bad Gateway</html>");
        assert!(
            err.to_string()
                .contains("ERR_HTTP_502: <html>Bad Gateway</html>")
        );
    }

    #[test]
    fn from_response_reports_an_empty_body_as_one_error() {
        // e.g. an empty 401.
        let err = ApiError::from_response(401, "   ", None);

        assert_eq!(err.errors.len(), 1);
        assert_eq!(err.errors[0].code, "ERR_HTTP_401");
        assert_eq!(err.errors[0].message, "(no response body)");
        assert!(err.to_string().contains("(no response body)"));
    }

    #[test]
    fn serializes_a_missing_request_id_as_null() {
        let err = ApiError::from_response(401, "", None);
        let value = serde_json::to_value(&err).unwrap();

        assert_eq!(
            value,
            serde_json::json!({
                "status": 401,
                "request_id": null,
                "errors": [{ "code": "ERR_HTTP_401", "message": "(no response body)" }],
            })
        );
    }

    #[test]
    fn display_lists_each_error_and_request_id() {
        let body = r#"{"errors":[{"code":"A","message":"first"},{"code":"B","message":"second","path":"x"}]}"#;
        let rendered = ApiError::from_response(422, body, Some("req-9".into())).to_string();

        assert!(rendered.contains("HTTP 422"));
        assert!(rendered.contains("A: first"));
        assert!(rendered.contains("B: second [x]"));
        assert!(rendered.contains("request id: req-9"));
    }

    #[test]
    fn next_cursor_advances_when_more_pages() {
        // Canonical shape from the API's PaginationMetadata.
        let md = json!({"hasNextPage": true, "hasPrevPage": true, "nextCursor": "abc"});
        assert_eq!(next_cursor(Some(&md)).as_deref(), Some("abc"));
    }

    #[test]
    fn next_cursor_accepts_cursor_fallback() {
        let md = json!({"hasNextPage": true, "cursor": "xyz"});
        assert_eq!(next_cursor(Some(&md)).as_deref(), Some("xyz"));
    }

    #[test]
    fn retry_delay_uses_header_when_valid() {
        let d = retry_delay_from(Some("5"), 0, 0.0);
        assert_eq!(d, Duration::from_secs(5));
    }

    #[test]
    fn retry_delay_honors_zero_header() {
        let d = retry_delay_from(Some("0"), 0, 0.0);
        assert_eq!(d, Duration::from_secs(0));
    }

    #[test]
    fn retry_delay_caps_header_at_60() {
        let d = retry_delay_from(Some("61"), 0, 0.0);
        assert_eq!(d, Duration::from_secs(60));
    }

    #[test]
    fn retry_delay_cap_includes_jitter() {
        assert_eq!(
            retry_delay_from(Some("120"), 0, 0.99),
            Duration::from_secs(60)
        );
        assert_eq!(
            retry_delay_from(Some("50"), 0, 0.99),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn retry_delay_rejects_nan_and_inf() {
        let d_nan = retry_delay_from(Some("NaN"), 0, 0.0);
        let d_inf = retry_delay_from(Some("inf"), 0, 0.0);
        assert_eq!(d_nan, Duration::from_secs(1));
        assert_eq!(d_inf, Duration::from_secs(1));
    }

    #[test]
    fn retry_delay_rejects_negative() {
        let d = retry_delay_from(Some("-1"), 0, 0.0);
        assert_eq!(d, Duration::from_secs(1));
    }

    #[test]
    fn retry_delay_rejects_http_date() {
        let d = retry_delay_from(Some("Fri, 31 May 2024 23:59:59 GMT"), 0, 0.0);
        assert_eq!(d, Duration::from_secs(1));
    }

    #[test]
    fn retry_delay_exponential_fallback() {
        assert_eq!(retry_delay_from(None, 0, 0.0), Duration::from_secs(1));
        assert_eq!(retry_delay_from(None, 1, 0.0), Duration::from_secs(2));
        assert_eq!(retry_delay_from(None, 2, 0.0), Duration::from_secs(4));
    }

    #[test]
    fn retry_delay_adds_jitter() {
        let d = retry_delay_from(None, 1, 1.0);
        assert_eq!(d, Duration::from_secs(3));
    }

    #[test]
    fn cheap_jitter_in_range() {
        let j = cheap_jitter();
        assert!((0.0..1.0).contains(&j), "jitter {j} out of [0.0, 1.0)");
    }

    #[test]
    fn next_cursor_stops_on_last_page() {
        assert!(next_cursor(Some(&json!({"hasNextPage": false, "nextCursor": "abc"}))).is_none());
        // Missing flag is treated as "no more pages".
        assert!(next_cursor(Some(&json!({"nextCursor": "abc"}))).is_none());
        // Flag set but no usable cursor -> stop rather than re-request page one.
        assert!(next_cursor(Some(&json!({"hasNextPage": true}))).is_none());
        assert!(next_cursor(Some(&json!({"hasNextPage": true, "nextCursor": ""}))).is_none());
        assert!(next_cursor(None).is_none());
    }

    /// A server whose pages chain through `next`: page `i` points at page
    /// `next[i]`, or is the last page when that is `None`. Cursor `c{i}`
    /// names page `i`; the first request (no cursor) gets page 0.
    fn walk(next: &[Option<usize>]) -> (Value, Vec<Option<String>>) {
        let mut requests = Vec::new();
        let merged = walk_pages(|cursor| {
            // A walk that loops would never return; fail instead of hanging.
            assert!(requests.len() < 1000, "walk never ended: {requests:?}");
            requests.push(cursor.map(str::to_owned));
            let page = match cursor {
                None => 0,
                Some(c) => c[1..].parse::<usize>().unwrap(),
            };
            let metadata = match next[page] {
                Some(n) => json!({"hasNextPage": true, "nextCursor": format!("c{n}")}),
                None => json!({"hasNextPage": false, "nextCursor": ""}),
            };
            Ok(json!({"data": [page], "metadata": metadata}))
        })
        .unwrap();
        (merged, requests)
    }

    #[test]
    fn walk_pages_follows_the_cursor_to_the_last_page() {
        let (merged, requests) = walk(&[Some(1), Some(2), None]);
        assert_eq!(merged["data"], json!([0, 1, 2]));
        assert_eq!(merged["metadata"]["hasNextPage"], false);
        assert_eq!(
            requests,
            [None, Some("c1".to_string()), Some("c2".to_string())]
        );
    }

    #[test]
    fn walk_pages_stops_when_the_cursor_cycles_back() {
        // Page 1 points at page 2, which points back at page 1.
        let (merged, requests) = walk(&[Some(1), Some(2), Some(1)]);
        assert_eq!(merged["data"], json!([0, 1, 2]));
        assert_eq!(requests.len(), 3);
    }

    #[test]
    fn walk_pages_surfaces_a_failed_page() {
        let mut calls = 0;
        let err = walk_pages(|_| {
            calls += 1;
            if calls == 2 {
                anyhow::bail!("page 2 failed");
            }
            Ok(json!({"data": [1], "metadata": {"hasNextPage": true, "nextCursor": format!("c{calls}")}}))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "page 2 failed");
    }

    mod walk_pages_props {
        use proptest::prelude::*;

        use super::*;

        /// Any server-shaped cursor graph: up to 12 pages, each the last or
        /// pointing at any page (itself and earlier ones included).
        fn cursor_graph() -> impl Strategy<Value = Vec<Option<usize>>> {
            (1usize..12)
                .prop_flat_map(|n| prop::collection::vec(prop::option::weighted(0.8, 0..n), n))
        }

        proptest! {
            #[test]
            fn every_walk_ends_and_fetches_each_cursor_once(next in cursor_graph()) {
                let (merged, requests) = walk(&next);
                prop_assert_eq!(requests[0].as_deref(), None);
                let cursors: Vec<&String> = requests[1..].iter().flatten().collect();
                let distinct: HashSet<&String> = cursors.iter().copied().collect();
                prop_assert_eq!(cursors.len(), requests.len() - 1, "only the first request lacks a cursor");
                prop_assert_eq!(distinct.len(), cursors.len(), "a cursor was fetched twice: {:?}", requests);
                prop_assert!(requests.len() <= next.len() + 1);
                prop_assert_eq!(merged["data"].as_array().unwrap().len(), requests.len());
            }

            #[test]
            fn a_chain_without_cycles_is_read_in_full(n in 1usize..20) {
                let next: Vec<Option<usize>> =
                    (0..n).map(|i| (i + 1 < n).then_some(i + 1)).collect();
                let (merged, _) = walk(&next);
                let expected: Vec<usize> = (0..n).collect();
                prop_assert_eq!(&merged["data"], &json!(expected));
            }
        }
    }
}
