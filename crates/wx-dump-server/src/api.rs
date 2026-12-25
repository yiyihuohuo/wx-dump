// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! HTTP routing and handlers.
//!
//! Every handler returns the same envelope the CLI emits, so a caller written against one
//! surface works against the other:
//!
//! ```json
//! { "ok": true,  "command": "scan", "version": "1.0.0", "protocol": 1, "data": { } }
//! { "ok": false, "command": "scan", "version": "1.0.0", "error": { "code": "…" } }
//! ```
//!
//! The newer endpoints live in [`crate::inventory`], [`crate::artifacts`] and
//! [`crate::system`]; the helpers below are shared with them.

use std::convert::Infallible;
use std::path::PathBuf;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio_stream::StreamExt as _;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

use wx_dump_core::beautify::FormatOptions;
use wx_dump_core::pipeline::{
    beautify_tree, inspect, raw_extract, scan, unpack, Source, UnpackRequest,
};
use wx_dump_core::project::{BuildOptions, PluginsMode};

use utoipa::openapi::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::state::AppState;
use crate::util;

/// Envelope version carried in every response, so a client can negotiate before it parses.
pub const PROTOCOL: u32 = 1;

/// Builds the application router.
pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/capabilities", get(capabilities))
        .route("/config", get(config))
        .route("/scan", get(scan_programs))
        .route("/inspect", post(inspect_containers))
        .route("/unpack", post(unpack_request))
        .route("/raw", post(raw_dump))
        .route("/decrypt", post(decrypt_folder))
        .route("/beautify", post(beautify_tree_route))
        .route("/verify", post(verify_route))
        .route("/events", get(events))
        .merge(crate::inventory::router())
        .merge(crate::artifacts::router())
        .merge(crate::system::router())
        .merge(remote_routes())
        .with_state(state.clone());

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .nest("/api", api)
        .route("/", get(service_index))
        .merge(SwaggerUi::new("/docs").url("/openapi.json", openapi()))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn_with_state(
            state,
            require_admin_key,
        ))
        .layer(axum::middleware::from_fn(add_protocol_header))
}

/// The OpenAPI document served at `/openapi.json`.
fn openapi() -> OpenApi {
    serde_json::from_str(include_str!("openapi.json"))
        .expect("the embedded OpenAPI document is valid JSON")
}

/// Root route: the service exposes only the API and its documentation.
async fn service_index() -> Response {
    success(
        "index",
        json!({
            "name": "wx-dump",
            "docs": "/docs",
            "openapi": "/openapi.json",
            "health": "/api/health",
        }),
    )
}

/// Returns the stable public capability contract used by workbench clients.
async fn capabilities() -> Response {
    success(
        "capabilities",
        json!({
            "apiVersion": "v1",
            "accountOwner": "wx-dump",
            "capabilities": {
                "accounts": true,
                "login": true,
                "loginCallback": true,
                "keepalive": true,
                "accountHealth": true,
                "launchLease": true,
                "search": true,
                "export": true,
                "events": true,
                "loginTasks": true,
                "loginEvents": true,
                "accountMerge": true,
                "accountRebind": true,
                "sessionRecovery": true,
            },
            "version": wx_dump_core::VERSION,
        }),
    )
}
/// Advertises the envelope version on every response, including error and asset ones.
async fn add_protocol_header(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert("x-api-protocol", axum::http::HeaderValue::from_static("1"));
    response
}

/// Middleware enforcing the admin token when one is configured.
///
/// Only `/api/` is guarded. The token is accepted as a header *or* a query parameter
/// because `EventSource` and `<img>` cannot set headers.
async fn require_admin_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(expected) = &state.admin_key else {
        return next.run(request).await;
    };

    if !request.uri().path().starts_with("/api/") {
        return next.run(request).await;
    }

    let supplied = headers
        .get("x-admin-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            let pairs = util::parse_query(request.uri().query().unwrap_or_default());
            util::query_value(&pairs, "key").map(str::to_owned)
        });

    if supplied.as_deref() == Some(expected.as_str()) {
        next.run(request).await
    } else {
        failure(
            "auth",
            "unauthorized",
            "missing or invalid admin key",
            Some("pass the token in the x-admin-key header, or as ?key= for streamed and image responses"),
            StatusCode::UNAUTHORIZED,
        )
    }
}

// ---------------------------------------------------------------------------
// response helpers
// ---------------------------------------------------------------------------

/// Builds the success envelope. `protocol` is stamped here so no handler can forget it.
pub(crate) fn success<T: Serialize>(command: &str, data: T) -> Response {
    Json(json!({
        "ok": true,
        "command": command,
        "version": wx_dump_core::VERSION,
        "protocol": PROTOCOL,
        "data": data,
    }))
    .into_response()
}

pub(crate) fn failure(
    command: &str,
    code: &str,
    message: &str,
    hint: Option<&str>,
    status: StatusCode,
) -> Response {
    let mut error = json!({ "code": code, "message": message });
    if let Some(hint) = hint {
        error["hint"] = Value::String(hint.to_owned());
    }
    (
        status,
        Json(json!({
            "ok": false,
            "command": command,
            "version": wx_dump_core::VERSION,
            "protocol": PROTOCOL,
            "error": error,
        })),
    )
        .into_response()
}

/// A handler-side failure that no engine error models.
pub(crate) fn internal_error(command: &str, message: &str) -> Response {
    failure(
        command,
        "internal_error",
        message,
        None,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

/// Maps an engine error onto an HTTP response.
pub(crate) fn engine_failure(command: &str, err: &wx_dump_core::Error) -> Response {
    let status = match err.code() {
        "invalid_argument" | "invalid_container" | "program_not_found" => StatusCode::BAD_REQUEST,
        "missing_decryption_key" => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    // Same catalogue as the command line: a second table here is how two surfaces drift apart.
    let lang = wx_dump_core::i18n::Lang::resolve(None);
    let hint = err.hint(lang);
    failure(
        command,
        err.code(),
        &err.message(lang),
        hint.as_deref(),
        status,
    )
}

#[cfg(feature = "remote")]
fn remote_failure(command: &str, err: &wx_dump_remote::Error) -> Response {
    let status = match err.code() {
        "invalid_argument" | "unknown_account" => StatusCode::BAD_REQUEST,
        "not_logged_in" | "session_expired" => StatusCode::UNAUTHORIZED,
        "upstream_rejected" => StatusCode::BAD_GATEWAY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let hint = match err {
        wx_dump_remote::Error::SessionExpired(_) | wx_dump_remote::Error::NotLoggedIn(_) => {
            Some("请重新扫码登录 / scan the QR code again")
        }
        _ => None,
    };
    failure(command, err.code(), &err.to_string(), hint, status)
}

#[cfg(not(feature = "remote"))]
fn remote_failure(command: &str, _err: &std::convert::Infallible) -> Response {
    failure(
        command,
        "unsupported",
        "this build was compiled without the remote download feature",
        None,
        StatusCode::NOT_IMPLEMENTED,
    )
}

// ---------------------------------------------------------------------------
// local operations
// ---------------------------------------------------------------------------

/// Version plus the git commit the binary was built from, so support can tell
/// two otherwise identical `1.0.x` builds apart.
fn build_id() -> String {
    let commit = option_env!("WX_DUMP_GIT").unwrap_or("unknown");
    format!("{}+{}", wx_dump_core::VERSION, commit)
}

async fn health(State(state): State<AppState>) -> Response {
    success(
        "health",
        json!({
            "version": wx_dump_core::VERSION,
            "build": build_id(),
            "pid": std::process::id(),
            "exe": std::env::current_exe()
                .ok()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            "target": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "startedAt": state.started_at,
            "uptimeSeconds": now() - state.started_at,
        }),
    )
}

/// Body of `POST /api/decrypt`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecryptBody {
    /// Folder to walk for containers.
    folder: String,
    /// Decryption keys (appids); each container tries them in turn, then a path guess.
    #[serde(default)]
    keys: Vec<String>,
    /// Output directory; defaults to `<workspace>/decrypted`.
    out: Option<String>,
}

/// `POST /api/decrypt` — decrypt every container in a folder, rotating the given keys.
async fn decrypt_folder(State(state): State<AppState>, Json(body): Json<DecryptBody>) -> Response {
    let out_dir = state.resolve_output(body.out.as_deref(), "decrypted");
    let events = state.events.clone();
    let result = tokio::task::spawn_blocking(move || {
        let progress = move |done: usize, total: usize, name: &str| {
            events.publish("info", format!("decrypting {done}/{total}: {name}"));
        };
        wx_dump_core::pipeline::decrypt_folder(
            std::path::Path::new(&body.folder),
            &body.keys,
            std::path::Path::new(&out_dir),
            Some(&progress),
        )
    })
    .await;
    match result {
        Ok(Ok(report)) => {
            state.events.publish(
                "info",
                format!(
                    "decrypted {} file(s), {} plain, {} failed",
                    report.decrypted, report.plain, report.failed
                ),
            );
            success("decrypt", report)
        }
        Ok(Err(err)) => engine_failure("decrypt", &err),
        Err(err) => internal_error("decrypt", &err.to_string()),
    }
}

async fn config(State(state): State<AppState>) -> Response {
    let storage = remote_paths().0;
    let (remote_found, remote_path) = remote_status();
    success(
        "config",
        json!({
            "configDir": remote_paths().1,
            "storageDir": storage,
            "workspace": state.workspace,
            "remoteFound": remote_found,
            "remotePath": remote_path,
            "searchRoots": wx_dump_core::discover::default_roots()
                .into_iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>(),
        }),
    )
}

/// Returns `(remote_store, config_dir)` as strings, tolerating an unavailable home.
pub(crate) fn remote_paths() -> (String, String) {
    #[cfg(feature = "remote")]
    {
        let config = wx_dump_remote::Store::open()
            .map(|store| store.root().display().to_string())
            .unwrap_or_default();
        let parent = std::path::Path::new(&config)
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        (config, parent)
    }
    #[cfg(not(feature = "remote"))]
    {
        (String::new(), String::new())
    }
}

/// Returns `(found, path)` describing the native remote store.
pub(crate) fn remote_status() -> (bool, Option<String>) {
    #[cfg(feature = "remote")]
    {
        match wx_dump_remote::Store::open() {
            Ok(store) => (true, Some(store.root().display().to_string())),
            Err(_) => (false, None),
        }
    }
    #[cfg(not(feature = "remote"))]
    {
        (false, None)
    }
}

#[derive(Debug, Deserialize)]
struct ScanQuery {
    appid: Option<String>,
    limit: Option<usize>,
}

async fn scan_programs(State(state): State<AppState>, Query(query): Query<ScanQuery>) -> Response {
    state
        .events
        .publish("info", "scanning the local WeChat data directories");
    let appid = query.appid.clone();
    let limit = query.limit;
    let result = tokio::task::spawn_blocking(move || scan(None, appid.as_deref(), limit)).await;

    match result {
        Ok(Ok(programs)) => {
            state.events.publish(
                "info",
                format!("scan finished: {} program(s)", programs.len()),
            );
            success("scan", json!({ "programs": programs }))
        }
        Ok(Err(err)) => engine_failure("scan", &err),
        Err(err) => failure(
            "scan",
            "internal_error",
            &format!("the scan task failed: {err}"),
            None,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

#[derive(Debug, Deserialize)]
struct InspectBody {
    #[serde(default)]
    paths: Vec<String>,
    wxid: Option<String>,
}

async fn inspect_containers(
    State(state): State<AppState>,
    Json(body): Json<InspectBody>,
) -> Response {
    if body.paths.is_empty() {
        return failure(
            "inspect",
            "invalid_argument",
            "paths must contain at least one entry",
            None,
            StatusCode::BAD_REQUEST,
        );
    }
    let paths: Vec<PathBuf> = body.paths.iter().map(PathBuf::from).collect();
    let wxid = body.wxid.clone();
    let result = tokio::task::spawn_blocking(move || inspect(&paths, wxid.as_deref())).await;

    match result {
        Ok(Ok(containers)) => {
            state.events.publish(
                "info",
                format!("inspected {} container(s)", containers.len()),
            );
            success("inspect", json!({ "containers": containers }))
        }
        Ok(Err(err)) => engine_failure("inspect", &err),
        Err(err) => failure(
            "inspect",
            "internal_error",
            &format!("the inspect task failed: {err}"),
            None,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct UnpackOptionsBody {
    keep_raw: Option<bool>,
    decompile_wxml: Option<bool>,
    rewrite_requires: Option<bool>,
    prune: Option<bool>,
    synthesize: Option<bool>,
    plugin_clean: Option<bool>,
    plugins: Option<String>,
    wxss_suffix: Option<String>,
    auto_fix: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnpackBody {
    #[serde(default)]
    paths: Vec<String>,
    appid: Option<String>,
    version: Option<String>,
    out: Option<String>,
    wxid: Option<String>,
    main: Option<String>,
    clean: Option<bool>,
    #[serde(default)]
    options: UnpackOptionsBody,
    beautify: Option<FormatOptions>,
}

async fn unpack_request(State(state): State<AppState>, Json(body): Json<UnpackBody>) -> Response {
    let has_paths = !body.paths.is_empty();
    let has_appid = body.appid.as_deref().is_some_and(|a| !a.trim().is_empty());
    if !has_paths && !has_appid {
        return failure(
            "unpack",
            "invalid_argument",
            "provide `paths`, or `appid` to locate the package automatically",
            None,
            StatusCode::BAD_REQUEST,
        );
    }

    let default_name = body
        .appid
        .as_deref()
        .map(|a| a.trim().to_owned())
        .or_else(|| {
            body.paths.first().and_then(|p| {
                PathBuf::from(p)
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
            })
        })
        .unwrap_or_else(|| "project".to_owned());
    let out_dir = state.resolve_output(body.out.as_deref(), &default_name);

    let source = if has_appid {
        Source::AppId {
            appid: body.appid.clone().unwrap_or_default().trim().to_owned(),
            version: body.version.clone(),
            roots: None,
        }
    } else {
        Source::Paths(body.paths.iter().map(PathBuf::from).collect())
    };

    let mut request = UnpackRequest::new(source, out_dir.clone());
    request.wxid = body.wxid.clone();
    request.main = body.main.clone();
    request.clean = body.clean.unwrap_or(true);
    request.options = build_options(&body.options);
    request.options.format = body.beautify.clone();
    if has_paths {
        request.manifest = wx_dump_core::pipeline::find_manifest(
            &body.paths.iter().map(PathBuf::from).collect::<Vec<_>>(),
        );
    }

    state
        .events
        .publish("info", format!("unpacking into {}", out_dir.display()));

    // Per-container progress reaches API consumers through the event stream.
    {
        let events = state.events.clone();
        request.progress = Some(std::sync::Arc::new(move |index, total, name| {
            events.publish("info", format!("reconstructing {index}/{total}: {name}"));
        }));
    }

    match tokio::task::spawn_blocking(move || wx_dump_core::pipeline::unpack_grouped(&request))
        .await
    {
        // One program keeps the historical shape: the report itself is the payload.
        Ok(Ok(mut reports)) if reports.len() == 1 => {
            let report = reports.remove(0);
            publish_report(&state, &report);
            success("unpack", report)
        }
        // A selection spanning several programs: one project per appid.
        Ok(Ok(reports)) => {
            for report in &reports {
                publish_report(&state, report);
            }
            success("unpack", serde_json::json!({ "projects": reports }))
        }
        Ok(Err(err)) => engine_failure("unpack", &err),
        Err(err) => failure(
            "unpack",
            "internal_error",
            &format!("the unpack task failed: {err}"),
            None,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

pub(crate) fn publish_report(state: &AppState, report: &wx_dump_core::BuildReport) {
    state.events.publish(
        "info",
        format!(
            "unpack finished: {} file(s), {} warning(s)",
            report.total_files(),
            report.warnings.len()
        ),
    );
    for note in report.notes.iter().take(12) {
        state.events.publish("info", note.clone());
    }
    for warning in report.warnings.iter().take(12) {
        state.events.publish("warn", warning.clone());
    }
}

fn build_options(body: &UnpackOptionsBody) -> BuildOptions {
    let auto_fix = body.auto_fix.unwrap_or(true);
    BuildOptions {
        keep_raw: body.keep_raw.unwrap_or(true),
        decompile_wxml: body.decompile_wxml.unwrap_or(true),
        rewrite_requires: body.rewrite_requires.unwrap_or(true),
        prune: auto_fix && body.prune.unwrap_or(true),
        synthesize: auto_fix && body.synthesize.unwrap_or(true),
        plugin_clean: auto_fix && body.plugin_clean.unwrap_or(true),
        plugins_mode: match body.plugins.as_deref() {
            Some("placeholder") => PluginsMode::Placeholder,
            Some("strip") => PluginsMode::Strip,
            _ => PluginsMode::Keep,
        },
        wxss_suffix: body.wxss_suffix.clone().unwrap_or_default(),
        ..BuildOptions::default()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBody {
    #[serde(default)]
    paths: Vec<String>,
    out: Option<String>,
    wxid: Option<String>,
    auto_inflate: Option<bool>,
}

async fn raw_dump(State(state): State<AppState>, Json(body): Json<RawBody>) -> Response {
    if body.paths.is_empty() {
        return failure(
            "raw",
            "invalid_argument",
            "paths must contain at least one entry",
            None,
            StatusCode::BAD_REQUEST,
        );
    }
    let out_dir = state.resolve_output(body.out.as_deref(), "raw");
    let paths: Vec<PathBuf> = body.paths.iter().map(PathBuf::from).collect();
    let wxid = body.wxid.clone();
    let auto_inflate = body.auto_inflate.unwrap_or(false);

    match tokio::task::spawn_blocking(move || {
        raw_extract(&paths, &out_dir, wxid.as_deref(), auto_inflate)
    })
    .await
    {
        Ok(Ok(report)) => {
            state.events.publish(
                "info",
                format!("dumped {} file(s) to {}", report.files, report.out_dir),
            );
            success("raw", report)
        }
        Ok(Err(err)) => engine_failure("raw", &err),
        Err(err) => failure(
            "raw",
            "internal_error",
            &format!("the extraction task failed: {err}"),
            None,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BeautifyBody {
    dir: String,
    #[serde(default)]
    options: Option<FormatOptions>,
}

/// Request body of `POST /api/verify`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyBody {
    #[serde(default)]
    dir: String,
    /// Run a real JavaScript syntax check when Node is available.
    #[serde(default)]
    node: bool,
}

/// `POST /api/verify`
///
/// Answers "would the DevTools compile this project", which no other endpoint can: export
/// reports what it wrote, not whether the result is coherent.
async fn verify_route(State(state): State<AppState>, Json(body): Json<VerifyBody>) -> Response {
    if body.dir.trim().is_empty() {
        return failure(
            "verify",
            "invalid_argument",
            "dir is required",
            None,
            StatusCode::BAD_REQUEST,
        );
    }
    let dir = state.resolve_input(&body.dir);
    if !dir.is_dir() {
        return failure(
            "verify",
            "not_found",
            &format!("{} is not a directory", dir.display()),
            None,
            StatusCode::NOT_FOUND,
        );
    }
    let node = body.node;

    match tokio::task::spawn_blocking(move || {
        let mut report = wx_dump_core::verify::verify_project(
            &dir,
            &wx_dump_core::verify::VerifyOptions::default(),
        )?;
        if node {
            match wx_dump_core::verify::node_syntax_check(&dir) {
                Ok(failures) => {
                    wx_dump_core::pipeline::merge_syntax_failures(&mut report, &failures);
                }
                Err(err) => report.warnings.push(wx_dump_core::verify::Issue {
                    code: "node_unavailable".to_owned(),
                    path: dir.display().to_string(),
                    message: format!("the JavaScript syntax check was skipped: {err}"),
                }),
            }
        }
        Ok::<_, wx_dump_core::Error>(report)
    })
    .await
    {
        Ok(Ok(report)) => {
            state.events.publish(
                "info",
                format!(
                    "verify: {} error(s), {} warning(s)",
                    report.errors.len(),
                    report.warnings.len()
                ),
            );
            success("verify", report)
        }
        Ok(Err(err)) => engine_failure("verify", &err),
        Err(err) => internal_error("verify", &err.to_string()),
    }
}

async fn beautify_tree_route(
    State(state): State<AppState>,
    Json(body): Json<BeautifyBody>,
) -> Response {
    let dir = state.resolve_input(&body.dir);
    if body.dir.trim().is_empty() {
        return failure(
            "beautify",
            "invalid_argument",
            "dir is required",
            None,
            StatusCode::BAD_REQUEST,
        );
    }
    let options = body.options.unwrap_or_default();
    match tokio::task::spawn_blocking(move || beautify_tree(&dir, &options)).await {
        Ok(Ok(report)) => {
            state.events.publish(
                "info",
                format!("beautified {} file(s)", report.formatted.len()),
            );
            success("beautify", report)
        }
        Ok(Err(err)) => engine_failure("beautify", &err),
        Err(err) => failure(
            "beautify",
            "internal_error",
            &format!("the beautify task failed: {err}"),
            None,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

// ---------------------------------------------------------------------------
// events
// ---------------------------------------------------------------------------

async fn events(
    State(state): State<AppState>,
) -> Sse<impl futures_core::Stream<Item = Result<SseEvent, Infallible>>> {
    // Lagged messages are dropped rather than closing the stream: the drawer is a progress
    // log, not an audit trail.
    let stream = crate::events::UntilClosed::new(
        tokio_stream::wrappers::BroadcastStream::new(state.events.subscribe()).filter_map(
            |result| match result {
                Ok(event) => Some(Ok(SseEvent::default()
                    .data(serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_owned())))),
                Err(_) => None,
            },
        ),
        state.events.closed_handle(),
    );
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// App Store bridge
// ---------------------------------------------------------------------------

#[cfg(feature = "remote")]
fn remote_routes() -> Router<AppState> {
    Router::new()
        .route("/ilink/status", get(ilink_status))
        .route("/ilink/account/launch-context", get(ilink_launch_context))
        .route("/ilink/account/launch-lease", get(ilink_launch_lease))
        .route(
            "/ilink/account/launch-lease/redeem",
            post(ilink_redeem_launch_lease),
        )
        .route("/ilink/channels", get(ilink_channels))
        .route("/ilink/accounts", get(ilink_accounts))
        .route("/ilink/accounts/health", get(ilink_accounts_health))
        .route("/ilink/account", delete(ilink_account_delete))
        .route("/ilink/account/select", post(ilink_account_select))
        .route("/ilink/account/merge", post(ilink_account_merge))
        .route("/ilink/account/keepalive", post(ilink_account_keepalive))
        .route(
            "/ilink/account/{identity}/health",
            get(ilink_account_health),
        )
        .route(
            "/ilink/account/{identity}/recover",
            post(ilink_account_recover),
        )
        .route("/ilink/transfer", post(ilink_transfer))
        .route("/ilink/account/{openid}", delete(ilink_account_delete_one))
        .route("/ilink/login/qr", post(ilink_login_qr))
        .route("/ilink/login/check", post(ilink_login_check))
        .route(
            "/ilink/login/{session}",
            get(ilink_login_status).delete(ilink_login_cancel),
        )
        .route("/ilink/qr.svg", get(ilink_qr_svg))
        .route("/ilink/recent", get(ilink_recent))
        .route("/ilink/info", post(ilink_info))
        .route("/ilink/download", post(ilink_download))
        .route("/ilink/icons/{name}", get(ilink_icon))
}

#[cfg(not(feature = "remote"))]
fn remote_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "remote")]
mod remote_impl {
    use super::*;
    use base64::Engine as _;
    use wx_dump_remote::{DownloadOptions, DownloadReport, Remote};

    /// Every handler opens the store; it is a directory handle plus a one-time legacy import.
    pub(super) fn client() -> Result<Remote, wx_dump_remote::Error> {
        Remote::open()
    }

    /// A one-time launch lease is redeemed to obtain the selected account's
    /// short-lived launch context. The token is bound to the selection revision
    /// and consumed on first use.
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct RedeemLeaseBody {
        token: String,
    }

    const LEASE_TTL_SECONDS: i64 = 30;

    fn lease_token() -> String {
        let mut bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Prunes expired leases while holding the lock, returning the count kept.
    fn prune_leases(leases: &mut std::collections::HashMap<String, crate::state::LaunchLease>) {
        let current = now();
        leases.retain(|_, lease| lease.expires_at >= current);
    }

    /// Inserts a fresh lease into the state, pruning expired entries first.
    fn store_lease(state: &AppState, identity: &str, revision: &str, expires_at: i64) -> String {
        let token = lease_token();
        let mut leases = state.launch_leases.lock().unwrap();
        prune_leases(&mut leases);
        leases.insert(
            token.clone(),
            crate::state::LaunchLease {
                identity: identity.to_owned(),
                selection_revision: revision.to_owned(),
                expires_at,
            },
        );
        token
    }

    /// Removes and validates a one-time lease. A missing, consumed or expired
    /// lease returns `None`; the caller answers with `410 Gone`.
    fn take_lease(state: &AppState, token: &str) -> Option<crate::state::LaunchLease> {
        let mut leases = state.launch_leases.lock().ok()?;
        prune_leases(&mut leases);
        leases.remove(token.trim())
    }

    /// Builds the short-lived launch context for a redeemed lease, rejecting
    /// any selection change since the lease was issued.
    fn lease_launch_context(
        account: &wx_dump_remote::Account,
        revision: &str,
        lease: &crate::state::LaunchLease,
    ) -> Result<Value, wx_dump_remote::Error> {
        if revision != lease.selection_revision || account.effective_identity() != lease.identity {
            return Err(wx_dump_remote::Error::Protocol(
                "launch lease selection changed".to_owned(),
            ));
        }
        let session = account.session.clone().ok_or_else(|| {
            wx_dump_remote::Error::SessionExpired("selected account has no session".to_owned())
        })?;
        Ok(json!({
            "identity": account.effective_identity(),
            "provider": account.provider.id(),
            "selectionRevision": revision,
            "expiresAt": session.credentials.as_ref().map(|c| c.expires_at).unwrap_or(0),
            "account": account,
        }))
    }

    /// Issues a short-lived, one-time launch lease for the current selected account.
    pub(super) async fn launch_lease(State(state): State<AppState>) -> Response {
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            let (account, _, revision) = remote.store().versioned_snapshot()?;
            let account = account.ok_or_else(|| {
                wx_dump_remote::Error::NotLoggedIn("no selected account".to_owned())
            })?;
            if account.state != wx_dump_remote::AccountState::Online || account.session.is_none() {
                return Err(wx_dump_remote::Error::SessionExpired(
                    "selected account is not online".to_owned(),
                ));
            }
            let identity = account.effective_identity().to_owned();
            let provider = account.provider.id();
            let expires_at = now() + LEASE_TTL_SECONDS;
            let token = store_lease(&state, &identity, &revision, expires_at);
            Ok(json!({
                "lease": token,
                "identity": identity,
                "provider": provider,
                "selectionRevision": revision,
                "expiresAt": expires_at,
            }))
        })
        .await
        {
            Ok(Ok(data)) => success("ilink launch lease", data),
            Ok(Err(err)) => remote_failure("ilink launch lease", &err),
            Err(err) => internal_error("ilink launch lease", &err.to_string()),
        }
    }

    /// Redeems a launch lease once, returning the launch context only when the
    /// selected account and its selection revision still match the lease.
    pub(super) async fn redeem_launch_lease(
        State(state): State<AppState>,
        Json(body): Json<RedeemLeaseBody>,
    ) -> Response {
        let Some(lease) = take_lease(&state, &body.token) else {
            return failure(
                "ilink launch lease redeem",
                "invalid_lease",
                "lease is missing or already consumed",
                None,
                StatusCode::GONE,
            );
        };
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            let (account, _, revision) = remote.store().versioned_snapshot()?;
            let account = account.ok_or_else(|| {
                wx_dump_remote::Error::NotLoggedIn("no selected account".to_owned())
            })?;
            lease_launch_context(&account, &revision, &lease)
        })
        .await
        {
            Ok(Ok(data)) => success("ilink launch lease redeem", data),
            Ok(Err(err)) => remote_failure("ilink launch lease redeem", &err),
            Err(err) => internal_error("ilink launch lease redeem", &err.to_string()),
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct TransferBody {
        appid: String,
        cgi_path: String,
        request: String,
        retry_on_expiry: Option<bool>,
    }

    #[cfg(test)]
    mod lease_tests {
        use super::*;
        use wx_dump_remote::account::AccountState;
        use wx_dump_remote::{Account, Session};

        fn fixture_account(identity: &str) -> Account {
            let mut account = Account::default();
            account.identity = identity.to_owned();
            account.state = AccountState::Online;
            account.session = Some(Session::default());
            account
        }

        #[test]
        fn lease_is_one_time_and_bound_to_selection_revision() {
            let state = AppState::new(None, None).unwrap();
            let account = fixture_account("pcmgr:42");
            let token = store_lease(&state, "pcmgr:42", "rev-1", now() + 30);
            assert_eq!(state.launch_leases.lock().unwrap().len(), 1);

            let lease = take_lease(&state, &token).expect("first redeem succeeds");
            assert_eq!(lease.selection_revision, "rev-1");
            assert_eq!(lease.identity, "pcmgr:42");
            assert!(
                take_lease(&state, &token).is_none(),
                "second redeem is rejected"
            );
            assert!(state.launch_leases.lock().unwrap().is_empty());

            let context = lease_launch_context(&account, "rev-1", &lease).unwrap();
            assert_eq!(context["identity"], json!("pcmgr:42"));
            assert_eq!(context["selectionRevision"], json!("rev-1"));
            assert!(context["account"]["session"].is_object());
        }

        #[test]
        fn lease_rejects_selection_change_and_missing_session() {
            let state = AppState::new(None, None).unwrap();
            let token = store_lease(&state, "pcmgr:42", "rev-1", now() + 30);
            let lease = take_lease(&state, &token).unwrap();
            let account = fixture_account("pcmgr:42");
            assert!(
                lease_launch_context(&account, "rev-2", &lease).is_err(),
                "revision changed"
            );
            let other = fixture_account("pcmgr:99");
            assert!(
                lease_launch_context(&other, "rev-1", &lease).is_err(),
                "identity changed"
            );
            let mut no_session = fixture_account("pcmgr:42");
            no_session.session = None;
            assert!(
                lease_launch_context(&no_session, "rev-1", &lease).is_err(),
                "no session"
            );
        }

        #[test]
        fn expired_leases_are_pruned() {
            let state = AppState::new(None, None).unwrap();
            let fresh = store_lease(&state, "pcmgr:42", "rev-1", now() + 30);
            let stale = store_lease(&state, "pcmgr:42", "rev-1", now() - 1);
            assert!(
                take_lease(&state, &stale).is_none(),
                "expired lease is gone"
            );
            assert!(
                take_lease(&state, &fresh).is_some(),
                "fresh lease survives pruning"
            );
        }

        #[test]
        fn lease_tokens_are_unique() {
            let state = AppState::new(None, None).unwrap();
            let a = store_lease(&state, "pcmgr:42", "rev-1", now() + 30);
            let b = store_lease(&state, "pcmgr:42", "rev-1", now() + 30);
            assert_ne!(a, b);
            assert_eq!(a.len(), 64);
        }
    }

    pub(super) async fn transfer(
        State(state): State<AppState>,
        Json(body): Json<TransferBody>,
    ) -> Response {
        if body.appid.trim().is_empty() || body.cgi_path.trim().is_empty() {
            return failure(
                "ilink transfer",
                "invalid_argument",
                "appid and cgiPath are required",
                None,
                StatusCode::BAD_REQUEST,
            );
        }
        let request = match base64::engine::general_purpose::STANDARD.decode(body.request.trim()) {
            Ok(value) => value,
            Err(err) => {
                return failure(
                    "ilink transfer",
                    "invalid_argument",
                    &format!("request is not valid base64: {err}"),
                    None,
                    StatusCode::BAD_REQUEST,
                )
            }
        };
        let appid = body.appid;
        let cgi_path = body.cgi_path;
        let retry = body.retry_on_expiry.unwrap_or(true);
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            let execute = |remote: &Remote| {
                let account = remote.resolve_account()?;
                state.record_appid(&account.effective_identity(), &appid);
                let session = account.session.as_ref().ok_or_else(|| {
                    wx_dump_remote::Error::SessionExpired(
                        "selected account has no session".to_owned(),
                    )
                })?;
                if !session.is_usable() {
                    return Err(wx_dump_remote::Error::SessionExpired(
                        "the stored session has no usable iLink keys; sign in again".to_owned(),
                    ));
                }
                wx_dump_remote::Wxa::new(session).transfer_raw(&appid, &cgi_path, &request)
            };
            match execute(&remote) {
                Ok(raw) => Ok(raw),
                Err(first)
                    if retry && matches!(first, wx_dump_remote::Error::SessionExpired(_)) =>
                {
                    let was_usable = remote
                        .account()
                        .ok()
                        .flatten()
                        .and_then(|account| account.session)
                        .is_some_and(|session| session.is_usable());
                    remote.keepalive_current().map_err(|err| {
                        wx_dump_remote::Error::SessionExpired(format!(
                            "transfer failed and keepalive did not restore the session: {err}"
                        ))
                    })?;
                    if was_usable {
                        remote.rebuild_ilink_session().map_err(|err| {
                            wx_dump_remote::Error::SessionExpired(format!(
                                "transfer failed and rebuilding the iLink session failed: {err}"
                            ))
                        })?;
                    }
                    match execute(&remote) {
                        Ok(raw) => Ok(raw),
                        Err(second)
                            if matches!(second, wx_dump_remote::Error::SessionExpired(_)) =>
                        {
                            Err(second)
                        }
                        Err(second) => Err(wx_dump_remote::Error::Protocol(format!(
                            "transfer failed after keepalive: {first}; {second}"
                        ))),
                    }
                }
                Err(err) => Err(err),
            }
        })
        .await
        {
            Ok(Ok(raw)) => success(
                "ilink transfer",
                json!({ "response": base64::engine::general_purpose::STANDARD.encode(raw) }),
            ),
            Ok(Err(err)) => remote_failure("ilink transfer", &err),
            Err(err) => internal_error("ilink transfer", &err.to_string()),
        }
    }
    /// The one remembered account, in the shape every caller reads.
    /// The one remembered account, in the shape every caller reads. `null` when none.
    fn account_json(account: &wx_dump_remote::Account, current: bool) -> Value {
        let mut out = json!({
            "nickName": account.nick_name,
            "avatar": account.avatar,
            "status": account.state.label(false),
            "statusEn": account.state.label(true),
            "online": account.state == wx_dump_remote::AccountState::Online,
            "openid": account.openid,
            // The channel the account was signed in on, and the identity it is keyed by.
            // App Store accounts report `appstore:<openid>`, so old callers see no change.
            "provider": account.provider.id(),
            "providerName": account.provider.name(),
            "identity": account.effective_identity(),
            "lastRefreshAt": account.last_refresh_at,
            "lastCheckedAt": account.last_checked_at,
            "nextCheckAt": account.next_check_at,
            "updatedAt": account.updated_at,
            "current": current,
        });
        if let Some(heartbeat) = account_heartbeat_json(account) {
            out["heartbeat"] = heartbeat;
        }
        out
    }

    /// Heartbeat state for a subscribed App Store / GameAssist account, when
    /// the account is alive and carries a bound device guid.
    fn account_heartbeat_json(account: &wx_dump_remote::Account) -> Option<Value> {
        if account.state == wx_dump_remote::AccountState::Stale {
            return None;
        }
        let product = match account.provider {
            wx_dump_remote::Channel::Appstore => "appstore",
            wx_dump_remote::Channel::GameAssist => "gameassist",
            _ => return None,
        };
        let guid = account
            .session
            .as_ref()
            .and_then(|session| session.credentials.as_ref())
            .map(|credentials| credentials.device_guid.trim())
            .unwrap_or("");
        if guid.is_empty() {
            return None;
        }
        let status = wx_dump_remote::lookup_device_subscription(product, guid)?;
        let mut heartbeat = serde_json::Map::new();
        heartbeat.insert("connected".to_owned(), json!(status.connected));
        heartbeat.insert(
            "interval_seconds".to_owned(),
            json!(status.interval_seconds),
        );
        if status.last_ping_at != 0 {
            heartbeat.insert("last_ping_at".to_owned(), json!(status.last_ping_at));
        }
        if status.next_ping_at != 0 {
            heartbeat.insert("next_ping_at".to_owned(), json!(status.next_ping_at));
        }
        Some(Value::Object(heartbeat))
    }

    /// Every login channel, in display order. The desktop UI builds its channel picker
    /// from this list, so a new channel appears without a UI change.
    pub(super) async fn channels() -> Response {
        let items: Vec<Value> = wx_dump_remote::Channel::all()
            .iter()
            .map(|channel| {
                json!({
                    "id": channel.id(),
                    "name": channel.name(),
                    "available": channel.available(),
                    "default": *channel == wx_dump_remote::Channel::default(),
                })
            })
            .collect();
        success("ilink channels", json!({ "channels": items }))
    }

    /// Reads a `product` / `channel` field, naming the valid values when it is wrong.
    fn parse_channel(value: &str) -> Result<wx_dump_remote::Channel, String> {
        wx_dump_remote::Channel::from_id(value.trim()).ok_or_else(|| {
            let known: Vec<&str> = wx_dump_remote::Channel::all()
                .iter()
                .map(|channel| channel.id())
                .collect();
            format!(
                "unknown channel `{value}`; use one of: {}",
                known.join(", ")
            )
        })
    }

    /// Reads the optional `provider` filter, naming the valid values when it is wrong.
    fn parse_provider(
        value: Option<&str>,
    ) -> std::result::Result<Option<wx_dump_remote::Channel>, String> {
        value.map(parse_channel).transpose()
    }

    fn account_row(
        account: &wx_dump_remote::Account,
        current: Option<&wx_dump_remote::Account>,
    ) -> Value {
        account_json(
            account,
            current.is_some_and(|selected| selected.same_person(account)),
        )
    }

    // Read the selected account once per response. Empty openids are not identities,
    // and a read error is not an empty account list.
    fn public_accounts() -> Result<(Value, Vec<Value>, bool, String), wx_dump_remote::Error> {
        let remote = client()?;
        let (current, rows, revision) = remote.store().versioned_snapshot()?;
        let stale = current
            .as_ref()
            .is_some_and(|account| account.state == wx_dump_remote::AccountState::Stale);
        let accounts = rows
            .iter()
            .map(|a| account_row(a, current.as_ref()))
            .collect();
        let selected = current
            .as_ref()
            .map(|account| account_json(account, true))
            .unwrap_or(Value::Null);
        Ok((selected, accounts, stale, revision))
    }

    pub(super) async fn status() -> Response {
        match tokio::task::spawn_blocking(public_accounts).await {
            Ok(Ok((current, accounts, stale, revision))) => {
                let (active, connected, interval_seconds, timeout_seconds) =
                    wx_dump_remote::device_subscription_summary();
                success(
                    "ilink status",
                    json!({
                        "implementation": "native",
                        "account": current,
                        "selectionRevision": revision,
                        "accounts": accounts,
                        "subscriptions": {
                            "active": active,
                            "connected": connected,
                            "interval_seconds": interval_seconds,
                            "timeout_seconds": timeout_seconds,
                        },
                        "warnings": if stale {
                            vec!["登录已过期，请重新扫码登录".to_owned()]
                        } else {
                            Vec::new()
                        },
                    }),
                )
            }
            Ok(Err(err)) => remote_failure("ilink status", &err),
            Err(err) => internal_error("ilink status", &err.to_string()),
        }
    }

    /// Returns the current account context required by the host launcher.
    /// The storage layout remains private to wx-dump. The response is scoped to
    /// the selected account and carries the selection revision for stale checks.
    pub(super) async fn launch_context() -> Response {
        match tokio::task::spawn_blocking(|| {
            let remote = client()?;
            let (account, _, revision) = remote.store().versioned_snapshot()?;
            let account = account.ok_or_else(|| {
                wx_dump_remote::Error::NotLoggedIn("no selected account".to_owned())
            })?;
            if account.state != wx_dump_remote::AccountState::Online {
                return Err(wx_dump_remote::Error::SessionExpired(
                    "selected account is not online".to_owned(),
                ));
            }
            let session = account.session.clone().ok_or_else(|| {
                wx_dump_remote::Error::SessionExpired("selected account has no session".to_owned())
            })?;
            Ok::<_, wx_dump_remote::Error>(json!({
                "identity": account.effective_identity(),
                "provider": account.provider.id(),
                "selectionRevision": revision,
                "expiresAt": session.credentials.as_ref().map(|c| c.expires_at).unwrap_or(0),
                "account": account,
            }))
        })
        .await
        {
            Ok(Ok(data)) => success("ilink account launch-context", data),
            Ok(Err(err)) => remote_failure("ilink account launch-context", &err),
            Err(err) => internal_error("ilink account launch-context", &err.to_string()),
        }
    }
    /// Public health of one remembered account, including expiry and failure details.
    pub(super) async fn account_health(
        Path(identity): Path<String>,
        Query(query): Query<HealthQuery>,
    ) -> Response {
        let identity = identity.trim().to_owned();
        if identity.is_empty() {
            return failure(
                "ilink account health",
                "invalid_argument",
                "identity is required",
                None,
                StatusCode::BAD_REQUEST,
            );
        }
        let provider = match parse_provider(query.provider.as_deref()) {
            Ok(provider) => provider,
            Err(message) => {
                return failure(
                    "ilink account health",
                    "invalid_argument",
                    &message,
                    None,
                    StatusCode::BAD_REQUEST,
                )
            }
        };
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.health_in(provider, &identity)
        })
        .await
        {
            Ok(Ok(Some(health))) => success("ilink account health", health),
            Ok(Ok(None)) => failure(
                "ilink account health",
                "unknown_account",
                "no remembered account with that identity",
                None,
                StatusCode::NOT_FOUND,
            ),
            Ok(Err(err)) => remote_failure("ilink account health", &err),
            Err(err) => internal_error("ilink account health", &err.to_string()),
        }
    }

    /// Public health of every remembered account.
    pub(super) async fn accounts_health() -> Response {
        match tokio::task::spawn_blocking(|| {
            let remote = client()?;
            let list = remote.health_all()?;
            Ok::<_, wx_dump_remote::Error>(list)
        })
        .await
        {
            Ok(Ok(list)) => success("ilink accounts health", json!({ "accounts": list })),
            Ok(Err(err)) => remote_failure("ilink accounts health", &err),
            Err(err) => internal_error("ilink accounts health", &err.to_string()),
        }
    }

    /// Restores the session checkpoint saved before the latest rotation.
    pub(super) async fn account_recover(
        Path(identity): Path<String>,
        Json(body): Json<RecoverBody>,
    ) -> Response {
        let identity = identity.trim().to_owned();
        if identity.is_empty() {
            return failure(
                "ilink account recover",
                "invalid_argument",
                "identity is required",
                None,
                StatusCode::BAD_REQUEST,
            );
        }
        let provider = match parse_provider(body.provider.as_deref()) {
            Ok(provider) => provider,
            Err(message) => {
                return failure(
                    "ilink account recover",
                    "invalid_argument",
                    &message,
                    None,
                    StatusCode::BAD_REQUEST,
                )
            }
        };
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.restore_checkpoint_in(provider, &identity)
        })
        .await
        {
            Ok(Ok(Some(account))) => success(
                "ilink account recover",
                json!({ "recovered": true, "account": account_json(&account, true) }),
            ),
            Ok(Ok(None)) => failure(
                "ilink account recover",
                "unknown_account",
                "no remembered account with that identity",
                None,
                StatusCode::NOT_FOUND,
            ),
            Ok(Err(err)) => remote_failure("ilink account recover", &err),
            Err(err) => internal_error("ilink account recover", &err.to_string()),
        }
    }

    /// Merges a duplicate source account's authorization into a target on the same channel.
    pub(super) async fn account_merge(Json(body): Json<MergeBody>) -> Response {
        let Some(source) = body
            .source
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
        else {
            return failure(
                "ilink account merge",
                "invalid_argument",
                "source identity is required",
                None,
                StatusCode::BAD_REQUEST,
            );
        };
        let Some(target) = body
            .target
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
        else {
            return failure(
                "ilink account merge",
                "invalid_argument",
                "target identity is required",
                None,
                StatusCode::BAD_REQUEST,
            );
        };
        let source_provider = match parse_provider(body.source_provider.as_deref()) {
            Ok(provider) => provider,
            Err(message) => {
                return failure(
                    "ilink account merge",
                    "invalid_argument",
                    &message,
                    None,
                    StatusCode::BAD_REQUEST,
                )
            }
        };
        let target_provider = match parse_provider(body.target_provider.as_deref()) {
            Ok(provider) => provider,
            Err(message) => {
                return failure(
                    "ilink account merge",
                    "invalid_argument",
                    &message,
                    None,
                    StatusCode::BAD_REQUEST,
                )
            }
        };
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            let merged =
                remote.merge_account_in(source_provider, &source, target_provider, &target)?;
            let current = remote.store().account()?;
            Ok::<_, wx_dump_remote::Error>((merged, current))
        })
        .await
        {
            Ok(Ok((merged, current))) => success(
                "ilink account merge",
                json!({
                    "merged": true,
                    "account": account_row(&merged, current.as_ref()),
                }),
            ),
            Ok(Err(err)) => remote_failure("ilink account merge", &err),
            Err(err) => internal_error("ilink account merge", &err.to_string()),
        }
    }

    pub(super) async fn account_delete() -> Response {
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.delete_account()
        })
        .await
        {
            Ok(Ok(())) => success("ilink account delete", json!({ "deleted": true })),
            Ok(Err(err)) => remote_failure("ilink account delete", &err),
            Err(err) => internal_error("ilink account delete", &err.to_string()),
        }
    }

    /// Every remembered account, newest first, with the current one flagged.
    pub(super) async fn accounts() -> Response {
        match tokio::task::spawn_blocking(public_accounts).await {
            Ok(Ok((_, items, _, _))) => success("ilink accounts", json!({ "accounts": items })),
            Ok(Err(err)) => remote_failure("ilink accounts", &err),
            Err(err) => internal_error("ilink accounts", &err.to_string()),
        }
    }

    /// Selects which remembered account is current.
    pub(super) async fn account_select(Json(body): Json<SelectAccountBody>) -> Response {
        let wanted = body
            .identity
            .or(body.openid)
            .unwrap_or_default()
            .trim()
            .to_owned();
        if wanted.is_empty() {
            return failure(
                "ilink account select",
                "invalid_argument",
                "identity is required",
                None,
                StatusCode::BAD_REQUEST,
            );
        }
        let provider = match parse_provider(body.provider.as_deref()) {
            Ok(provider) => provider,
            Err(message) => {
                return failure(
                    "ilink account select",
                    "invalid_argument",
                    &message,
                    None,
                    StatusCode::BAD_REQUEST,
                )
            }
        };
        // The value is the stored identity (`appstore:<openid>`) or a bare openid;
        // the store accepts both, so no prefix surgery happens here.
        let identity = wanted;
        let response_identity = identity.clone();
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.select_account_in(provider, &identity)
        })
        .await
        {
            Ok(Ok(true)) => success(
                "ilink account select",
                json!({ "selected": true, "openid": response_identity.clone(), "identity": response_identity }),
            ),
            Ok(Ok(false)) => failure(
                "ilink account select",
                "unknown_account",
                "no remembered account with that identity",
                None,
                StatusCode::NOT_FOUND,
            ),
            Ok(Err(err)) => remote_failure("ilink account select", &err),
            Err(err) => internal_error("ilink account select", &err.to_string()),
        }
    }

    /// Renews the current remembered account, or all accounts when requested.
    pub(super) async fn account_keepalive(Json(body): Json<KeepAliveBody>) -> Response {
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            if body.all {
                let results = remote.keepalive_all(240);
                let current = remote.account()?;
                let accounts: Vec<Value> = results
                    .into_iter()
                    .map(|result| match result {
                        Ok(account) => account_row(&account, current.as_ref()),
                        Err(err) => json!({ "error": err.to_string() }),
                    })
                    .collect();
                Ok::<_, wx_dump_remote::Error>(json!({ "accounts": accounts, "all": true }))
            } else {
                let account = remote.keepalive_current()?;
                Ok(json!({ "account": account_json(&account, true), "all": false }))
            }
        })
        .await
        {
            Ok(Ok(data)) => success("ilink account keepalive", data),
            Ok(Err(err)) => remote_failure("ilink account keepalive", &err),
            Err(err) => internal_error("ilink account keepalive", &err.to_string()),
        }
    }

    /// Deletes one remembered account by its identity or openid path segment.
    pub(super) async fn account_delete_one(Path(wanted): Path<String>) -> Response {
        let wanted = wanted.trim().to_owned();
        if wanted.is_empty() {
            return failure(
                "ilink account delete one",
                "invalid_argument",
                "openid is required",
                None,
                StatusCode::BAD_REQUEST,
            );
        }
        let identity = wanted;
        let response_identity = identity.clone();
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.delete_account_in(None, &identity)
        })
        .await
        {
            Ok(Ok(true)) => success(
                "ilink account delete one",
                json!({ "deleted": true, "openid": response_identity }),
            ),
            Ok(Ok(false)) => failure(
                "ilink account delete one",
                "unknown_account",
                "no remembered account with that identity",
                None,
                StatusCode::NOT_FOUND,
            ),
            Ok(Err(err)) => remote_failure("ilink account delete one", &err),
            Err(err) => internal_error("ilink account delete one", &err.to_string()),
        }
    }

    pub(super) async fn login_qr(
        State(state): State<AppState>,
        Json(body): Json<LoginQrBody>,
    ) -> Response {
        // `product` picks the channel; without it a login is an App Store login, which is
        // what every caller before channels meant.
        let channel = match body.product.as_deref() {
            None => wx_dump_remote::Channel::default(),
            Some(value) if value.trim().is_empty() => wx_dump_remote::Channel::default(),
            Some(value) => match parse_channel(value) {
                Ok(channel) => channel,
                Err(message) => {
                    return failure(
                        "ilink login qr",
                        "invalid_argument",
                        &message,
                        None,
                        StatusCode::BAD_REQUEST,
                    )
                }
            },
        };
        let rebind = body.rebind;
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            let session = remote.begin_login_bound(channel, rebind.as_deref())?;
            // Hand the caller the login image inline; a headless consumer can still show it.
            let image = remote.qr_image(&session).ok();
            Ok::<_, wx_dump_remote::Error>((session, image))
        })
        .await
        {
            Ok(Ok((session, image))) => {
                if let Ok(mut logins) = state.logins.lock() {
                    logins.insert(
                        session.session_id.clone(),
                        crate::state::LoginSession {
                            created_at: now(),
                            product: session.product.id().to_owned(),
                            last_status: "waiting".to_owned(),
                        },
                    );
                }
                state.events.publish_typed(
                    Some("login.created"),
                    "info",
                    format!("login QR code issued ({})", session.product.id()),
                    None,
                );
                let image_url = image
                    .map(|bytes| {
                        let mime = if bytes.starts_with(&[0xff, 0xd8]) {
                            "image/jpeg"
                        } else {
                            "image/png"
                        };
                        format!("data:{mime};base64,{}", base64_display(&bytes))
                    })
                    .unwrap_or_default();
                success(
                    "ilink login qr",
                    json!({
                        "sessionId": session.session_id,
                        "qrContent": session.qr_url,
                        "qrImage": image_url,
                        "expiresIn": session.remaining(),
                        "product": session.product.id(),
                        "channelName": session.product.name(),
                        "rebind": session.bind_account,
                    }),
                )
            }
            Ok(Err(err)) => remote_failure("ilink login qr", &err),
            Err(err) => internal_error("ilink login qr", &err.to_string()),
        }
    }

    pub(super) async fn login_check(
        State(state): State<AppState>,
        Json(body): Json<LoginCheckBody>,
    ) -> Response {
        let session_id = body.session_id.clone();
        let pending_id = session_id.clone();
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.poll_pending(&session_id)
        })
        .await
        {
            Ok(Ok(status)) => {
                let confirmed = matches!(status, wx_dump_remote::LoginStatus::Authorized { .. });
                let (state_name, message, error_code): (&str, Option<&str>, Option<&str>) =
                    match &status {
                        wx_dump_remote::LoginStatus::Waiting => ("waiting", None, None),
                        wx_dump_remote::LoginStatus::Scanned => ("scanned", None, None),
                        wx_dump_remote::LoginStatus::Authorized { .. } => ("confirmed", None, None),
                        wx_dump_remote::LoginStatus::Expired => {
                            ("expired", Some("二维码已过期"), Some("qr_expired"))
                        }
                        wx_dump_remote::LoginStatus::Cancelled => {
                            ("cancelled", Some("已取消"), Some("login_cancelled"))
                        }
                    };
                match &status {
                    wx_dump_remote::LoginStatus::Scanned => {
                        let previous = state.logins.lock().ok().and_then(|logins| {
                            logins.get(&pending_id).map(|s| s.last_status.clone())
                        });
                        if previous.as_deref() != Some("scanned") {
                            if let Ok(mut logins) = state.logins.lock() {
                                if let Some(entry) = logins.get_mut(&pending_id) {
                                    entry.last_status = "scanned".to_owned();
                                }
                            }
                            state.events.publish_typed(
                                Some("login.scanned"),
                                "info",
                                "login QR scanned on the phone",
                                None,
                            );
                        }
                    }
                    wx_dump_remote::LoginStatus::Authorized { .. } => {
                        let session = state
                            .logins
                            .lock()
                            .ok()
                            .and_then(|mut logins| logins.remove(&pending_id));
                        match session {
                            Some(session) => state.events.publish_typed(
                                Some("login.confirmed"),
                                "info",
                                format!("login confirmed after {}s", now() - session.created_at),
                                None,
                            ),
                            None => state.events.publish_typed(
                                Some("login.confirmed"),
                                "info",
                                "login confirmed",
                                None,
                            ),
                        };
                    }
                    wx_dump_remote::LoginStatus::Expired => {
                        if let Ok(mut logins) = state.logins.lock() {
                            logins.remove(&pending_id);
                        }
                        state.events.publish_typed(
                            Some("login.expired"),
                            "warn",
                            "login QR expired",
                            None,
                        );
                    }
                    wx_dump_remote::LoginStatus::Cancelled => {
                        if let Ok(mut logins) = state.logins.lock() {
                            logins.remove(&pending_id);
                        }
                        state.events.publish_typed(
                            Some("login.cancelled"),
                            "info",
                            "login cancelled on the phone",
                            None,
                        );
                    }
                    wx_dump_remote::LoginStatus::Waiting => {}
                }
                let account = if confirmed {
                    client()
                        .ok()
                        .and_then(|remote| remote.account().ok().flatten())
                } else {
                    None
                };
                success(
                    "ilink login check",
                    json!({
                        "status": state_name,
                        "nickName": account.as_ref().map(|a| a.nick_name.clone()),
                        "avatar": account.as_ref().map(|a| a.avatar.clone()),
                        "openid": account.as_ref().and_then(|a| a.openid.clone()),
                        "message": message,
                        "errorCode": error_code,
                        "requiresLogin": error_code.is_some(),
                    }),
                )
            }
            Ok(Err(err)) => {
                state.events.publish_typed(
                    Some("login.failed"),
                    "error",
                    format!("login check failed: {}: {err}", err.code()),
                    None,
                );
                remote_failure("ilink login check", &err)
            }
            Err(err) => internal_error("ilink login check", &err.to_string()),
        }
    }

    /// Reports the state of a pending login without polling upstream.
    pub(super) async fn login_status(Path(session_id): Path<String>) -> Response {
        let wanted = session_id.trim().to_owned();
        if wanted.is_empty() {
            return failure(
                "ilink login status",
                "invalid_argument",
                "session id is required",
                None,
                StatusCode::BAD_REQUEST,
            );
        }
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.pending_login(&wanted)
        })
        .await
        {
            Ok(Ok(Some(session))) => {
                let remaining = session.remaining();
                let expired = remaining == 0;
                success(
                    "ilink login status",
                    json!({
                        "sessionId": session.session_id,
                        "status": if expired { "expired" } else { "waiting" },
                        "product": session.product.id(),
                        "channelName": session.product.name(),
                        "expiresIn": remaining,
                        "rebind": session.bind_account,
                        "errorCode": if expired { Some("qr_expired") } else { None },
                        "requiresLogin": expired,
                    }),
                )
            }
            Ok(Ok(None)) => failure(
                "ilink login status",
                "unknown_login",
                "that login session is not active",
                None,
                StatusCode::NOT_FOUND,
            ),
            Ok(Err(err)) => remote_failure("ilink login status", &err),
            Err(err) => internal_error("ilink login status", &err.to_string()),
        }
    }

    /// Cancels a pending login task and its reserved device identity.
    pub(super) async fn login_cancel(
        State(state): State<AppState>,
        Path(session_id): Path<String>,
    ) -> Response {
        let wanted = session_id.trim().to_owned();
        let id = wanted.clone();
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.cancel_login(&wanted)
        })
        .await
        {
            Ok(Ok(true)) => {
                if let Ok(mut logins) = state.logins.lock() {
                    logins.remove(&id);
                }
                state.events.publish_typed(
                    Some("login.cancelled"),
                    "info",
                    format!("login cancelled: {id}"),
                    None,
                );
                success(
                    "ilink login cancel",
                    json!({ "cancelled": true, "sessionId": id }),
                )
            }
            Ok(Ok(false)) => failure(
                "ilink login cancel",
                "unknown_login",
                "that login session is not active",
                None,
                StatusCode::NOT_FOUND,
            ),
            Ok(Err(err)) => remote_failure("ilink login cancel", &err),
            Err(err) => internal_error("ilink login cancel", &err.to_string()),
        }
    }

    pub(super) async fn qr_svg(Query(query): Query<QrSvgQuery>) -> Response {
        let payload = match query.content {
            Some(content) if !content.is_empty() => content,
            _ => {
                return failure(
                    "ilink qr",
                    "invalid_argument",
                    "pass the QR payload as `content`; it is returned by POST /api/ilink/login/qr",
                    None,
                    StatusCode::BAD_REQUEST,
                );
            }
        };
        match tokio::task::spawn_blocking(move || render_svg(&payload)).await {
            Ok(Ok(svg)) => (
                StatusCode::OK,
                [
                    ("content-type", "image/svg+xml; charset=utf-8"),
                    ("cache-control", "no-store"),
                ],
                svg,
            )
                .into_response(),
            Ok(Err(err)) => remote_failure("ilink qr", &err),
            Err(err) => internal_error("ilink qr", &err.to_string()),
        }
    }

    fn render_svg(content: &str) -> Result<String, wx_dump_remote::Error> {
        let code = qrcode::QrCode::new(content.as_bytes()).map_err(|err| {
            wx_dump_remote::Error::InvalidArgument(format!("cannot encode a QR code: {err}"))
        })?;
        Ok(code
            .render()
            .quiet_zone(true)
            .dark_color(qrcode::render::svg::Color("#111111"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .build())
    }

    pub(super) async fn icon(Path(name): Path<String>) -> Response {
        // Only files inside the native icon cache may be served.
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            return failure(
                "ilink icon",
                "invalid_argument",
                "invalid icon name",
                None,
                StatusCode::BAD_REQUEST,
            );
        }
        let Ok(remote) = client() else {
            return failure(
                "ilink icon",
                "io_error",
                "the remote store is unavailable",
                None,
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        };
        let path = remote.store().root().join("icons").join(&name);
        match std::fs::read(&path) {
            Ok(bytes) => (
                StatusCode::OK,
                [
                    ("content-type", "image/png"),
                    ("cache-control", "public, max-age=604800"),
                ],
                bytes,
            )
                .into_response(),
            Err(_) => failure(
                "ilink icon",
                "not_found",
                "the icon is not cached",
                None,
                StatusCode::NOT_FOUND,
            ),
        }
    }

    pub(super) async fn recent(
        State(state): State<AppState>,
        Query(query): Query<RecentQuery>,
    ) -> Response {
        let page = query.page.unwrap_or(1).max(1);
        let size = query.size.or(query.limit).unwrap_or(50).max(1);
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            let list = remote.recent(page, size)?;
            let items: Vec<Value> = list
                .iter_all()
                .map(|item| {
                    let meta = remote.program_meta(&item.username);
                    json!({
                        "username": item.username,
                        "appid": meta.as_ref().map(|m| m.appid.clone()).unwrap_or_default(),
                        "nickName": meta.as_ref().map(|m| m.nick_name.clone()).unwrap_or_default(),
                        "iconUrl": meta.as_ref().map(|m| m.avatar.clone()).unwrap_or_default(),
                        "lastUsedAt": item.update_time,
                        "source": item.source,
                    })
                })
                .collect();
            // The page size is known even when the page itself is empty.
            let total_fetched = page.saturating_sub(1).saturating_mul(size) + items.len() as u32;
            Ok::<_, wx_dump_remote::Error>((total_fetched, items))
        })
        .await
        {
            Ok(Ok((total, items))) => {
                state
                    .events
                    .publish("info", format!("{} recent Mini Program(s)", items.len()));
                success(
                    "ilink recent",
                    json!({ "total": total, "page": page, "size": size, "items": items }),
                )
            }
            Ok(Err(err)) => remote_failure("ilink recent", &err),
            Err(err) => internal_error("ilink recent", &err.to_string()),
        }
    }

    pub(super) async fn info(Json(body): Json<YybTargetBody>) -> Response {
        match tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.info(body.appid.as_deref(), body.username.as_deref())
        })
        .await
        {
            Ok(Ok(info)) => success(
                "ilink info",
                json!({
                    "appid": info.appid,
                    "username": info.username,
                    "nickName": info.nick_name,
                    "signature": info.signature,
                    "avatar": info.avatar,
                    "version": info.version,
                    "clientVersion": info.client_version,
                    "updateTime": info.update_time,
                }),
            ),
            Ok(Err(err)) => remote_failure("ilink info", &err),
            Err(err) => internal_error("ilink info", &err.to_string()),
        }
    }

    pub(super) async fn download(
        State(state): State<AppState>,
        Json(body): Json<YybDownloadBody>,
    ) -> Response {
        if body.appid.is_none() && body.username.is_none() {
            return failure(
                "ilink download",
                "invalid_argument",
                "pass either appid or username",
                None,
                StatusCode::BAD_REQUEST,
            );
        }
        // One folder per program: <base>/original_wxapkg/<appid>/wxapkg.
        let base = state.resolve_output(body.out.as_deref(), "download");
        let folder = body
            .appid
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.to_owned())
            .or_else(|| {
                body.username
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(|value| value.replace(['/', '\\'], "_"))
            })
            .unwrap_or_else(|| "program".to_owned());
        let out_dir = base
            .join("original_wxapkg")
            .join(wx_dump_core::paths::sanitize_segment(&folder))
            .join("wxapkg");
        let options = DownloadOptions {
            progress: None,
            appid: body.appid.clone().unwrap_or_default(),
            username: body.username.clone().unwrap_or_default(),
            out_dir: out_dir.clone(),
            all_packages: body.all_packages.unwrap_or(false),
            concurrency: body.concurrency.unwrap_or(3).clamp(1, 10),
            version_type: body.version_type.unwrap_or(0),
            version: body.version.unwrap_or(0),
            cancel: None,
        };
        let unpack_after = body.unpack.unwrap_or(false);
        let beautify = body.beautify.unwrap_or(false);

        state
            .events
            .publish("info", format!("downloading into {}", out_dir.display()));

        let events = state.events.clone();
        let progress = std::sync::Arc::new(move |done: usize, total: usize, module: &str| {
            events.publish(
                "info",
                format!("downloading package {done}/{total}: {module}"),
            );
        });
        let options_with_progress = DownloadOptions {
            progress: Some(progress),
            ..options
        };
        let result = tokio::task::spawn_blocking(move || {
            let remote = client()?;
            remote.download(&options_with_progress)
        })
        .await;

        let report: DownloadReport = match result {
            Ok(Ok(report)) => report,
            Ok(Err(err)) => return remote_failure("ilink download", &err),
            Err(err) => return internal_error("ilink download", &err.to_string()),
        };

        let failures = report
            .packages
            .iter()
            .filter(|package| !package.error.is_empty() && !package.skipped)
            .count();
        state.events.publish(
            if failures > 0 { "warn" } else { "info" },
            format!(
                "downloaded {}/{} package(s)",
                report.downloaded(),
                report.packages.len()
            ),
        );

        let unpacked = if unpack_after {
            match tokio::task::spawn_blocking({
                let report = report.clone();
                move || unpack_downloaded(&report, beautify)
            })
            .await
            {
                Ok(Ok(dir)) => Some(dir),
                Ok(Err(err)) => {
                    state
                        .events
                        .publish("error", format!("unpack failed: {err}"));
                    None
                }
                Err(_) => None,
            }
        } else {
            None
        };

        if let Some(dir) = &unpacked {
            state
                .events
                .publish("info", format!("project reconstructed at {dir}"));
        }

        success(
            "ilink download",
            json!({
                "appid": report.appid,
                "username": report.username,
                "outDir": report.out_dir,
                "packages": report.packages,
                "unpackedDir": unpacked,
            }),
        )
    }

    /// Reconstructs a project from freshly downloaded packages using the local engine.
    fn unpack_downloaded(report: &DownloadReport, beautify: bool) -> anyhow::Result<String> {
        let paths: Vec<PathBuf> = report
            .packages
            .iter()
            .filter(|package| package.error.is_empty() && !package.saved_path.is_empty())
            .map(|package| PathBuf::from(&package.saved_path))
            .collect();
        if paths.is_empty() {
            anyhow::bail!("no package downloaded successfully, so nothing could be unpacked");
        }
        let mut request = UnpackRequest::new(Source::Paths(paths), PathBuf::from(&report.out_dir));
        if !report.appid.is_empty() {
            request.project_folder = Some(format!("unpack_{}", report.appid));
        }
        request.clean = true;
        if beautify {
            request.options.format = Some(FormatOptions::default());
        }
        let build = unpack(&request)?;
        Ok(format!(
            "{} ({} files, {} warnings)",
            build.out_dir,
            build.total_files(),
            build.warnings.len()
        ))
    }

    fn base64_display(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    // ---- request bodies ----

    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct LoginQrBody {
        /// Channel to log in on (`appstore`, `gameassist`, `pcmgr`, `qbbrowser`).
        /// Absent means App Store, so old callers need no change.
        #[serde(alias = "channel")]
        product: Option<String>,
        /// Accepted for compatibility; a login no longer names an account.
        #[allow(dead_code)]
        login_id: Option<String>,
        /// Accepted for compatibility; the native client reads proxy variables itself.
        #[allow(dead_code)]
        proxy: Option<String>,
        /// Existing account identity to update in place once the scan confirms.
        /// Absent means a normal login that creates or selects an account.
        #[serde(alias = "bindAccount", alias = "bind")]
        rebind: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct LoginCheckBody {
        // Accept the snake_case spelling too: it is what the CLI and our own docs used, and a
        // 422 for a field name is a poor way to learn about camelCase.
        #[serde(alias = "session_id")]
        session_id: String,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct HealthQuery {
        provider: Option<String>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct RecoverBody {
        provider: Option<String>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct MergeBody {
        #[serde(alias = "sourceIdentity", alias = "from")]
        source: Option<String>,
        #[serde(alias = "targetIdentity", alias = "into")]
        target: Option<String>,
        source_provider: Option<String>,
        target_provider: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct SelectAccountBody {
        /// Channel identity as stored (`appstore:<openid>`), or a bare openid.
        identity: Option<String>,
        /// Older name for `identity`; still accepted.
        #[serde(alias = "open_id")]
        openid: Option<String>,
        /// Narrows the identity to one channel; `gameassist:<openid>` may be used instead.
        provider: Option<String>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct KeepAliveBody {
        #[serde(default)]
        all: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct QrSvgQuery {
        #[allow(dead_code)]
        session_id: Option<String>,
        content: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct RecentQuery {
        /// 1-based page number.
        page: Option<u32>,
        /// Entries per page.
        size: Option<u32>,
        /// Accepted for compatibility; one page carries `size` entries.
        #[allow(dead_code)]
        limit: Option<u32>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct YybTargetBody {
        appid: Option<String>,
        username: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct YybDownloadBody {
        appid: Option<String>,
        username: Option<String>,
        out: Option<String>,
        version_type: Option<u32>,
        version: Option<u32>,
        #[allow(dead_code)] // accepted for compatibility; the account in session is the dev
        dev_uin: Option<u32>,
        #[allow(dead_code)] // accepted for compatibility; callers unpack via `unpack`
        zip: Option<bool>,
        unpack: Option<bool>,
        beautify: Option<bool>,
        /// Also download resource widgets, which can be hundreds of megabytes.
        all_packages: Option<bool>,
        /// Parallel package downloads (1-10); default 3.
        concurrency: Option<usize>,
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn public_selection_requires_a_nonempty_identity_on_the_same_channel() {
            use wx_dump_remote::{Account, Channel};
            let selected = Account {
                provider: Channel::Pcmgr,
                identity: "pcmgr:a".to_owned(),
                ..Account::default()
            };
            let mut other = selected.clone();
            other.identity = "pcmgr:b".to_owned();
            assert_eq!(account_row(&selected, None)["current"], false);
            assert_eq!(account_row(&other, Some(&selected))["current"], false);
            assert_eq!(account_row(&selected, Some(&selected))["current"], true);
            other.identity.clone_from(&selected.identity);
            other.provider = Channel::GameAssist;
            assert_eq!(account_row(&other, Some(&selected))["current"], false);
            let empty = Account::default();
            assert_eq!(account_row(&empty, Some(&empty))["current"], false);
        }

        #[test]
        fn the_provider_filter_is_optional_and_validated() {
            assert_eq!(parse_provider(None).unwrap(), None);
            assert_eq!(
                parse_provider(Some("pcmgr")).unwrap(),
                Some(wx_dump_remote::Channel::Pcmgr)
            );
            assert!(parse_provider(Some("syzs")).is_err());
        }

        #[test]
        fn an_unknown_channel_names_the_known_ones() {
            let message = parse_channel("syzs").unwrap_err();
            assert!(message.contains("appstore"), "{message}");
            assert!(message.contains("qbbrowser"), "{message}");
            assert_eq!(
                parse_channel(" gameassist ").unwrap(),
                wx_dump_remote::Channel::GameAssist
            );
        }
    }
}

#[cfg(feature = "remote")]
use remote_impl::{
    account_delete as ilink_account_delete, account_delete_one as ilink_account_delete_one,
    account_health as ilink_account_health, account_keepalive as ilink_account_keepalive,
    account_merge as ilink_account_merge, account_recover as ilink_account_recover,
    account_select as ilink_account_select, accounts as ilink_accounts,
    accounts_health as ilink_accounts_health, channels as ilink_channels,
    download as ilink_download, icon as ilink_icon, info as ilink_info,
    launch_context as ilink_launch_context, launch_lease as ilink_launch_lease,
    login_cancel as ilink_login_cancel, login_check as ilink_login_check,
    login_qr as ilink_login_qr, login_status as ilink_login_status, qr_svg as ilink_qr_svg,
    recent as ilink_recent, redeem_launch_lease as ilink_redeem_launch_lease,
    status as ilink_status, transfer as ilink_transfer,
};

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    fn app(workspace: &std::path::Path) -> Router {
        let state = AppState::new(None, Some(workspace.to_path_buf())).unwrap();
        router(state)
    }

    fn app_with_key(workspace: &std::path::Path, key: &str) -> Router {
        let state = AppState::new(Some(key.to_owned()), Some(workspace.to_path_buf())).unwrap();
        router(state)
    }

    /// Drives the router in-process, which is both faster and more faithful than binding.
    async fn call(app: Router, request: Request<Body>) -> (StatusCode, Value, HeaderMap) {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value, headers)
    }

    /// Status only, for responses whose body never ends (the SSE stream).
    async fn status_only(app: Router, request: Request<Body>) -> StatusCode {
        app.oneshot(request).await.unwrap().status()
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn post_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn delete(uri: &str) -> Request<Body> {
        Request::builder()
            .method("DELETE")
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn version_negotiates_the_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let (status, value, headers) = call(app(dir.path()), get("/api/version")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["ok"], json!(true));
        assert_eq!(value["protocol"], json!(1));
        assert_eq!(value["data"]["protocol"], json!(1));
        assert_eq!(
            headers.get("x-api-protocol").and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    #[tokio::test]
    async fn every_response_carries_the_protocol_header() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, headers) = call(app(dir.path()), get("/api/health")).await;
        assert_eq!(
            headers.get("x-api-protocol").and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    #[tokio::test]
    async fn path_traversal_is_refused() {
        let dir = tempfile::tempdir().unwrap();

        let (status, value, _) = call(
            app(dir.path()),
            get("/api/project/download?path=../../../etc/passwd"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(value["error"]["code"], json!("forbidden"));

        let (status, _, _) = call(
            app(dir.path()),
            post_json("/api/reveal", json!({ "path": "/etc/passwd" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = call(
            app(dir.path()),
            get("/api/project/file?path=../../../../etc/passwd"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = call(
            app(dir.path()),
            post_json("/api/project/zip", json!({ "dir": "../../../etc" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn appid_segments_cannot_traverse() {
        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(app(dir.path()), get("/api/programs/../icon")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], json!("invalid_argument"));
    }

    #[tokio::test]
    async fn verify_answers_for_a_project_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("app.json"),
            r#"{"pages":["pages/index/index"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("app.js"), "App({})").unwrap();
        std::fs::write(dir.path().join("project.config.json"), "{}").unwrap();
        std::fs::create_dir_all(dir.path().join("pages/index")).unwrap();
        std::fs::write(dir.path().join("pages/index/index.js"), "Page({})").unwrap();
        std::fs::write(dir.path().join("pages/index/index.wxml"), "<view />").unwrap();

        let (status, value, _) = call(
            app(dir.path()),
            post_json(
                "/api/verify",
                json!({ "dir": dir.path().display().to_string(), "node": false }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"]["ok"], json!(true), "{value}");

        // A relative directory is anchored at the workspace, like /api/project/tree.
        let (status, value, _) = call(
            app(dir.path()),
            post_json("/api/verify", json!({ "dir": ".", "node": false })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"]["ok"], json!(true), "{value}");

        // The same endpoint rejects a path that is not a directory.
        let (status, value, _) = call(
            app(dir.path()),
            post_json("/api/verify", json!({ "dir": "/definitely/not/here" })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(value["error"]["code"], json!("not_found"));
    }

    // Repacking was dropped from every front-end; the endpoint must not linger outside the
    // published contract.
    #[tokio::test]
    async fn the_pack_route_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let (status, _, _) = call(app(dir.path()), post_json("/api/pack", json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn project_file_reads_text_and_refuses_binary() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.js"), "App({});").unwrap();
        std::fs::write(dir.path().join("blob.bin"), b"a\0b").unwrap();

        let (status, value, _) = call(app(dir.path()), get("/api/project/file?path=app.js")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["data"]["content"], json!("App({});"));

        let (status, value, _) =
            call(app(dir.path()), get("/api/project/file?path=blob.bin")).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(value["error"]["code"], json!("binary_file"));
    }

    #[tokio::test]
    async fn project_tree_lists_entries_within_the_depth() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("project/pages/index")).unwrap();
        std::fs::write(dir.path().join("project/app.json"), "{}").unwrap();

        let (status, value, _) = call(
            app(dir.path()),
            get("/api/project/tree?dir=project&depth=2"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let entries = value["data"]["entries"].as_array().unwrap();
        let paths: Vec<&str> = entries
            .iter()
            .filter_map(|entry| entry["path"].as_str())
            .collect();
        assert!(paths.contains(&"app.json"));
        assert!(paths.contains(&"pages"));
        assert!(paths.contains(&"pages/index"));
        // `pages/index` is at depth 2, so its children must not appear.
        assert_eq!(
            entries
                .iter()
                .filter(|e| e["kind"] == json!("file"))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn project_zip_round_trips_into_download() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("project")).unwrap();
        std::fs::write(dir.path().join("project/app.js"), "App({});").unwrap();
        std::fs::create_dir_all(dir.path().join("project/_raw/main")).unwrap();
        std::fs::write(dir.path().join("project/_raw/main/app.js"), "raw").unwrap();

        let (status, value, _) = call(
            app(dir.path()),
            post_json("/api/project/zip", json!({ "dir": "project" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["data"]["files"], json!(1));
        assert_eq!(value["data"]["includeRaw"], json!(false));

        let (status, _, headers) = call(
            app(dir.path()),
            get("/api/project/download?path=project.zip"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let disposition = headers
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(disposition.starts_with("attachment"));
        assert_eq!(
            headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/zip")
        );
    }

    #[tokio::test]
    async fn cache_scopes_are_validated_before_anything_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir
            .path()
            .join("wx0000000000000001")
            .join("1539")
            .join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("app.json"), "{}").unwrap();

        let (status, value, _) = call(app(dir.path()), delete("/api/cache")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], json!("invalid_argument"));

        let (status, value, _) = call(app(dir.path()), delete("/api/cache?scope=all")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], json!("confirmation_required"));

        let (status, value, _) = call(app(dir.path()), delete("/api/cache?scope=projects")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["data"]["removedCount"], json!(1));
        assert!(!dir.path().join("wx0000000000000001").exists());
        assert!(dir.path().is_dir());
    }

    #[tokio::test]
    async fn programs_listing_is_scoped_to_the_requested_roots() {
        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(
            app(dir.path()),
            get("/api/programs?roots=/nonexistent-wxapkg-root&limit=5"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["data"]["count"], json!(0));
    }

    #[tokio::test]
    async fn programs_are_cached_but_refresh_bypasses_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        // One router, so both calls share the same state — and therefore the same cache.
        let router = app(dir.path());
        let uri = "/api/programs?roots=/nonexistent-wxapkg-root";

        let (_, first, _) = call(router.clone(), get(uri)).await;
        assert_eq!(first["data"]["cached"], json!(false));

        let (_, second, _) = call(router.clone(), get(uri)).await;
        assert_eq!(second["data"]["cached"], json!(true));
        assert!(second["data"]["cacheAgeSeconds"].is_i64());

        let (_, refreshed, _) = call(router, get(&format!("{uri}&refresh=true"))).await;
        assert_eq!(refreshed["data"]["cached"], json!(false));
    }

    #[tokio::test]
    async fn environment_reports_roots_and_omits_disk_space() {
        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(app(dir.path()), get("/api/environment")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(value["data"]["searchRoots"].is_array());
        assert!(value["data"]["diskSpace"].is_null());
        assert_eq!(
            value["data"]["workspace"].as_str(),
            Some(dir.path().display().to_string().as_str())
        );
    }

    #[tokio::test]
    async fn export_accepts_a_plain_boolean_for_beautify() {
        let workspace = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("app.js"), "App({})").unwrap();
        std::fs::write(source.path().join("app-config.json"), r#"{"pages":[]}"#).unwrap();
        let container = source.path().join("main.wxapkg");
        wx_dump_core::pipeline::repack(source.path(), &container).unwrap();

        // The console sends a toggle; an API client may send the full options object.
        for beautify in [json!(true), json!({"indentWidth": 4})] {
            let (status, value, _) = call(
                app(workspace.path()),
                post_json(
                    "/api/programs/export",
                    json!({ "paths": [container.display().to_string()], "beautify": beautify }),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{value}");
            assert_eq!(value["ok"], json!(true), "{value}");
        }
    }

    #[tokio::test]
    async fn export_reconstructs_a_project_from_a_local_container() {
        let workspace = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(source.path().join("pages/index")).unwrap();
        std::fs::write(source.path().join("app.js"), "App({})").unwrap();
        std::fs::write(source.path().join("pages/index/index.js"), "Page({})").unwrap();
        std::fs::write(
            source.path().join("app-config.json"),
            r#"{"pages":["pages/index/index"]}"#,
        )
        .unwrap();
        let container = source.path().join("main.wxapkg");
        wx_dump_core::pipeline::repack(source.path(), &container).unwrap();

        let (status, value, _) = call(
            app(workspace.path()),
            post_json(
                "/api/programs/export",
                json!({ "paths": [container.display().to_string()], "out": "exported", "verify": true }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["ok"], json!(true));
        // The pipeline names the folder after the container when no appid is available.
        assert_eq!(
            value["data"]["projectDir"],
            json!(workspace
                .path()
                .join("exported")
                .join("main")
                .display()
                .to_string())
        );
        assert!(!value["data"]["report"]["files"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(value["data"]["verification"]["ok"], json!(true));
        assert!(workspace.path().join("exported/main/app.json").is_file());
        assert!(workspace.path().join("exported/main/app.js").is_file());
    }

    #[tokio::test]
    async fn export_requires_a_target() {
        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(
            app(dir.path()),
            post_json("/api/programs/export", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], json!("invalid_argument"));
    }

    #[tokio::test]
    async fn health_reports_the_build_identity() {
        let dir = tempfile::tempdir().unwrap();
        let app = || app(dir.path());

        let (status, value, _) = call(app(), get("/api/health")).await;
        assert_eq!(status, StatusCode::OK);
        let data = &value["data"];
        assert_eq!(data["version"], json!(wx_dump_core::VERSION));
        let build = data["build"].as_str().expect("build id");
        assert!(
            build.starts_with(wx_dump_core::VERSION),
            "build id {build} must start with the crate version"
        );
        assert!(data["pid"].as_u64().unwrap_or(0) > 0);
        assert!(!data["exe"].as_str().unwrap_or("").is_empty());
    }

    #[tokio::test]
    async fn the_api_requires_the_key_while_the_index_stays_public() {
        let dir = tempfile::tempdir().unwrap();
        let app = || app_with_key(dir.path(), "secret123");

        // The service index and the documentation are not locked out: a browser cannot
        // attach a header to a top-level navigation, and neither carries secrets.
        let (status, _, _) = call(app(), get("/")).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the service index must not be locked out"
        );
        let (status, _, _) = call(app(), get("/docs/")).await;
        assert_eq!(status, StatusCode::OK);

        let (status, value, _) = call(app(), get("/api/health")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(value["error"]["code"], json!("unauthorized"));
        assert_eq!(value["protocol"], json!(1));

        let (status, _, _) = call(
            app(),
            Request::builder()
                .uri("/api/health")
                .header("x-admin-key", "secret123")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // The query form exists for EventSource and <img>, which cannot set headers.
        let (status, _, _) = call(app(), get("/api/health?key=secret123")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            status_only(app(), get("/api/events?key=secret123")).await,
            StatusCode::OK
        );
        assert_eq!(
            status_only(app(), get("/api/events")).await,
            StatusCode::UNAUTHORIZED
        );
        if cfg!(feature = "remote") {
            let (status, _, _) =
                call(app(), get("/api/ilink/qr.svg?key=secret123&content=hello")).await;
            assert_eq!(status, StatusCode::OK);
        }

        let (status, value, _) = call(app(), get("/api/health?key=wrong")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(value["error"]["code"], json!("unauthorized"));
    }

    #[tokio::test]
    #[cfg(feature = "remote")]
    async fn the_channel_list_comes_from_the_channel_table() {
        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(app(dir.path()), get("/api/ilink/channels")).await;
        assert_eq!(status, StatusCode::OK);
        let channels = value["data"]["channels"].as_array().unwrap();
        assert_eq!(channels[0]["id"], json!("appstore"));
        assert_eq!(channels[0]["default"], json!(true));
        assert_eq!(channels[0]["available"], json!(true));
        let ids: Vec<&str> = channels
            .iter()
            .filter_map(|channel| channel["id"].as_str())
            .collect();
        assert!(ids.contains(&"gameassist"), "{ids:?}");
        assert!(ids.contains(&"pcmgr"), "{ids:?}");
        assert!(ids.contains(&"qbbrowser"), "{ids:?}");
        assert_eq!(
            channels
                .iter()
                .filter(|channel| channel["default"] == json!(true))
                .count(),
            1,
            "exactly one channel is the default"
        );
    }

    #[tokio::test]
    #[cfg(feature = "remote")]
    async fn redeeming_an_unknown_launch_lease_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(
            app(dir.path()),
            post_json(
                "/api/ilink/account/launch-lease/redeem",
                json!({ "token": "missing" }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{value}");
        assert_eq!(value["error"]["code"], json!("invalid_lease"));
    }

    #[tokio::test]
    #[cfg(feature = "remote")]
    async fn a_qr_login_refuses_an_unknown_channel() {
        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(
            app(dir.path()),
            post_json("/api/ilink/login/qr", json!({ "product": "nope" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], json!("invalid_argument"));
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains("appstore"), "{message}");
    }

    #[tokio::test]
    async fn without_a_configured_key_nothing_is_guarded() {
        let dir = tempfile::tempdir().unwrap();
        let (status, _, _) = call(app(dir.path()), get("/api/health")).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_root_lists_the_api_entry_points() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(None, Some(dir.path().to_path_buf())).unwrap();
        let (status, value, _) = call(router(state), get("/")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["data"]["docs"], json!("/docs"));

        let state = AppState::new(None, Some(dir.path().to_path_buf())).unwrap();
        let (status, _, _) = call(router(state), get("/docs/")).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the API documentation stays available"
        );
    }

    #[cfg(feature = "remote")]
    static REMOTE_HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(feature = "remote")]
    fn stored_account(
        openid: &str,
        nick: &str,
        token: &str,
        updated: i64,
    ) -> wx_dump_remote::Account {
        let session = wx_dump_remote::Session {
            uin: 7,
            provider: wx_dump_remote::Channel::Appstore,
            app_session_key: "aa".to_owned(),
            device_id: "bb".to_owned(),
            credentials: Some(wx_dump_remote::session::Credentials {
                provider: wx_dump_remote::Channel::Appstore,
                access_token: token.to_owned(),
                refresh_token: "rt".to_owned(),
                open_id: openid.to_owned(),
                expires_at: now() + 3600,
                ..Default::default()
            }),
            ..Default::default()
        };
        wx_dump_remote::Account {
            provider: wx_dump_remote::Channel::Appstore,
            identity: format!("appstore:{openid}"),
            nick_name: nick.to_owned(),
            state: wx_dump_remote::AccountState::Online,
            openid: Some(openid.to_owned()),
            updated_at: updated,
            session: Some(session),
            ..Default::default()
        }
    }

    #[tokio::test]
    #[cfg(feature = "remote")]
    async fn account_health_and_recovery_routes_expose_the_service_contract() {
        let _guard = REMOTE_HOME_LOCK.lock().unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        std::env::set_var("WXAPKG_REMOTE_HOME", remote_dir.path());
        let remote = wx_dump_remote::Remote::open().unwrap();
        let account = stored_account("owH", "Healthy", "token", now());
        remote.store().save_account(account.clone()).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(
            app(dir.path()),
            get("/api/ilink/account/appstore:owH/health"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"]["identity"], json!("appstore:owH"));
        assert_eq!(value["data"]["healthy"], json!(true));
        assert_eq!(value["data"]["requiresLogin"], json!(false));

        let (status, value, _) = call(app(dir.path()), get("/api/ilink/accounts/health")).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"]["accounts"].as_array().unwrap().len(), 1);

        let (status, value, _) = call(
            app(dir.path()),
            get("/api/ilink/account/appstore:missing/health"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(value["error"]["code"], json!("unknown_account"));

        let (status, value, _) = call(
            app(dir.path()),
            get("/api/ilink/account/appstore:owH/health?provider=nope"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], json!("invalid_argument"));

        // Recovery without a checkpoint is rejected, not a silent no-op.
        let (status, value, _) = call(
            app(dir.path()),
            post_json(
                "/api/ilink/account/appstore:owH/recover",
                json!({ "provider": "appstore" }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        std::env::remove_var("WXAPKG_REMOTE_HOME");
    }

    #[tokio::test]
    #[cfg(feature = "remote")]
    async fn account_merge_route_moves_the_source_authorization() {
        let _guard = REMOTE_HOME_LOCK.lock().unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        std::env::set_var("WXAPKG_REMOTE_HOME", remote_dir.path());
        let remote = wx_dump_remote::Remote::open().unwrap();
        let mut target = stored_account("owT", "Target", "old", 100);
        target.session = None;
        remote.store().save_account(target).unwrap();
        remote
            .store()
            .save_account(stored_account("owS", "Source", "fresh", 200))
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(
            app(dir.path()),
            post_json(
                "/api/ilink/account/merge",
                json!({ "source": "appstore:owS", "target": "appstore:owT" }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"]["merged"], json!(true));
        assert_eq!(value["data"]["account"]["identity"], json!("appstore:owT"));
        assert_eq!(remote.accounts().unwrap().len(), 1);

        let (status, value, _) = call(
            app(dir.path()),
            post_json(
                "/api/ilink/account/merge",
                json!({ "source": "appstore:owS" }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], json!("invalid_argument"));
        std::env::remove_var("WXAPKG_REMOTE_HOME");
    }

    #[tokio::test]
    #[cfg(feature = "remote")]
    async fn launch_lease_round_trip_returns_wire_account_and_is_one_time() {
        let _guard = REMOTE_HOME_LOCK.lock().unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        std::env::set_var("WXAPKG_REMOTE_HOME", remote_dir.path());
        let remote = wx_dump_remote::Remote::open().unwrap();
        remote
            .store()
            .save_account(stored_account("owL", "Lease", "lease-token", now()))
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let router_app = app(dir.path());
        let (status, value, _) =
            call(router_app.clone(), get("/api/ilink/account/launch-lease")).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let token = value["data"]["lease"].as_str().unwrap().to_owned();
        assert_eq!(value["data"]["identity"], json!("appstore:owL"));

        let (status, value, _) = call(
            router_app.clone(),
            post_json(
                "/api/ilink/account/launch-lease/redeem",
                json!({ "token": token }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"]["account"]["nick_name"], json!("Lease"));
        assert_eq!(value["data"]["account"]["identity"], json!("appstore:owL"));
        assert_eq!(
            value["data"]["account"]["session"]["credentials"]["access_token"],
            json!("lease-token")
        );

        let (status, value, _) = call(
            router_app.clone(),
            post_json(
                "/api/ilink/account/launch-lease/redeem",
                json!({ "token": token }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{value}");
        assert_eq!(value["error"]["code"], json!("invalid_lease"));
        std::env::remove_var("WXAPKG_REMOTE_HOME");
    }

    #[tokio::test]
    #[cfg(feature = "remote")]
    async fn login_tasks_can_be_inspected_and_cancelled() {
        let _guard = REMOTE_HOME_LOCK.lock().unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        std::env::set_var("WXAPKG_REMOTE_HOME", remote_dir.path());
        let remote = wx_dump_remote::Remote::open().unwrap();
        let session = wx_dump_remote::LoginSession {
            session_id: "sid-1".to_owned(),
            login_id: Some("default".to_owned()),
            bind_account: Some("appstore:owH".to_owned()),
            qr_url: "https://example/qr".to_owned(),
            state: "s".to_owned(),
            product: wx_dump_remote::Channel::Appstore,
            client_guid: String::new(),
            identity: Default::default(),
            cookies: Vec::new(),
            auth_code: None,
            credentials: None,
            started_at: now(),
            expires_in: 240,
        };
        remote.store().remember_pending(&session).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let (status, value, _) = call(app(dir.path()), get("/api/ilink/login/sid-1")).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"]["status"], json!("waiting"));
        assert_eq!(value["data"]["rebind"], json!("appstore:owH"));
        assert!(value["data"]["expiresIn"].as_u64().unwrap() > 0);

        let (status, value, _) = call(app(dir.path()), delete("/api/ilink/login/sid-1")).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"]["cancelled"], json!(true));

        let (status, value, _) = call(app(dir.path()), get("/api/ilink/login/sid-1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(value["error"]["code"], json!("unknown_login"));
        std::env::remove_var("WXAPKG_REMOTE_HOME");
    }
}
