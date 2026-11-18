use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};

use crate::directory;
use crate::install_dev::{dev_helper_is_current, install_dev_helper};
use crate::macos;
use crate::model::{Server, ServerRow};
use crate::probe;
use crate::protocol::{self, SessionRelay, Snapshot};
use crate::recovery;
use crate::recovery_log::RecoveryLog;
use crate::store::{
    unix_seconds, Appearance, Notifications, Preferences, Store, FRESH_FOR_SECONDS,
};
use crate::supervisor;

struct AppState {
    directory: Mutex<Directory>,
    refresh_lock: AsyncMutex<()>,
    recovery_lock: AsyncMutex<()>,
    recovery_cancel: watch::Sender<()>,
    session: Mutex<UiStatus>,
    operation: AsyncMutex<()>,
    teardown: AsyncMutex<()>,
    cancel: AtomicBool,
    helper_seen: AtomicBool,
    opened: AtomicBool,
    quitting: AtomicBool,
    can_exit: AtomicBool,
}

struct Directory {
    store: Store,
    servers: Vec<Server>,
    fetched_at: Option<u64>,
    error: Option<String>,
    refreshing: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ListResponse {
    rows: Vec<ServerRow>,
    last_host_id: Option<String>,
    fetched_at: Option<u64>,
    error: Option<String>,
    refreshing: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Phase {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Disconnecting,
    Failed,
    Unavailable,
    Preview,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Issue {
    code: &'static str,
    detail: String,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct UiStatus {
    revision: u64,
    operation_id: String,
    phase: Phase,
    relay: Option<SessionRelay>,
    connected_at: Option<u64>,
    issue: Option<Issue>,
}

impl UiStatus {
    fn read(snapshot: Snapshot) -> Self {
        let phase = match snapshot.status.state.as_str() {
            protocol::STATE_CONNECTED => Phase::Connected,
            protocol::STATE_CONNECTING => Phase::Connecting,
            protocol::STATE_RECONNECTING => Phase::Reconnecting,
            protocol::STATE_FAILED => Phase::Failed,
            _ => Phase::Disconnected,
        };
        let issue = snapshot.status.reason.map(|reason| Issue {
            code: match reason.as_str() {
                protocol::REASON_AUTH_FAILED => "authentication",
                protocol::REASON_NOT_REDIRECTED => "network-verification",
                protocol::REASON_ROUTES_REMAIN => "cleanup",
                protocol::REASON_TIMEOUT => "timeout",
                _ => "tunnel",
            },
            detail: reason,
        });
        Self {
            phase,
            issue,
            operation_id: snapshot.operation_id,
            relay: snapshot.relay,
            connected_at: snapshot.connected_at,
            ..Self::default()
        }
    }

    fn fault(phase: Phase, id: String, detail: String) -> Self {
        Self {
            phase,
            operation_id: id,
            issue: Some(Issue {
                code: if phase == Phase::Unavailable {
                    "helper"
                } else {
                    "connection"
                },
                detail,
            }),
            ..Self::default()
        }
    }
}

impl Directory {
    fn response(&self) -> ListResponse {
        ListResponse {
            rows: self.servers.iter().map(Server::row).collect(),
            last_host_id: self
                .store
                .last_host_id()
                .filter(|id| self.servers.iter().any(|relay| relay.id == *id))
                .map(str::to_string),
            fetched_at: self.fetched_at,
            error: self.error.clone(),
            refreshing: self.refreshing,
        }
    }
}

#[tauri::command]
fn list(state: State<'_, AppState>) -> ListResponse {
    state.directory.lock().unwrap().response()
}

fn emit_list(app: &AppHandle) -> ListResponse {
    let result = app.state::<AppState>().directory.lock().unwrap().response();
    let _ = app.emit("directory://updated", &result);
    update_menu(app);
    result
}

#[tauri::command]
async fn refresh(app: AppHandle) -> ListResponse {
    let state = app.state::<AppState>();
    let Ok(_refresh) = state.refresh_lock.try_lock() else {
        return state.directory.lock().unwrap().response();
    };
    {
        let mut directory = state.directory.lock().unwrap();
        directory.refreshing = true;
        directory.error = None;
    }
    emit_list(&app);
    let mut cancelled = state.recovery_cancel.subscribe();
    let direct = directory::fetch_directory()
        .await
        .and_then(|csv| directory::parse_csv(&csv).map(|servers| (servers, csv)));
    let result = match direct {
        Err(direct_error) => recover_directory(&app, &state, &mut cancelled, &direct_error)
            .await
            .map(|result| {
                result.and_then(|csv| directory::parse_csv(&csv).map(|servers| (servers, csv)))
            })
            .unwrap_or(Err(direct_error)),
        Ok(verified) => Ok(verified),
    };
    {
        let mut directory = state.directory.lock().unwrap();
        directory.refreshing = false;
        let update = result.and_then(|(servers, csv)| {
            directory.store.commit_directory(csv)?;
            directory.fetched_at = directory.store.verified_csv().map(|(_, at)| at);
            directory.servers = servers;
            Ok(())
        });
        directory.error = update.err();
    }
    emit_list(&app)
}

async fn recover_directory(
    app: &AppHandle,
    state: &AppState,
    cancelled: &mut watch::Receiver<()>,
    direct_error: &str,
) -> Option<Result<String, String>> {
    if cancelled.has_changed().unwrap_or(true)
        || state.quitting.load(Ordering::Acquire)
        || state.operation.try_lock().is_err()
        || !matches!(
            state.session.lock().unwrap().phase,
            Phase::Disconnected | Phase::Failed | Phase::Preview
        )
    {
        return None;
    }
    if !confirm(app, "Use directory recovery?",
        "VPN Gate’s HTTPS directory is unavailable. Allow this refresh to try the HTTP list and your configured mirrors, then use a temporary volunteer relay to look up and fetch the official HTTPS directory? HTTP lists can be changed in transit, and mirrors can be out of date. Only the official HTTPS list can update your cache.",
        "Use Recovery").await {
        return None;
    }
    let _recovery = state.recovery_lock.lock().await;
    if cancelled.has_changed().unwrap_or(true) || state.quitting.load(Ordering::Acquire) {
        return None;
    }
    let mirrors = state
        .directory
        .lock()
        .unwrap()
        .store
        .preferences()
        .recovery_mirrors
        .clone();
    let log = std::sync::Arc::new(RecoveryLog::start());
    log.record(format_args!(
        "Directory recovery started at Unix time {}.",
        unix_seconds()
    ));
    log.record(format_args!("Direct HTTPS: {direct_error}"));
    let outcome = tokio::select! {
        biased;
        _ = cancelled.changed() => Err("Directory recovery was cancelled.".into()),
        result = recovery::fetch(&mirrors, log.clone()) => result,
    };
    match &outcome {
        Ok(_) => log.record("Recovery completed with a verified HTTPS directory."),
        Err(error) => log.record(error),
    }
    Some(outcome)
}

#[tauri::command]
fn status(state: State<'_, AppState>) -> UiStatus {
    state.session.lock().unwrap().clone()
}

fn publish(app: &AppHandle, mut next: UiStatus) {
    let state = app.state::<AppState>();
    let previous = {
        let mut current = state.session.lock().unwrap();
        next.revision = current.revision;
        if *current == next {
            return;
        }
        next.revision += 1;
        std::mem::replace(&mut *current, next.clone())
    };
    let _ = app.emit("status://changed", &next);
    update_menu(app);
    if previous.phase != next.phase || previous.operation_id != next.operation_id {
        let mode = state
            .directory
            .lock()
            .unwrap()
            .store
            .preferences()
            .notifications;
        if mode != Notifications::Off {
            let notification = match next.phase {
                Phase::Failed
                    if next
                        .issue
                        .as_ref()
                        .is_some_and(|issue| issue.detail != protocol::REASON_CANCELLED) =>
                {
                    Some(("Connection failed", "Open VPN Gate Connect for details."))
                }
                Phase::Unavailable if previous.phase != Phase::Unavailable => Some((
                    "VPN status unavailable",
                    "Open VPN Gate Connect to check the helper.",
                )),
                Phase::Reconnecting if previous.phase == Phase::Connected => Some((
                    "Connection interrupted",
                    "Trying to reconnect to your relay.",
                )),
                Phase::Connected if mode == Notifications::All => Some((
                    "VPN connected",
                    next.relay
                        .as_ref()
                        .map_or("Your VPN is connected.", |relay| relay.country.as_str()),
                )),
                Phase::Disconnected
                    if mode == Notifications::All && previous.phase == Phase::Disconnecting =>
                {
                    Some(("VPN disconnected", "Your VPN session has ended."))
                }
                _ => None,
            };
            if let Some((title, message)) = notification {
                macos::notify(
                    &format!("connection-{}-{}", next.operation_id, next.revision),
                    title,
                    message,
                );
            }
        }
    }
}

async fn confirm(
    app: &AppHandle,
    title: &'static str,
    message: &'static str,
    button: &'static str,
) -> bool {
    let (send, reply) = oneshot::channel();
    if app
        .run_on_main_thread(move || {
            let _ = send.send(macos::confirm(title, message, button));
        })
        .is_err()
    {
        return false;
    }
    reply.await.unwrap_or(false)
}

async fn confirm_first_use(app: &AppHandle) -> bool {
    let state = app.state::<AppState>();
    if state
        .directory
        .lock()
        .unwrap()
        .store
        .preferences()
        .saw_privacy
    {
        return true;
    }
    if !confirm(app, "Connect through VPN Gate?",
        "Volunteer relays can see traffic that lacks end-to-end encryption. VPN Gate logs connection metadata, including your IP address and destinations. Review its policy in Settings.",
        "Connect").await {
        return false;
    }
    let mut directory = state.directory.lock().unwrap();
    let mut preferences = directory.store.preferences().clone();
    preferences.saw_privacy = true;
    directory.store.set_preferences(preferences).is_ok()
}

async fn ensure_helper() -> Result<(), String> {
    let packaged = macos::packaged();
    if packaged {
        tokio::task::spawn_blocking(macos::register_helper)
            .await
            .map_err(|err| err.to_string())??;
    }
    if let Ok(snapshot) = supervisor::status().await {
        let safe_to_replace = snapshot.status.is_terminal()
            && snapshot.status.reason.as_deref() != Some(protocol::REASON_ROUTES_REMAIN);
        if packaged || !cfg!(debug_assertions) || !safe_to_replace || dev_helper_is_current() {
            return Ok(());
        }
    }
    if !packaged {
        if !cfg!(debug_assertions) {
            return Err("Open the installed VPN Gate Connect app to connect.".into());
        }
        tokio::task::spawn_blocking(install_dev_helper)
            .await
            .map_err(|err| err.to_string())??;
        for _ in 0..10 {
            if supervisor::status().await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    Err("The VPN helper did not respond.".into())
}

#[tauri::command]
async fn connect(app: AppHandle, id: String) -> Result<(), String> {
    let relay = {
        let state = app.state::<AppState>();
        let directory = state.directory.lock().unwrap();
        directory
            .servers
            .iter()
            .find(|relay| relay.id == id)
            .cloned()
    };
    let relay = relay.ok_or("That relay is no longer in the directory.")?;
    connect_relays(app, vec![relay], false).await;
    Ok(())
}

#[tauri::command]
async fn connect_fastest(app: AppHandle, country_code: Option<String>) {
    let relays = {
        let state = app.state::<AppState>();
        let directory = state.directory.lock().unwrap();
        directory
            .servers
            .iter()
            .filter(|relay| {
                country_code
                    .as_ref()
                    .is_none_or(|country| country.eq_ignore_ascii_case(&relay.country_short))
            })
            .cloned()
            .collect()
    };
    connect_relays(app, relays, true).await;
}

async fn connect_relays(app: AppHandle, relays: Vec<Server>, quick: bool) {
    let state = app.state::<AppState>();
    if state.quitting.load(Ordering::Acquire)
        || relays.is_empty()
        || state.session.lock().unwrap().phase == Phase::Preview
    {
        return;
    }
    let Ok(_operation) = state.operation.try_lock() else {
        return;
    };
    if state.teardown.try_lock().is_err() {
        return;
    }
    state.recovery_cancel.send_replace(());
    let recovery = state.recovery_lock.lock().await;
    drop(recovery);
    if !confirm_first_use(&app).await || state.quitting.load(Ordering::Acquire) {
        return;
    }
    let previous = state.session.lock().unwrap().clone();
    if quick && matches!(previous.phase, Phase::Connected | Phase::Unavailable) {
        return;
    }
    let id = format!("{:032x}", rand::random::<u128>());
    state.cancel.store(false, Ordering::Release);
    publish(
        &app,
        UiStatus {
            phase: Phase::Connecting,
            operation_id: id.clone(),
            relay: (!quick).then(|| supervisor::relay_for(&relays[0])),
            ..UiStatus::default()
        },
    );
    let relays = if quick {
        probe::fastest_candidates(&relays)
            .await
            .into_iter()
            .take(3)
            .map(|(relay, _)| relay)
            .collect::<Vec<_>>()
    } else {
        relays
    };
    if cancelled(&state) {
        return;
    }
    if relays.is_empty() {
        publish(
            &app,
            UiStatus::fault(
                Phase::Failed,
                id,
                "No relay answered the connection probe.".into(),
            ),
        );
        return;
    }
    if let Err(reason) = ensure_helper().await {
        if !cancelled(&state) {
            publish(&app, UiStatus::fault(Phase::Unavailable, id, reason));
        }
        return;
    }
    state.helper_seen.store(true, Ordering::Release);
    let mut failures = Vec::new();
    for relay in relays {
        if cancelled(&state) {
            return;
        }
        let result = wait_for_relay(&relay, &id, &state).await;
        if cancelled(&state) {
            return;
        }
        match result {
            Ok(snapshot) if snapshot.status.state == protocol::STATE_CONNECTED => {
                let _ = state
                    .directory
                    .lock()
                    .unwrap()
                    .store
                    .set_last_host(relay.id);
                publish(&app, UiStatus::read(snapshot));
                emit_list(&app);
                if previous.phase == Phase::Disconnected
                    && state
                        .directory
                        .lock()
                        .unwrap()
                        .store
                        .preferences()
                        .notifications
                        != Notifications::Off
                {
                    macos::request_notifications();
                }
                return;
            }
            Ok(snapshot) if quick && snapshot.status.is_retryable() => {
                failures.push(format!(
                    "{} ({})",
                    relay.hostname,
                    snapshot.status.reason.unwrap_or_default()
                ));
            }
            Ok(snapshot) => {
                publish(&app, UiStatus::read(snapshot));
                return;
            }
            Err(reason) => {
                let _ = supervisor::disconnect(Some(id.clone())).await;
                if !cancelled(&state) {
                    publish(&app, UiStatus::fault(Phase::Unavailable, id, reason));
                }
                return;
            }
        }
    }
    publish(
        &app,
        UiStatus::fault(Phase::Failed, id, failures.join("\n")),
    );
}

fn cancelled(state: &AppState) -> bool {
    state.cancel.load(Ordering::Acquire) || state.quitting.load(Ordering::Acquire)
}

async fn wait_for_relay(relay: &Server, id: &str, state: &AppState) -> Result<Snapshot, String> {
    let mut snapshot = supervisor::begin(relay, id.into()).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(42);
    while snapshot.operation_id == id
        && !snapshot.status.is_terminal()
        && snapshot.status.state != protocol::STATE_CONNECTED
        && !cancelled(state)
    {
        if tokio::time::Instant::now() >= deadline {
            return Err("The VPN helper did not finish connecting.".into());
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
        snapshot = supervisor::status().await?;
    }
    if snapshot.operation_id != id {
        return Err("The VPN session changed unexpectedly.".into());
    }
    Ok(snapshot)
}

#[tauri::command]
async fn disconnect(app: AppHandle) -> bool {
    let state = app.state::<AppState>();
    let _teardown = state.teardown.lock().await;
    let mut previous = state.session.lock().unwrap().clone();
    if previous.phase == Phase::Preview {
        return true;
    }
    state.cancel.store(true, Ordering::Release);
    let operation_pending = state.operation.try_lock().is_err();
    let cancel_id = (operation_pending && previous.phase == Phase::Connecting)
        .then(|| previous.operation_id.clone());
    previous.phase = Phase::Disconnecting;
    previous.issue = None;
    publish(&app, previous.clone());
    let needs_helper =
        state.helper_seen.load(Ordering::Acquire) || (macos::packaged() && macos::helper_enabled());
    let result = if needs_helper {
        if let Some(id) = cancel_id {
            let _ = supervisor::disconnect(Some(id)).await;
        }
        supervisor::disconnect(None).await.map(UiStatus::read)
    } else {
        Ok(UiStatus::default())
    };
    match result {
        Ok(mut next) => {
            let clean = next.phase == Phase::Disconnected;
            if clean {
                next.operation_id = previous.operation_id;
            }
            publish(&app, next);
            clean
        }
        Err(reason) => {
            publish(
                &app,
                UiStatus::fault(Phase::Unavailable, previous.operation_id, reason),
            );
            false
        }
    }
}

async fn watch(app: AppHandle) {
    let mut last_duration_update = 0;
    let mut heartbeat = tokio::time::interval(Duration::from_secs(1));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        heartbeat.tick().await;
        let state = app.state::<AppState>();
        if state.quitting.load(Ordering::Acquire) {
            continue;
        }
        let current = state.session.lock().unwrap().clone();
        if matches!(current.phase, Phase::Disconnecting | Phase::Preview) {
            continue;
        }
        let daemon_is_enabled = macos::packaged() && macos::helper_enabled();
        let should_query = daemon_is_enabled && !state.helper_seen.load(Ordering::Acquire)
            || (!macos::packaged()
                && !state.helper_seen.load(Ordering::Acquire)
                && current.revision == 0)
            || matches!(
                current.phase,
                Phase::Connected | Phase::Reconnecting | Phase::Unavailable
            );
        if !should_query {
            continue;
        }
        let polled = supervisor::status().await;
        let Ok(_operation) = state.operation.try_lock() else {
            continue;
        };
        let Ok(_teardown) = state.teardown.try_lock() else {
            continue;
        };
        if state.session.lock().unwrap().revision != current.revision {
            continue;
        }
        match polled {
            Ok(snapshot) => {
                state.helper_seen.store(true, Ordering::Release);
                if matches!(current.phase, Phase::Connected | Phase::Reconnecting)
                    && snapshot.status.state == protocol::STATE_DISCONNECTED
                {
                    publish(
                        &app,
                        UiStatus::fault(
                            Phase::Failed,
                            current.operation_id,
                            "The helper lost the active VPN session.".into(),
                        ),
                    );
                    continue;
                }
                publish(&app, UiStatus::read(snapshot));
                let now = unix_seconds();
                if current.phase == Phase::Connected
                    && now.saturating_sub(last_duration_update) >= 30
                {
                    last_duration_update = now;
                    if let (Some(tray), Ok(menu)) = (app.tray_by_id("connection"), tray_menu(&app))
                    {
                        let _ = tray.set_menu(Some(menu));
                    }
                }
            }
            Err(reason) if matches!(current.phase, Phase::Connected | Phase::Reconnecting) => {
                publish(
                    &app,
                    UiStatus::fault(Phase::Unavailable, current.operation_id, reason),
                );
            }
            Err(_) => {}
        }
    }
}

#[tauri::command]
fn preferences(state: State<'_, AppState>) -> Preferences {
    let mut result = state.directory.lock().unwrap().store.preferences().clone();
    result.launch_at_login = macos::login_enabled();
    result
}

fn apply_theme(app: &AppHandle, appearance: Appearance) {
    app.set_theme(match appearance {
        Appearance::System => None,
        Appearance::Light => Some(tauri::Theme::Light),
        Appearance::Dark => Some(tauri::Theme::Dark),
    });
}

#[tauri::command]
fn set_preferences(
    app: AppHandle,
    appearance: Appearance,
    notifications: Notifications,
    launch_at_login: bool,
) -> Result<Preferences, String> {
    let state = app.state::<AppState>();
    let mut directory = state.directory.lock().unwrap();
    let previous = directory.store.preferences().clone();
    let login_before = macos::login_enabled();
    if login_before != launch_at_login {
        macos::set_login(launch_at_login)?;
    }
    let next = Preferences {
        appearance,
        notifications,
        launch_at_login,
        ..previous
    };
    if let Err(err) = directory.store.set_preferences(next.clone()) {
        if login_before != launch_at_login {
            let _ = macos::set_login(login_before);
        }
        return Err(err);
    }
    drop(directory);
    apply_theme(&app, appearance);
    let _ = app.emit("preferences://changed", &next);
    Ok(next)
}

#[tauri::command]
fn set_recovery_mirrors(
    app: AppHandle,
    mirrors: Option<Vec<String>>,
) -> Result<Preferences, String> {
    let mirrors = mirrors
        .map(recovery::validate_mirrors)
        .transpose()?
        .unwrap_or_else(recovery::default_mirrors);
    let state = app.state::<AppState>();
    let mut directory = state.directory.lock().unwrap();
    let mut next = directory.store.preferences().clone();
    next.recovery_mirrors = mirrors;
    directory.store.set_preferences(next.clone())?;
    drop(directory);
    next.launch_at_login = macos::login_enabled();
    let _ = app.emit("preferences://changed", &next);
    Ok(next)
}

#[tauri::command]
fn enable_notifications() {
    macos::request_notifications();
}

#[tauri::command]
fn open_recovery_log() -> Result<(), String> {
    let path = RecoveryLog::path()
        .filter(|path| path.is_file())
        .ok_or("Run directory recovery once to create a log.")?;
    let status = std::process::Command::new("/usr/bin/open")
        .arg("-t")
        .arg(path)
        .status()
        .map_err(|err| err.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err("Could not open the recovery log.".into())
    }
}

#[tauri::command]
fn open_privacy_policy() -> Result<(), String> {
    std::process::Command::new("/usr/bin/open")
        .arg("https://www.vpngate.net/en/about_abuse.aspx")
        .spawn()
        .map(|_| ())
        .map_err(|err| err.to_string())
}

fn show_settings(app: &AppHandle) -> tauri::Result<()> {
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    let window = match app.get_webview_window("settings") {
        Some(window) => window,
        None => WebviewWindowBuilder::new(
            app,
            "settings",
            WebviewUrl::App("index.html?window=settings".into()),
        )
        .title("VPN Gate Connect Settings")
        .inner_size(440.0, 410.0)
        .min_inner_size(420.0, 390.0)
        .resizable(false)
        .build()?,
    };
    window.show()?;
    window.set_focus()
}

#[tauri::command]
fn open_settings(app: AppHandle) -> Result<(), String> {
    show_settings(&app).map_err(|err| err.to_string())
}

fn show_main(app: &AppHandle) {
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    let state = app.state::<AppState>();
    if !state.opened.swap(true, Ordering::AcqRel) {
        let fetched = state.directory.lock().unwrap().fetched_at;
        if fetched.is_none_or(|at| unix_seconds().saturating_sub(at) > FRESH_FOR_SECONDS) {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { refresh(app).await });
        }
    }
}

fn label(phase: Phase) -> &'static str {
    match phase {
        Phase::Disconnected => "Disconnected",
        Phase::Connecting => "Connecting…",
        Phase::Connected => "Connected",
        Phase::Reconnecting => "Reconnecting…",
        Phase::Disconnecting => "Disconnecting…",
        Phase::Failed => "Connection failed",
        Phase::Unavailable => "VPN status unavailable",
        Phase::Preview => "Directory Preview",
    }
}

fn tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let state = app.state::<AppState>();
    let status = state.session.lock().unwrap().clone();
    let (can_connect, can_connect_last) = {
        let directory = state.directory.lock().unwrap();
        let last = directory
            .store
            .last_host_id()
            .is_some_and(|id| directory.servers.iter().any(|relay| relay.id == id));
        (!directory.servers.is_empty(), last)
    };
    let mut title = label(status.phase).to_string();
    if let Some(relay) = status.relay.as_ref() {
        title.push_str(&format!(" · {}", relay.country));
    }
    let menu = Menu::new(app)?;
    menu.append(&MenuItem::with_id(
        app,
        "state",
        title,
        false,
        None::<&str>,
    )?)?;
    if let Some(relay) = status.relay.as_ref() {
        let mut title = format!("{} · {}", relay.hostname, relay.protocol);
        if let Some(at) = status.connected_at {
            let elapsed = unix_seconds().saturating_sub(at);
            title.push_str(&format!(
                " · {:02}:{:02}:{:02}",
                elapsed / 3600,
                elapsed / 60 % 60,
                elapsed % 60
            ));
        }
        menu.append(&MenuItem::with_id(
            app,
            "relay",
            title,
            false,
            None::<&str>,
        )?)?;
    }
    let action = match status.phase {
        Phase::Connected | Phase::Reconnecting => Some(("disconnect", "Disconnect", true)),
        Phase::Connecting => Some(("disconnect", "Cancel Connection", true)),
        Phase::Disconnecting => Some(("disconnect", "Disconnecting…", false)),
        Phase::Unavailable => Some(("disconnect", "Stop VPN", true)),
        Phase::Disconnected | Phase::Failed => Some(("quick", "Quick Connect", can_connect)),
        Phase::Preview => None,
    };
    if let Some((id, title, enabled)) = action {
        menu.append(&PredefinedMenuItem::separator(app)?)?;
        menu.append(&MenuItem::with_id(app, id, title, enabled, None::<&str>)?)?;
    }
    if matches!(status.phase, Phase::Disconnected | Phase::Failed) {
        menu.append(&MenuItem::with_id(
            app,
            "last",
            "Connect to Last Relay",
            can_connect_last,
            None::<&str>,
        )?)?;
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    for (id, title) in [
        ("open", "Open Window"),
        ("settings", "Settings…"),
        ("quit", "Quit VPN Gate Connect"),
    ] {
        menu.append(&MenuItem::with_id(app, id, title, true, None::<&str>)?)?;
    }
    Ok(menu)
}

fn update_menu(app: &AppHandle) {
    let Some(tray) = app.tray_by_id("connection") else {
        return;
    };
    let phase = app.state::<AppState>().session.lock().unwrap().phase;
    let png: &[u8] = match phase {
        Phase::Connected => include_bytes!("../icons/trayConnected.png"),
        Phase::Connecting | Phase::Reconnecting | Phase::Disconnecting => {
            include_bytes!("../icons/trayBusy.png")
        }
        _ => include_bytes!("../icons/trayTemplate.png"),
    };
    if let Ok(icon) = tauri::image::Image::from_bytes(png) {
        let _ = tray.set_icon(Some(icon));
        let _ = tray.set_icon_as_template(true);
    }
    if let Ok(menu) = tray_menu(app) {
        let _ = tray.set_menu(Some(menu));
    }
    let _ = tray.set_tooltip(Some(format!("VPN Gate Connect · {}", label(phase))));
}

fn request_quit(app: &AppHandle) {
    let state = app.state::<AppState>();
    if state.quitting.swap(true, Ordering::AcqRel) {
        return;
    }
    state.recovery_cancel.send_replace(());
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let recovery = state.recovery_lock.lock().await;
        drop(recovery);
        if disconnect(app.clone()).await {
            state.can_exit.store(true, Ordering::Release);
            app.exit(0);
        } else {
            state.quitting.store(false, Ordering::Release);
            show_main(&app);
        }
    });
}

fn menu_event(app: &AppHandle, event: tauri::menu::MenuEvent) {
    match event.id.as_ref() {
        "open" => show_main(app),
        "settings" => {
            let _ = show_settings(app);
        }
        "quit" => request_quit(app),
        "disconnect" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { disconnect(app).await });
        }
        "quick" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { connect_fastest(app, None).await });
        }
        "last" => {
            let state = app.state::<AppState>();
            let last = state
                .directory
                .lock()
                .unwrap()
                .store
                .last_host_id()
                .map(str::to_string);
            if let Some(last) = last {
                let app = app.clone();
                tauri::async_runtime::spawn(async move { connect(app, last).await });
            }
        }
        _ => {}
    }
}

fn app_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let app_items = Submenu::with_items(
        app,
        "VPN Gate Connect",
        true,
        &[
            &MenuItem::with_id(app, "settings", "Settings…", true, Some("CmdOrCtrl+,"))?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(
                app,
                "quit",
                "Quit VPN Gate Connect",
                true,
                Some("CmdOrCtrl+Q"),
            )?,
        ],
    )?;
    let edit = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    Menu::with_items(app, &[&app_items, &edit])
}

pub fn run() {
    let store = Store::open_default().expect("Application Support directory");
    let (servers, fetched_at) = store
        .verified_csv()
        .and_then(|(csv, at)| {
            directory::parse_csv(csv)
                .ok()
                .map(|servers| (servers, Some(at)))
        })
        .unwrap_or_default();
    let appearance = store.preferences().appearance;
    let phase = if macos::directory_preview() {
        Phase::Preview
    } else {
        Phase::Disconnected
    };
    let background = std::env::args().any(|arg| arg == "--background");
    tauri::Builder::default()
        .manage(AppState {
            directory: Mutex::new(Directory {
                store,
                servers,
                fetched_at,
                error: None,
                refreshing: false,
            }),
            refresh_lock: AsyncMutex::new(()),
            recovery_lock: AsyncMutex::new(()),
            recovery_cancel: watch::channel(()).0,
            session: Mutex::new(UiStatus {
                phase,
                ..UiStatus::default()
            }),
            operation: AsyncMutex::new(()),
            teardown: AsyncMutex::new(()),
            cancel: AtomicBool::new(false),
            helper_seen: AtomicBool::new(false),
            opened: AtomicBool::new(false),
            quitting: AtomicBool::new(false),
            can_exit: AtomicBool::new(false),
        })
        .invoke_handler(tauri::generate_handler![
            list,
            refresh,
            connect,
            connect_fastest,
            disconnect,
            status,
            preferences,
            set_preferences,
            set_recovery_mirrors,
            enable_notifications,
            open_settings,
            open_privacy_policy,
            open_recovery_log
        ])
        .menu(app_menu)
        .on_menu_event(menu_event)
        .setup(move |app| {
            let handle = app.handle();
            let icon =
                tauri::image::Image::from_bytes(include_bytes!("../icons/trayTemplate.png"))?;
            tauri::tray::TrayIconBuilder::with_id("connection")
                .icon(icon)
                .icon_as_template(true)
                .menu(&tray_menu(handle)?)
                .show_menu_on_left_click(true)
                .tooltip("VPN Gate Connect")
                .build(app)?;
            apply_theme(handle, appearance);
            if background {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            } else {
                show_main(handle);
            }
            tauri::async_runtime::spawn(watch(app.handle().clone()));
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main"
                && matches!(event, tauri::WindowEvent::CloseRequested { .. })
            {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                }
                let _ = window.hide();
                if window.app_handle().get_webview_window("settings").is_none() {
                    let _ = window
                        .app_handle()
                        .set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
            }
            if window.label() == "settings"
                && matches!(event, tauri::WindowEvent::Destroyed)
                && !window
                    .app_handle()
                    .get_webview_window("main")
                    .is_some_and(|main| main.is_visible().unwrap_or(false))
            {
                let _ = window
                    .app_handle()
                    .set_activation_policy(tauri::ActivationPolicy::Accessory);
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building VPN Gate Connect")
        .run(|app, event| match event {
            tauri::RunEvent::Reopen { .. } => show_main(app),
            tauri::RunEvent::ExitRequested { api, .. }
                if !app.state::<AppState>().can_exit.load(Ordering::Acquire) =>
            {
                api.prevent_exit();
                request_quit(app);
            }
            _ => {}
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_session_contains_relay_identity_and_a_typed_issue() {
        let snapshot = Snapshot {
            version: 1,
            operation_id: "operation".into(),
            relay: Some(SessionRelay {
                id: "relay".into(),
                hostname: "relay".into(),
                country: "Japan".into(),
                protocol: "TCP".into(),
            }),
            connected_at: None,
            status: protocol::StatusEvent::failed(protocol::REASON_AUTH_FAILED, None),
        };
        let json = serde_json::to_value(UiStatus::read(snapshot)).unwrap();
        assert_eq!(json["relay"]["country"], "Japan");
        assert_eq!(json["issue"]["code"], "authentication");
    }
}
