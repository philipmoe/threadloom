use crate::engine::Engine;
use crate::icons::make_status_icon;
use chatsync_core::{IpcCommand, SyncMode};
use muda::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use std::process::Command;
use std::sync::Arc;
use tray_icon::TrayIconBuilder;

/// Run the native system tray on the main thread with a **blocking OS message loop**
/// (zero sleep-polling -> 0.0% idle CPU!).
#[cfg(windows)]
pub fn run_tray_loop(engine: Arc<Engine>, rt_handle: tokio::runtime::Handle, shutdown: Arc<tokio::sync::Notify>) {
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, PostThreadMessageW, TranslateMessage, MSG, WM_APP, WM_QUIT,
    };

    const WM_REFRESH_TRAY: u32 = WM_APP + 101;
    let main_tid = unsafe { GetCurrentThreadId() };

    let snap = rt_handle.block_on(engine.build_snapshot());

    let menu = Menu::new();
    let header = MenuItem::new(format_header(&snap), false, None);
    let r2_line = MenuItem::new(format_r2_line(&snap), false, None);
    let sync_now = MenuItem::new("Sync Now", true, None);

    let mode_menu = Submenu::new("Sync Mode", true);
    let mode_auto = CheckMenuItem::new(
        "Auto (Wi-Fi first, R2 backup)",
        true,
        snap.config.sync_mode == SyncMode::Auto,
        None,
    );
    let mode_lan = CheckMenuItem::new(
        "Wi-Fi / LAN Only (zero cloud)",
        true,
        snap.config.sync_mode == SyncMode::LanOnly,
        None,
    );
    let mode_cloud = CheckMenuItem::new(
        "Cloud Only (BYO R2 — AP-isolation fix)",
        true,
        snap.config.sync_mode == SyncMode::CloudOnly,
        None,
    );
    let mode_paused = CheckMenuItem::new(
        "Paused",
        true,
        snap.config.sync_mode == SyncMode::Paused,
        None,
    );
    let _ = mode_menu.append(&mode_auto);
    let _ = mode_menu.append(&mode_lan);
    let _ = mode_menu.append(&mode_cloud);
    let _ = mode_menu.append(&mode_paused);

    let agents_menu = Submenu::new("Agents", true);
    let ag_claude = MenuItem::new("Claude Code — checking…", false, None);
    let ag_codex = MenuItem::new("OpenAI Codex — checking…", false, None);
    let ag_antigravity = MenuItem::new("Google Antigravity — checking…", false, None);
    let _ = agents_menu.append(&ag_claude);
    let _ = agents_menu.append(&ag_codex);
    let _ = agents_menu.append(&ag_antigravity);

    let active_toggle = CheckMenuItem::new(
        "Enable Active Sync",
        true,
        snap.config.active_sync_enabled,
        None,
    );
    let open_dash = MenuItem::new("Open Dashboard… (closes to 0 MB RAM)", true, None);
    let apply_pending = MenuItem::new("Apply Pending Imports (0)…", true, None);
    let rollback = MenuItem::new("Rollback Last Change…", true, None);
    let check_update = MenuItem::new(format_update_label(&snap), true, None);
    let quit = MenuItem::new("Quit threadloom", true, None);

    let _ = menu.append(&header);
    let _ = menu.append(&r2_line);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&active_toggle);
    let _ = menu.append(&sync_now);
    let _ = menu.append(&mode_menu);
    let _ = menu.append(&agents_menu);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&open_dash);
    let _ = menu.append(&apply_pending);
    let _ = menu.append(&rollback);
    let _ = menu.append(&check_update);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&quit);

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(format_tooltip(&snap))
        .with_icon(make_status_icon(snap.health))
        .build()
        .expect("Failed to create Windows system tray icon");

    // Wake main thread blocking message loop whenever Engine updates state.
    engine.set_ui_notifier(move || unsafe {
        let _ = PostThreadMessageW(main_tid, WM_REFRESH_TRAY, 0, 0);
    });

    // Forward shutdown notify to WM_QUIT.
    {
        let sd = Arc::clone(&shutdown);
        rt_handle.spawn(async move {
            sd.notified().await;
            unsafe {
                let _ = PostThreadMessageW(main_tid, WM_QUIT, 0, 0);
            }
        });
    }

    // Wake main thread on menu clicks cleanly via muda's handler (no polling!).
    let menu_rx = MenuEvent::receiver();
    let sync_now_id = sync_now.id().clone();
    let active_id = active_toggle.id().clone();
    let auto_id = mode_auto.id().clone();
    let lan_id = mode_lan.id().clone();
    let cloud_id = mode_cloud.id().clone();
    let paused_id = mode_paused.id().clone();
    let dash_id = open_dash.id().clone();
    let apply_id = apply_pending.id().clone();
    let rollback_id = rollback.id().clone();
    let update_id = check_update.id().clone();
    let quit_id = quit.id().clone();

    MenuEvent::set_event_handler(Some(move |_ev| unsafe {
        let _ = PostThreadMessageW(main_tid, WM_REFRESH_TRAY, 1, 0);
    }));

    // Initial refresh of agent labels.
    refresh_menu(
        &tray,
        &snap,
        &header,
        &r2_line,
        &active_toggle,
        &mode_auto,
        &mode_lan,
        &mode_cloud,
        &mode_paused,
        &ag_claude,
        &ag_codex,
        &ag_antigravity,
        &apply_pending,
        &check_update,
    );

    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if msg.message == WM_REFRESH_TRAY {
                // Drain any pending menu events.
                while let Ok(ev) = menu_rx.try_recv() {
                    if ev.id == sync_now_id {
                        let eng = Arc::clone(&engine);
                        rt_handle.spawn(async move {
                            let _ = eng.handle_command(IpcCommand::SyncNow).await;
                        });
                    } else if ev.id == active_id {
                        let next = active_toggle.is_checked();
                        let eng = Arc::clone(&engine);
                        rt_handle.spawn(async move {
                            let _ = eng
                                .handle_command(IpcCommand::SetActiveSync { enabled: next })
                                .await;
                        });
                    } else if ev.id == auto_id {
                        spawn_mode(&engine, &rt_handle, SyncMode::Auto);
                    } else if ev.id == lan_id {
                        spawn_mode(&engine, &rt_handle, SyncMode::LanOnly);
                    } else if ev.id == cloud_id {
                        spawn_mode(&engine, &rt_handle, SyncMode::CloudOnly);
                    } else if ev.id == paused_id {
                        spawn_mode(&engine, &rt_handle, SyncMode::Paused);
                    } else if ev.id == dash_id {
                        launch_dashboard_subprocess();
                    } else if ev.id == apply_id {
                        let eng = Arc::clone(&engine);
                        rt_handle.spawn(async move {
                            let _ = eng.handle_command(IpcCommand::ApplyPendingImports).await;
                        });
                    } else if ev.id == rollback_id {
                        let eng = Arc::clone(&engine);
                        rt_handle.spawn(async move {
                            let _ = eng.handle_command(IpcCommand::RollbackLast).await;
                        });
                    } else if ev.id == update_id {
                        let eng = Arc::clone(&engine);
                        rt_handle.spawn(async move {
                            let has_avail = eng
                                .build_snapshot()
                                .await
                                .update
                                .available_version
                                .is_some();
                            let cmd = if has_avail {
                                IpcCommand::InstallUpdate
                            } else {
                                IpcCommand::CheckForUpdates
                            };
                            let _ = eng.handle_command(cmd).await;
                        });
                    } else if ev.id == quit_id {
                        shutdown.notify_one();
                    }
                }
                let latest = rt_handle.block_on(engine.build_snapshot());
                refresh_menu(
                    &tray,
                    &latest,
                    &header,
                    &r2_line,
                    &active_toggle,
                    &mode_auto,
                    &mode_lan,
                    &mode_cloud,
                    &mode_paused,
                    &ag_claude,
                    &ag_codex,
                    &ag_antigravity,
                    &apply_pending,
                    &check_update,
                );
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

#[cfg(not(windows))]
pub fn run_tray_loop(
    _engine: Arc<Engine>,
    rt_handle: tokio::runtime::Handle,
    shutdown: Arc<tokio::sync::Notify>,
) {
    rt_handle.block_on(async move {
        shutdown.notified().await;
    });
}

#[cfg(windows)]
fn spawn_mode(engine: &Arc<Engine>, rt: &tokio::runtime::Handle, mode: SyncMode) {
    let eng = Arc::clone(engine);
    rt.spawn(async move {
        let _ = eng.handle_command(IpcCommand::SetSyncMode { mode }).await;
    });
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn refresh_menu(
    tray: &tray_icon::TrayIcon,
    snap: &chatsync_core::DaemonSnapshot,
    header: &MenuItem,
    r2_line: &MenuItem,
    active_toggle: &CheckMenuItem,
    mode_auto: &CheckMenuItem,
    mode_lan: &CheckMenuItem,
    mode_cloud: &CheckMenuItem,
    mode_paused: &CheckMenuItem,
    ag_claude: &MenuItem,
    ag_codex: &MenuItem,
    ag_antigravity: &MenuItem,
    apply_pending: &MenuItem,
    check_update: &MenuItem,
) {
    header.set_text(format_header(snap));
    r2_line.set_text(format_r2_line(snap));
    active_toggle.set_checked(snap.config.active_sync_enabled);
    mode_auto.set_checked(snap.config.sync_mode == SyncMode::Auto);
    mode_lan.set_checked(snap.config.sync_mode == SyncMode::LanOnly);
    mode_cloud.set_checked(snap.config.sync_mode == SyncMode::CloudOnly);
    mode_paused.set_checked(snap.config.sync_mode == SyncMode::Paused);
    for a in &snap.agents {
        let line = format!("{} — {} ({})", a.agent.display_name(), a.status, a.detail);
        match a.agent {
            chatsync_core::AgentKind::ClaudeCode => ag_claude.set_text(line),
            chatsync_core::AgentKind::Codex => ag_codex.set_text(line),
            chatsync_core::AgentKind::Antigravity => ag_antigravity.set_text(line),
        }
    }
    apply_pending.set_text(format!(
        "Apply Pending Imports ({})…",
        snap.pending_imports.len()
    ));
    check_update.set_text(format_update_label(snap));
    let _ = tray.set_tooltip(Some(format_tooltip(snap)));
    let _ = tray.set_icon(Some(make_status_icon(snap.health)));
}

#[cfg(windows)]
fn format_update_label(snap: &chatsync_core::DaemonSnapshot) -> String {
    if let Some(ver) = &snap.update.available_version {
        format!("Install Update v{ver}…")
    } else if snap.update.state == chatsync_core::UpdateState::Checking {
        "Checking for Updates…".into()
    } else if snap.update.state == chatsync_core::UpdateState::Downloading {
        "Downloading Update…".into()
    } else if snap.update.state == chatsync_core::UpdateState::Installing {
        "Installing Update…".into()
    } else {
        format!("Check for Updates (v{})", snap.app_version)
    }
}

#[cfg(windows)]
fn format_header(snap: &chatsync_core::DaemonSnapshot) -> String {
    let pwr = if snap.on_battery { "Battery" } else { "AC" };
    let paired = snap.peers.iter().filter(|p| p.paired).count();
    let total = snap.peers.len();
    let lan_label = if total == 0 {
        "0 PCs on LAN".into()
    } else if paired == total {
        format!("{paired} paired on LAN")
    } else {
        format!("{paired}/{total} paired on LAN")
    };
    format!(
        "threadloom v{} — {} · {} · {}",
        snap.app_version, snap.active_route, lan_label, pwr
    )
}

#[cfg(windows)]
fn format_r2_line(snap: &chatsync_core::DaemonSnapshot) -> String {
    if !snap.config.cloud.enabled {
        return "R2 Cloud: not configured (Wi-Fi / LAN ready)".into();
    }
    let gb = snap.r2_usage.stored_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    format!(
        "R2 free tier: {:.2}% A-ops · {:.2}% B-ops · {:.2}/10 GB",
        snap.r2_usage.class_a_pct_free_tier(),
        snap.r2_usage.class_b_pct_free_tier(),
        gb
    )
}

#[cfg(windows)]
fn format_tooltip(snap: &chatsync_core::DaemonSnapshot) -> String {
    if let Some(pp) = &snap.pairing_prompt {
        if pp.kind == chatsync_core::PairingPromptKind::IncomingRequest {
            return format!(
                "threadloom · PAIR REQUEST from {}! Open Dashboard.",
                pp.peer_device_name
            )
            .chars()
            .take(120)
            .collect();
        }
    }
    let mut tip = format!("threadloom v{} · {}", snap.app_version, snap.active_route);
    if !snap.pending_imports.is_empty() {
        tip.push_str(&format!(" · {} pending", snap.pending_imports.len()));
    }
    if !snap.conflicts.is_empty() {
        tip.push_str(&format!(" · {} fork(s)", snap.conflicts.len()));
    }
    if let Some(err) = &snap.last_error {
        tip.push_str(&format!(" · Err: {err}"));
    }
    tip.chars().take(120).collect()
}

/// Spawn the short-lived native dashboard window in a separate process so closing it
/// frees 100% of GUI/GPU RAM immediately!
pub fn launch_dashboard_subprocess() {
    let exe_name = if cfg!(windows) {
        "chatsync-ui.exe"
    } else {
        "chatsync-ui"
    };
    let candidate = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(exe_name)))
        .filter(|p| p.exists())
        .unwrap_or_else(|| std::path::PathBuf::from(exe_name));
    if let Err(e) = Command::new(&candidate).spawn() {
        tracing::warn!("Could not launch dashboard at {}: {e}", candidate.display());
    }
}
