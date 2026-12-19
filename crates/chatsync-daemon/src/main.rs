#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod engine;
mod icons;
mod ipc;
mod tray;

use chatsync_adapter_antigravity::AntigravityAdapter;
use chatsync_adapter_claude::{apply_git_wip_patch, ClaudeCodeAdapter};
use chatsync_adapter_codex::CodexAdapter;
use chatsync_core::secrets::load_or_create_vault_key;
use chatsync_core::{chatsync_home, load_or_create_config, save_config, AgentAdapter, IpcCommand};
use chatsync_power::enable_efficiency_mode;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "chatsync-daemon",
    about = "Local-first, zero-knowledge conversation sync for Claude Code, Codex, and Antigravity"
)]
struct Cli {
    /// Run without a system tray icon (headless server / debugging).
    #[arg(long)]
    headless: bool,

    /// Internal flag: exit silently instead of opening the Dashboard if already running.
    #[arg(long, hide = true)]
    no_open_ui: bool,

    /// Optional operation mode (`hub` initializes a pure-LAN encrypted mailbox folder).
    #[arg(long)]
    mode: Option<String>,

    /// Directory used when `--mode hub` is specified.
    #[arg(long)]
    dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run Phase 0 read-only schema checks across Claude Code, Codex, and Antigravity.
    Phase0Check,
    /// Query status from the running daemon.
    Status,
    /// Trigger an immediate sync on the running daemon.
    SyncNow,
    /// Export the Vault pairing code (keep private!).
    PairExport,
    /// Import a Vault pairing code from another PC.
    PairImport { code: String },
    /// Roll back the most recent imported local file.
    Rollback,
    /// Open the on-demand Dashboard window.
    Dashboard,
    /// Opt-in safe apply of a Git WIP patch (refuses dirty trees and runs `git apply --check` first).
    ApplyWip {
        #[arg(long)]
        cwd: PathBuf,
        #[arg(long)]
        patch: PathBuf,
    },
    /// Enable starting chatsync-daemon automatically at Windows login.
    EnableAutostart,
    /// Disable starting chatsync-daemon automatically at Windows login.
    DisableAutostart,
}

fn main() -> anyhow::Result<()> {
    install_crash_log_hook("crash.log");
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let home = chatsync_home();

    if cli.mode.as_deref() == Some("hub") {
        let dir = cli
            .dir
            .unwrap_or_else(|| home.join("hub-mailbox"));
        std::fs::create_dir_all(dir.join("packs"))?;
        std::fs::create_dir_all(dir.join("heads"))?;
        println!(
            "Initialized encrypted pure-LAN mailbox hub at:\n  {}\n\nPoint each PC's 'LAN Hub Folder' (in Dashboard -> Sync Mode & R2) to this shared folder (SMB/NFS/USB/NAS). Only ciphertext blobs are stored here.",
            dir.display()
        );
        return Ok(());
    }

    if let Some(cmd) = cli.command {
        return run_cli_command(&home, cmd);
    }

    // Prevent duplicate tray daemon instances on double-click or Start Menu relaunch.
    #[cfg(windows)]
    let _single_instance = {
        match acquire_single_instance_mutex() {
            Some(guard) => guard,
            None => {
                if !cli.headless && !cli.no_open_ui {
                    tray::launch_dashboard_subprocess();
                }
                return Ok(());
            }
        }
    };

    // Apply Windows EcoQoS (Efficiency Mode) + below-normal priority immediately.
    let eco_qos = enable_efficiency_mode();
    tracing::info!(eco_qos, "chatsync-daemon starting");

    let config = load_or_create_config(&home)?;
    let home_key_id: String = blake3::hash(home.to_string_lossy().as_bytes())
        .to_hex()
        .chars()
        .take(12)
        .collect();
    let vault_key = load_or_create_vault_key(&home_key_id)?;

    // Keep a compact 4-thread Tokio runtime so compression/IPC/pairing never starve each other.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let (engine, sync_rx) = engine::Engine::new(home.clone(), config, vault_key, eco_qos)?;
    let shutdown = Arc::new(tokio::sync::Notify::new());
    engine.set_shutdown_handle(Arc::clone(&shutdown));
    if !cli.headless {
        engine.set_open_ui_cb(|| {
            tray::launch_dashboard_subprocess();
        });
    }
    let shutdown_clone = Arc::clone(&shutdown);

    let rt_handle = rt.handle().clone();
    {
        let eng = Arc::clone(&engine);
        let h = home.clone();
        let sd_ipc = Arc::clone(&shutdown);
        rt_handle.spawn(async move {
            match ipc::spawn_ipc_server(h, Arc::clone(&eng), sd_ipc).await {
                Ok(ep) => tracing::info!(port = ep.port, "Local IPC server ready"),
                Err(e) => tracing::error!("IPC server bind failed: {e}"),
            }
            eng.start_background(sync_rx).await;
        });
    }

    if cli.headless {
        rt.block_on(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = shutdown_clone.notified() => {}
            }
        });
    } else {
        tray::run_tray_loop(engine, rt_handle, shutdown);
    }

    ipc::remove_ipc_endpoint(&home);
    Ok(())
}

fn run_cli_command(home: &std::path::Path, cmd: Commands) -> anyhow::Result<()> {
    match cmd {
        Commands::Phase0Check => {
            let claude = ClaudeCodeAdapter::new(ClaudeCodeAdapter::default_root()).verify_schema();
            let codex = CodexAdapter::new(CodexAdapter::default_root()).verify_schema();
            let ag = AntigravityAdapter::new(AntigravityAdapter::default_root()).verify_schema();
            for r in [claude, codex, ag] {
                println!(
                    "\n[{}] detected={} compatible={} write_enabled={}\n  {}",
                    r.agent.display_name(),
                    r.detected,
                    r.compatible,
                    r.write_enabled,
                    r.summary
                );
                for d in r.details {
                    println!("    - {d}");
                }
            }
            Ok(())
        }
        Commands::Dashboard => {
            tray::launch_dashboard_subprocess();
            Ok(())
        }
        Commands::Status => send_and_print(home, IpcCommand::GetSnapshot),
        Commands::SyncNow => send_and_print(home, IpcCommand::SyncNow),
        Commands::PairExport => send_and_print(home, IpcCommand::ExportPairingCode),
        Commands::PairImport { code } => send_and_print(home, IpcCommand::ImportPairingCode { code }),
        Commands::Rollback => send_and_print(home, IpcCommand::RollbackLast),
        Commands::ApplyWip { cwd, patch } => {
            let bytes = std::fs::read(&patch)?;
            apply_git_wip_patch(&cwd, &bytes).map_err(anyhow::Error::msg)?;
            println!(
                "Applied WIP patch safely to {} (clean tree verified + git apply --check passed).",
                cwd.display()
            );
            Ok(())
        }
        Commands::EnableAutostart => {
            let msg = engine::set_autostart(true).map_err(anyhow::Error::msg)?;
            if let Ok(mut cfg) = load_or_create_config(home) {
                cfg.autostart_enabled = true;
                let _ = save_config(home, &cfg);
            }
            println!("{msg}");
            Ok(())
        }
        Commands::DisableAutostart => {
            let msg = engine::set_autostart(false).map_err(anyhow::Error::msg)?;
            if let Ok(mut cfg) = load_or_create_config(home) {
                cfg.autostart_enabled = false;
                let _ = save_config(home, &cfg);
            }
            println!("{msg}");
            Ok(())
        }
    }
}

fn install_crash_log_hook(filename: &str) {
    let fname = filename.to_string();
    std::panic::set_hook(Box::new(move |info| {
        let path = chatsync_home().join(&fname);
        let msg = format!(
            "[{}] PANIC: {info}\n",
            chrono::Utc::now().to_rfc3339()
        );
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, msg.as_bytes()));
    }));
}

fn send_and_print(home: &std::path::Path, cmd: IpcCommand) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let resp = rt
        .block_on(ipc::send_ipc_command(home, cmd))
        .map_err(anyhow::Error::msg)?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    Ok(())
}

#[cfg(windows)]
struct MutexGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for MutexGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance_mutex() -> Option<MutexGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let name: Vec<u16> = "Local\\chatsync-daemon.singleton\0".encode_utf16().collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        // Fail open so we never block daemon startup on an unexpected API error.
        return Some(MutexGuard(std::ptr::null_mut()));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        return None;
    }
    Some(MutexGuard(handle))
}
