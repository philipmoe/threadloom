#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use chatsync_core::{
    chatsync_home, AgentKind, CloudProvider, DaemonSnapshot, IpcCommand, IpcResponse,
    PairingPromptKind, PairingPromptSnapshot, SyncMode, UpdateState,
};
use eframe::egui;
use serde::Deserialize;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Deserialize)]
struct IpcEndpoint {
    port: u16,
    token: String,
}

fn send_ipc(home: &PathBuf, cmd: &IpcCommand) -> Result<IpcResponse, String> {
    let raw = std::fs::read(home.join("ipc.json"))
        .map_err(|_| "chatsync-daemon is not running. Start chatsync-daemon first.".to_string())?;
    let ep: IpcEndpoint =
        serde_json::from_slice(&raw).map_err(|e| format!("Invalid ipc.json: {e}"))?;
    let addr: std::net::SocketAddr = ([127, 0, 0, 1], ep.port).into();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("Cannot connect to daemon: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = serde_json::json!({
        "token": ep.token,
        "command": cmd,
    });
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&resp_line).map_err(|e| format!("Bad daemon reply: {e}"))
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Overview,
    RoutingAndR2,
    Agents,
    PathMap,
    Conflicts,
    Workarounds,
}

struct DashboardApp {
    home: PathBuf,
    tab: Tab,
    snap: Option<DaemonSnapshot>,
    banner: Option<(bool, String)>,
    last_refresh: Instant,
    // R2 form state
    cloud_initialized: bool,
    provider: CloudProvider,
    endpoint: String,
    region: String,
    bucket: String,
    access_key_id: String,
    secret_input: String,
    prefix: String,
    cloud_enabled: bool,
    lan_hub_input: String,
    // Pairing
    exported_code: String,
    import_code: String,
    // Path map form
    map_project_id: String,
    map_label: String,
    map_local_path: String,
    daemon_spawned_at: Option<Instant>,
    connection_banner: bool,
    last_attention_req_id: Option<String>,
}

fn try_spawn_sibling_daemon() -> bool {
    let exe_name = if cfg!(windows) {
        "chatsync-daemon.exe"
    } else {
        "chatsync-daemon"
    };
    let Some(daemon_path) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(exe_name)))
        .filter(|p| p.exists())
    else {
        return false;
    };
    std::process::Command::new(daemon_path)
        .arg("--no-open-ui")
        .spawn()
        .is_ok()
}

impl DashboardApp {
    fn new() -> Self {
        let home = chatsync_home();
        let mut app = Self {
            home,
            tab: Tab::Overview,
            snap: None,
            banner: None,
            last_refresh: Instant::now() - Duration::from_secs(10),
            cloud_initialized: false,
            provider: CloudProvider::CloudflareR2,
            endpoint: String::new(),
            region: "auto".into(),
            bucket: String::new(),
            access_key_id: String::new(),
            secret_input: String::new(),
            prefix: String::new(),
            cloud_enabled: false,
            lan_hub_input: String::new(),
            exported_code: String::new(),
            import_code: String::new(),
            map_project_id: String::new(),
            map_label: String::new(),
            map_local_path: String::new(),
            daemon_spawned_at: None,
            connection_banner: false,
            last_attention_req_id: None,
        };
        app.refresh();
        if app.snap.is_none() && try_spawn_sibling_daemon() {
            app.daemon_spawned_at = Some(Instant::now());
            app.connection_banner = true;
            app.banner = Some((true, "Starting background tray daemon…".into()));
        }
        app
    }

    fn refresh(&mut self) {
        self.last_refresh = Instant::now();
        match send_ipc(&self.home, &IpcCommand::GetSnapshot) {
            Ok(resp) => {
                self.daemon_spawned_at = None;
                if self.connection_banner {
                    self.banner = None;
                    self.connection_banner = false;
                }
                if let Some(s) = resp.snapshot {
                    if !self.cloud_initialized {
                        self.provider = s.config.cloud.provider;
                        self.endpoint = s.config.cloud.endpoint.clone();
                        self.region = s.config.cloud.region.clone();
                        self.bucket = s.config.cloud.bucket.clone();
                        self.access_key_id = s.config.cloud.access_key_id.clone();
                        self.prefix = s.config.cloud.prefix.clone();
                        self.cloud_enabled = s.config.cloud.enabled;
                        self.lan_hub_input = s
                            .config
                            .lan_hub_dir
                            .as_ref()
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_default();
                        self.cloud_initialized = true;
                    }
                    self.snap = Some(s);
                }
            }
            Err(e) => {
                let still_starting = self
                    .daemon_spawned_at
                    .map(|t| t.elapsed() < Duration::from_secs(10))
                    .unwrap_or(false);
                if !still_starting {
                    self.daemon_spawned_at = None;
                    self.connection_banner = true;
                    self.banner = Some((false, e));
                }
            }
        }
    }

    fn exec(&mut self, cmd: IpcCommand) {
        match send_ipc(&self.home, &cmd) {
            Ok(resp) => {
                self.connection_banner = false;
                self.banner = Some((resp.ok, resp.message));
                if let Some(code) = resp.pairing_code {
                    self.exported_code = code;
                }
                if let Some(s) = resp.snapshot {
                    self.snap = Some(s);
                }
            }
            Err(e) => {
                self.connection_banner = true;
                self.banner = Some((false, e));
            }
        }
    }
}

impl eframe::App for DashboardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Poll quickly during initial startup or an active pairing popup, else gently every 2s.
        let pairing_active = self.snap.as_ref().and_then(|s| s.pairing_prompt.as_ref()).is_some();
        let interval = if self.daemon_spawned_at.is_some() || pairing_active {
            Duration::from_millis(300)
        } else {
            Duration::from_secs(2)
        };
        if self.last_refresh.elapsed() >= interval {
            self.refresh();
        }
        ctx.request_repaint_after(interval);

        // Draw full-app pairing modal overlay on top of everything when active!
        if let Some(prompt) = self.snap.as_ref().and_then(|s| s.pairing_prompt.clone()) {
            if prompt.kind == PairingPromptKind::IncomingRequest
                && self.last_attention_req_id.as_deref() != Some(prompt.request_id.as_str())
            {
                self.last_attention_req_id = Some(prompt.request_id.clone());
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Critical,
                ));
            }
            self.draw_pairing_modal(ctx, &prompt);
        }

        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("threadloom");
                if let Some(snap) = &self.snap {
                    if !snap.app_version.is_empty() {
                        ui.label(egui::RichText::new(format!("v{}", snap.app_version)).small().weak());
                    }
                }
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Overview, "Overview");
                ui.selectable_value(&mut self.tab, Tab::RoutingAndR2, "Wi-Fi & R2 Setup");
                ui.selectable_value(&mut self.tab, Tab::Agents, "Agents");
                ui.selectable_value(&mut self.tab, Tab::PathMap, "Path Map");
                ui.selectable_value(&mut self.tab, Tab::Conflicts, "Conflicts & Pending");
                ui.selectable_value(&mut self.tab, Tab::Workarounds, "Help / Workarounds");
                if let Some(ver) = self
                    .snap
                    .as_ref()
                    .and_then(|s| s.update.available_version.clone())
                {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(
                                egui::RichText::new(format!("Update v{ver} ready"))
                                    .color(egui::Color32::from_rgb(34, 197, 94)),
                            )
                            .clicked()
                        {
                            self.exec(IpcCommand::InstallUpdate);
                        }
                    });
                }
            });
            ui.label(
                egui::RichText::new("Closing this window exits the UI process completely (0 MB GUI RAM). Background tray daemon keeps watching at ~0% CPU.")
                    .small()
                    .weak(),
            );
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some((ok, msg)) = self.banner.clone() {
                let color = if ok {
                    egui::Color32::from_rgb(34, 197, 94)
                } else {
                    egui::Color32::from_rgb(239, 68, 68)
                };
                ui.horizontal(|ui| {
                    ui.colored_label(color, msg);
                    if ui.small_button("Dismiss").clicked() {
                        self.banner = None;
                    }
                });
                ui.separator();
            }

            egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                Tab::Overview => self.draw_overview(ui),
                Tab::RoutingAndR2 => self.draw_routing_and_r2(ui),
                Tab::Agents => self.draw_agents(ui),
                Tab::PathMap => self.draw_path_map(ui),
                Tab::Conflicts => self.draw_conflicts(ui),
                Tab::Workarounds => self.draw_workarounds(ui),
            });
        });
    }
}

impl DashboardApp {
    fn draw_overview(&mut self, ui: &mut egui::Ui) {
        let Some(snap) = self.snap.clone() else {
            ui.label("Waiting for chatsync-daemon snapshot…");
            return;
        };

        ui.group(|ui| {
            ui.strong("Live Status");
            ui.label(format!("Device: {} ({})", snap.config.device_name, &snap.config.device_id[..8.min(snap.config.device_id.len())]));
            ui.label(format!("Vault fingerprint: {}  (must match on all paired PCs)", snap.vault_fingerprint));
            ui.label(format!("Active route: {}", snap.active_route));
            ui.label(format!(
                "Power: {} | Windows EcoQoS (Efficiency Mode): {}",
                if snap.on_battery { "On Battery (slower cloud polls)" } else { "AC Power" },
                if snap.eco_qos_enabled { "ON" } else { "Off / Non-Windows" }
            ));
            ui.horizontal(|ui| {
                let label = if snap.config.active_sync_enabled {
                    "Pause / Return to Inspect Mode"
                } else {
                    "Enable Active Sync"
                };
                if ui.button(label).clicked() {
                    self.exec(IpcCommand::SetActiveSync {
                        enabled: !snap.config.active_sync_enabled,
                    });
                }
                if ui.button("Sync Now").clicked() {
                    self.exec(IpcCommand::SyncNow);
                }
                if ui.button("Rollback Last Change").clicked() {
                    self.exec(IpcCommand::RollbackLast);
                }
            });
            ui.add_space(4.0);
            let mut autostart = snap.config.autostart_enabled;
            if ui
                .checkbox(&mut autostart, "Start with Windows (HKCU Run entry)")
                .changed()
            {
                self.exec(IpcCommand::SetAutostart { enabled: autostart });
            }
            ui.label(
                egui::RichText::new("What this does: Starts in safe Inspect Mode so nothing moves until you opt in. When enabled, chatsync detects changes via zero-polling OS events.")
                    .small()
                    .weak(),
            );
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            let ver = if snap.app_version.is_empty() {
                env!("CARGO_PKG_VERSION")
            } else {
                snap.app_version.as_str()
            };
            ui.strong(format!("Updates (v{ver})"));
            let status_text = snap
                .update
                .message
                .as_deref()
                .unwrap_or("Checks GitHub Releases automatically via ETag (304 = zero rate-limit burn).");
            let status_color = match snap.update.state {
                UpdateState::Available | UpdateState::UpToDate => {
                    egui::Color32::from_rgb(34, 197, 94)
                }
                UpdateState::Checking | UpdateState::Downloading | UpdateState::Installing => {
                    egui::Color32::from_rgb(6, 182, 212)
                }
                UpdateState::Error => egui::Color32::from_rgb(239, 68, 68),
                UpdateState::Idle => ui.visuals().text_color(),
            };
            ui.colored_label(status_color, status_text);
            ui.horizontal(|ui| {
                let mut auto_upd = snap.config.auto_update_enabled;
                if ui
                    .checkbox(&mut auto_upd, "Instant auto-update from GitHub Releases (SHA-256 verified)")
                    .changed()
                {
                    self.exec(IpcCommand::SetAutoUpdate { enabled: auto_upd });
                }
                if ui.button("Check Now").clicked() {
                    self.exec(IpcCommand::CheckForUpdates);
                }
                if let Some(new_ver) = &snap.update.available_version {
                    if ui.button(format!("Update to v{new_ver} Now")).clicked() {
                        self.exec(IpcCommand::InstallUpdate);
                    }
                }
            });
            if !snap.update.can_auto_install {
                ui.label(
                    egui::RichText::new("Running from a portable/admin directory — updates download & verify SHA-256, then open the installer wizard.")
                        .small()
                        .weak(),
                );
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            let paired_count = snap.peers.iter().filter(|p| p.paired).count();
            ui.strong(format!(
                "PCs on Same Network ({} detected · {} paired)",
                snap.peers.len(),
                paired_count
            ));
            if snap.peers.is_empty() {
                ui.label("No other threadloom PC detected on this Wi-Fi/LAN right now.");
                ui.label(
                    egui::RichText::new("Tip: Make sure both PCs are running threadloom on the same Private Wi-Fi/LAN and allowed through Windows Firewall. Closed-PC handoffs use R2 / Hub automatically in Auto mode.")
                        .small()
                        .weak(),
                );
            } else {
                for p in &snap.peers {
                    ui.horizontal(|ui| {
                        ui.strong(&p.device_name);
                        ui.label(egui::RichText::new(format!("({})", p.addr)).weak());
                        if p.paired {
                            ui.colored_label(
                                egui::Color32::from_rgb(34, 197, 94),
                                "[Paired — Wi-Fi P2P ready]",
                            );
                        } else {
                            ui.colored_label(
                                egui::Color32::from_rgb(245, 158, 11),
                                "[Detected — Not Paired]",
                            );
                            if !p.vault_fingerprint.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!("fp: {}", p.vault_fingerprint))
                                        .small()
                                        .weak(),
                                );
                            }
                            if ui.small_button("Connect / Pair").clicked() {
                                self.exec(IpcCommand::InitiateLanPair {
                                    device_id: p.device_id.clone(),
                                });
                            }
                        }
                    });
                }
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.strong("Cloudflare R2 Free-Tier Meter (Estimated Locally)");
            let gb = snap.r2_usage.stored_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            ui.label(format!(
                "Class A (writes/lists): {} / 1,000,000 ({:.2}%)   [safety cap: {}]",
                snap.r2_usage.class_a_ops,
                snap.r2_usage.class_a_pct_free_tier(),
                snap.r2_usage.class_a_cap
            ));
            ui.label(format!(
                "Class B (reads/heads): {} / 10,000,000 ({:.2}%)   [safety cap: {}]",
                snap.r2_usage.class_b_ops,
                snap.r2_usage.class_b_pct_free_tier(),
                snap.r2_usage.class_b_cap
            ));
            ui.label(format!("Estimated stored packs: {:.2} / 10.00 GB", gb));
        });

        if !snap.workarounds.is_empty() {
            ui.add_space(8.0);
            ui.strong("Notices & Suggested Fixes");
            for card in &snap.workarounds {
                ui.group(|ui| {
                    ui.strong(&card.title);
                    ui.label(&card.explanation);
                    ui.label(egui::RichText::new(format!("Fix / Workaround: {}", card.workaround)).italics());
                });
            }
        }
    }

    fn draw_routing_and_r2(&mut self, ui: &mut egui::Ui) {
        let Some(snap) = self.snap.clone() else {
            return;
        };

        ui.group(|ui| {
            ui.strong("1. Sync Mode (Choose Wi-Fi vs. Cloud)");
            for mode in [
                SyncMode::Auto,
                SyncMode::LanOnly,
                SyncMode::CloudOnly,
                SyncMode::Paused,
            ] {
                let selected = snap.config.sync_mode == mode;
                if ui.radio(selected, mode.label()).clicked() && !selected {
                    self.exec(IpcCommand::SetSyncMode { mode });
                }
                ui.label(egui::RichText::new(format!("   {}", mode.description())).small().weak());
            }
            ui.add_space(4.0);
            let mut fast_batt = snap.config.keep_fast_cloud_on_battery;
            if ui
                .checkbox(
                    &mut fast_batt,
                    "Keep fast cloud polling while on battery (uses more power)",
                )
                .changed()
            {
                self.exec(IpcCommand::SetBatteryFastCloud { enabled: fast_batt });
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.strong("2. Device Pairing (Zero-Knowledge Vault Key)");
            ui.label(
                egui::RichText::new("What this does: Both PCs must share the same 256-bit Vault Key so they encrypt/decrypt packs locally and authenticate Wi-Fi discovery beacons.")
                    .small()
                    .weak(),
            );
            ui.horizontal(|ui| {
                if ui.button("Reveal My Pairing Code").clicked() {
                    self.exec(IpcCommand::ExportPairingCode);
                }
                if !self.exported_code.is_empty() {
                    ui.add(egui::TextEdit::singleline(&mut self.exported_code).desired_width(360.0));
                }
            });
            ui.horizontal(|ui| {
                ui.label("Paste code from PC A:");
                ui.add(egui::TextEdit::singleline(&mut self.import_code).desired_width(300.0));
                if ui.button("Import & Pair").clicked() {
                    let code = self.import_code.trim().to_string();
                    self.exec(IpcCommand::ImportPairingCode { code });
                }
            });
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.strong("3. BYO Cloud Mailbox (Cloudflare R2 / Backblaze B2 / S3)");
            ui.label(
                egui::RichText::new("What this does: Keeps encrypted packs waiting when your other PC is closed or off your home Wi-Fi. Secret Access Key is saved in your OS Keyring — never in plaintext config.")
                    .small()
                    .weak(),
            );
            ui.checkbox(&mut self.cloud_enabled, "Enable cloud mailbox");
            ui.horizontal(|ui| {
                for p in [
                    CloudProvider::CloudflareR2,
                    CloudProvider::BackblazeB2,
                    CloudProvider::CustomS3,
                ] {
                    if ui.selectable_value(&mut self.provider, p, p.label()).clicked() {
                        if p == CloudProvider::CloudflareR2 && self.region.is_empty() {
                            self.region = "auto".into();
                        }
                    }
                }
            });
            egui::Grid::new("r2_grid").num_columns(2).show(ui, |ui| {
                ui.label("Endpoint URL:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.endpoint)
                        .hint_text("https://<ACCOUNT_ID>.r2.cloudflarestorage.com")
                        .desired_width(360.0),
                );
                ui.end_row();
                ui.label("Region:");
                ui.add(egui::TextEdit::singleline(&mut self.region).desired_width(140.0));
                ui.end_row();
                ui.label("Bucket:");
                ui.add(egui::TextEdit::singleline(&mut self.bucket).desired_width(240.0));
                ui.end_row();
                ui.label("Access Key ID:");
                ui.add(egui::TextEdit::singleline(&mut self.access_key_id).desired_width(300.0));
                ui.end_row();
                ui.label("Secret Access Key:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.secret_input)
                        .password(true)
                        .hint_text("Leave blank to keep existing Keyring secret")
                        .desired_width(300.0),
                );
                ui.end_row();
                ui.label("Optional prefix:");
                ui.add(egui::TextEdit::singleline(&mut self.prefix).desired_width(200.0));
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.button("Save Cloud Settings").clicked() {
                    let secret = if self.secret_input.trim().is_empty() {
                        None
                    } else {
                        Some(self.secret_input.trim().to_string())
                    };
                    self.secret_input.clear();
                    self.exec(IpcCommand::SaveCloudConfig {
                        provider: self.provider,
                        endpoint: self.endpoint.trim().to_string(),
                        region: self.region.trim().to_string(),
                        bucket: self.bucket.trim().to_string(),
                        access_key_id: self.access_key_id.trim().to_string(),
                        secret_access_key: secret,
                        prefix: self.prefix.trim().to_string(),
                        enabled: self.cloud_enabled,
                    });
                }
                if ui.button("Test Connection (1 HEAD)").clicked() {
                    self.exec(IpcCommand::TestCloudConnection);
                }
            });
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.strong("4. Optional Pure-LAN Hub Folder (No Cloud Needed)");
            ui.label(
                egui::RichText::new("What this does: Point to a shared folder on an always-on NAS, Raspberry Pi, or SMB share initialized with `chatsync-daemon --mode hub --dir <path>`.")
                    .small()
                    .weak(),
            );
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.lan_hub_input).desired_width(340.0));
                if ui.button("Browse…").clicked() {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        self.lan_hub_input = dir.to_string_lossy().to_string();
                    }
                }
                if ui.button("Save Hub").clicked() {
                    let val = if self.lan_hub_input.trim().is_empty() {
                        None
                    } else {
                        Some(self.lan_hub_input.trim().to_string())
                    };
                    self.exec(IpcCommand::SetLanHubDir { path: val });
                }
            });
        });
    }

    fn draw_agents(&mut self, ui: &mut egui::Ui) {
        let Some(snap) = self.snap.clone() else {
            return;
        };
        for agent in &snap.agents {
            let mut enabled = match agent.agent {
                AgentKind::ClaudeCode => snap.config.enable_claude_code,
                AgentKind::Codex => snap.config.enable_codex,
                AgentKind::Antigravity => snap.config.enable_antigravity,
            };
            let badge_color = if !agent.schema_ok {
                egui::Color32::from_rgb(239, 68, 68)
            } else if agent.write_enabled && enabled {
                egui::Color32::from_rgb(34, 197, 94)
            } else {
                egui::Color32::from_rgb(245, 158, 11)
            };
            let badge_text = if !agent.schema_ok {
                "SCHEMA DRIFT"
            } else if agent.pending_imports > 0 {
                "PENDING"
            } else if agent.write_enabled && enabled {
                "LIVE"
            } else if enabled {
                "INSPECT"
            } else {
                "OFF"
            };
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.strong(agent.agent.display_name());
                    ui.colored_label(badge_color, format!("[{badge_text}]"));
                    ui.separator();
                    ui.label(&agent.status);
                    if let Some(ago) = &agent.last_sync_ago {
                        ui.label(egui::RichText::new(format!("({ago})")).small().weak());
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let toggle_label = if enabled { "Sync Enabled" } else { "Sync Off" };
                        if ui.checkbox(&mut enabled, toggle_label).changed() {
                            self.exec(IpcCommand::SetAgentEnabled {
                                agent: agent.agent,
                                enabled,
                            });
                        }
                    });
                });
                ui.label(&agent.detail);
                if let Some(w) = &agent.warning {
                    ui.colored_label(egui::Color32::from_rgb(245, 158, 11), w);
                }
                if agent.agent == AgentKind::ClaudeCode && agent.warning.is_some() {
                    if ui.button("Raise Retention to 365 Days (saves backup first)").clicked() {
                        self.exec(IpcCommand::RaiseClaudeRetention { days: 365 });
                    }
                }
                if !enabled && agent.schema_ok {
                    ui.label(
                        egui::RichText::new("Safe default: toggle 'Sync Enabled' above (and enable Active Sync on Overview) to allow writes for this agent.")
                            .small()
                            .weak(),
                    );
                } else if !agent.schema_ok {
                    ui.label(
                        egui::RichText::new("Paused fail-closed because local schema did not match expected tables/columns.")
                            .small()
                            .weak(),
                    );
                } else if agent.agent == AgentKind::Codex {
                    ui.label(
                        egui::RichText::new("Phase 2 adapter: append-tail .jsonl, hash-gated .jsonl.zst, session_index merge, and per-thread SQLite row upsert (never overwrites whole DB).")
                            .small()
                            .weak(),
                    );
                } else if agent.agent == AgentKind::Antigravity {
                    ui.label(
                        egui::RichText::new("Phase 2 adapter: WAL-gated SQLite snapshots with PRAGMA quick_check, per-conversation summary row merge, and incremental brain/ artifacts.")
                            .small()
                            .weak(),
                    );
                }
            });
            ui.add_space(6.0);
        }
    }

    fn draw_path_map(&mut self, ui: &mut egui::Ui) {
        let Some(snap) = self.snap.clone() else {
            return;
        };
        ui.label(
            egui::RichText::new("What this does: Maps a project ID (normalized Git remote URL or original folder path) to this PC's local clone path so Claude Code / Codex / Antigravity recognize synced sessions.")
                .small()
                .weak(),
        );
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.strong("Add / Update Path Mapping");
            egui::Grid::new("pm_grid").num_columns(2).show(ui, |ui| {
                ui.label("Project ID:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.map_project_id)
                        .hint_text("github.com/user/repo or C:\\Users\\alice\\repo")
                        .desired_width(340.0),
                );
                ui.end_row();
                ui.label("Label:");
                ui.add(egui::TextEdit::singleline(&mut self.map_label).desired_width(200.0));
                ui.end_row();
                ui.label("Local folder:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.map_local_path).desired_width(280.0));
                    if ui.button("Browse…").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            self.map_local_path = dir.to_string_lossy().to_string();
                        }
                    }
                });
                ui.end_row();
            });
            if ui.button("Save Mapping").clicked() {
                self.exec(IpcCommand::AddPathMapping {
                    project_id: self.map_project_id.trim().to_string(),
                    label: self.map_label.trim().to_string(),
                    local_path: self.map_local_path.trim().to_string(),
                });
            }
        });
        ui.add_space(8.0);
        ui.strong("Saved Mappings");
        if snap.path_mappings.is_empty() {
            ui.label("No custom mappings yet. Needed only when folder paths differ between your PCs.");
        } else {
            for m in &snap.path_mappings {
                ui.label(format!("• {} ({}) → {}", m.label, m.project_id, m.local_path.display()));
            }
        }
    }

    fn draw_conflicts(&mut self, ui: &mut egui::Ui) {
        let Some(snap) = self.snap.clone() else {
            return;
        };
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.strong(format!("Pending Imports ({})", snap.pending_imports.len()));
                if !snap.pending_imports.is_empty() && ui.button("Apply All Now").clicked() {
                    self.exec(IpcCommand::ApplyPendingImports);
                }
            });
            if snap.pending_imports.is_empty() {
                ui.label("Nothing queued.");
            } else {
                for p in &snap.pending_imports {
                    ui.label(format!("• [{}] {} — {}", p.agent.display_name(), p.session_id, p.reason));
                }
            }
        });
        ui.add_space(8.0);
        ui.group(|ui| {
            ui.strong(format!("Offline Conflict Forks ({})", snap.conflicts.len()));
            if snap.conflicts.is_empty() {
                ui.label("Zero conflicts.");
            } else {
                for c in &snap.conflicts {
                    ui.horizontal(|ui| {
                        ui.label(&c.summary);
                        if ui.button("Mark Resolved").clicked() {
                            self.exec(IpcCommand::ResolveConflict {
                                conflict_id: c.id.clone(),
                            });
                        }
                    });
                }
            }
        });
    }

    fn draw_workarounds(&mut self, ui: &mut egui::Ui) {
        let items = [
            ("Two PCs on same Wi-Fi not seeing each other", "Public/hotel/campus Wi-Fi often enables AP isolation (blocking multicast/peer-to-peer traffic). Workaround: switch Sync Mode to 'Cloud Only (BYO R2)' while away from home."),
            ("PC A closed right as a response ended", "In Auto mode, chatsync sends instantly over Wi-Fi AND persists the sealed pack to ~/.chatsync/pending_cloud/ (100 MB cap) so the lazy idle / pre-sleep R2 checkpoint uploads the actual encrypted pack, then deletes it once confirmed. Stale packs (>7 days) clean up automatically on AC power only."),
            ("Chat synced, but code on disk differs", "Conversations do not contain uncommitted files or branches. Check Git mismatch warnings on Overview, or opt-in apply a patch with: chatsync-daemon apply-wip --cwd <repo> --patch <file.patch> (refuses dirty trees and runs git apply --check first)."),
            ("Codex & Antigravity Phase 2 safety", "Codex and Antigravity sync toggles start OFF by default until you opt in on the Agents tab. Both skip running DB overwrites, keep unrelated local rows, run rollback snapshots before every write, and fork conflicts so zero turns are lost."),
            ("Do I need a credit card for Cloudflare R2?", "R2 is $0/mo inside 10 GB + 1M Class A + 10M Class B + unlimited egress, but requires a card on file. Prefer no card? Select the Backblaze B2 preset (10 GB free, no card) or use a pure-LAN Hub folder."),
            ("Agent DB schema changed after update", "Adapters run schema checks on startup and pause ONLY the affected tool safely (never corrupting live DBs). Update chatsync when a new schema release lands."),
            ("What files are NEVER uploaded?", "auth.json, .credentials.json, mcp_oauth_tokens.json, *.env, *.key, *.pem, installation_id, caches, lock files, logs_2.sqlite, worktrees/, daemon/, crashes/, and remote_control_enrollments are strictly denylisted."),
        ];
        for (title, body) in items {
            ui.group(|ui| {
                ui.strong(title);
                ui.label(body);
            });
            ui.add_space(4.0);
        }
    }

    fn draw_pairing_modal(&mut self, ctx: &egui::Context, prompt: &PairingPromptSnapshot) {
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("pairing_modal_backdrop"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    0.0,
                    egui::Color32::from_rgba_unmultiplied(8, 12, 22, 232),
                );
            });

        egui::Area::new(egui::Id::new("pairing_modal_card"))
            .order(egui::Order::Tooltip)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                let accent = match prompt.kind {
                    PairingPromptKind::IncomingRequest => egui::Color32::from_rgb(6, 182, 212),
                    PairingPromptKind::OutgoingWaiting => egui::Color32::from_rgb(59, 130, 246),
                    PairingPromptKind::Completed => egui::Color32::from_rgb(34, 197, 94),
                    PairingPromptKind::Declined | PairingPromptKind::Error => {
                        egui::Color32::from_rgb(239, 68, 68)
                    }
                };
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(18, 25, 40))
                    .stroke(egui::Stroke::new(2.5_f32, accent))
                    .corner_radius(14.0)
                    .inner_margin(egui::Margin::same(32))
                    .show(ui, |ui| {
                        ui.set_min_width(480.0);
                        ui.set_max_width(560.0);
                        ui.vertical_centered(|ui| {
                            let headline = match prompt.kind {
                                PairingPromptKind::IncomingRequest => "CONNECT TO THIS PC?",
                                PairingPromptKind::OutgoingWaiting => "PAIRING REQUEST SENT",
                                PairingPromptKind::Completed => "PAIRED & CONNECTED!",
                                PairingPromptKind::Declined => "PAIRING CANCELLED",
                                PairingPromptKind::Error => "PAIRING FAILED",
                            };
                            ui.label(
                                egui::RichText::new(headline)
                                    .size(28.0)
                                    .strong()
                                    .color(accent),
                            );
                            ui.add_space(10.0);
                            let sub = match prompt.kind {
                                PairingPromptKind::IncomingRequest => {
                                    format!(
                                        "{} ({}) is trying to pair with this PC!",
                                        prompt.peer_device_name, prompt.peer_addr
                                    )
                                }
                                _ => prompt.message.clone(),
                            };
                            ui.label(
                                egui::RichText::new(sub)
                                    .size(16.0)
                                    .color(egui::Color32::WHITE),
                            );

                            if !prompt.sas_code.is_empty()
                                && matches!(
                                    prompt.kind,
                                    PairingPromptKind::IncomingRequest
                                        | PairingPromptKind::OutgoingWaiting
                                )
                            {
                                ui.add_space(18.0);
                                ui.label(
                                    egui::RichText::new("Verify this code matches on both screens:")
                                        .small()
                                        .weak(),
                                );
                                ui.add_space(6.0);
                                egui::Frame::new()
                                    .fill(egui::Color32::from_rgb(10, 15, 28))
                                    .stroke(egui::Stroke::new(1.0_f32, accent))
                                    .corner_radius(10.0)
                                    .inner_margin(egui::Margin::symmetric(28, 12))
                                    .show(ui, |ui| {
                                        ui.label(
                                            egui::RichText::new(&prompt.sas_code)
                                                .size(36.0)
                                                .monospace()
                                                .strong()
                                                .color(egui::Color32::WHITE),
                                        );
                                    });
                            }

                            if let Some(exp) = prompt.expires_at {
                                if matches!(
                                    prompt.kind,
                                    PairingPromptKind::IncomingRequest
                                        | PairingPromptKind::OutgoingWaiting
                                ) {
                                    let secs = (exp - chrono::Utc::now()).num_seconds().max(0);
                                    ui.add_space(10.0);
                                    ui.label(
                                        egui::RichText::new(format!("Expires in {secs}s"))
                                            .small()
                                            .weak(),
                                    );
                                }
                            }

                            ui.add_space(22.0);
                            ui.horizontal(|ui| {
                                let spacing = 16.0;
                                ui.spacing_mut().item_spacing.x = spacing;
                                match prompt.kind {
                                    PairingPromptKind::IncomingRequest => {
                                        let accept_btn = egui::Button::new(
                                            egui::RichText::new("  ACCEPT & PAIR  ")
                                                .size(16.0)
                                                .strong()
                                                .color(egui::Color32::WHITE),
                                        )
                                        .fill(egui::Color32::from_rgb(22, 163, 74))
                                        .min_size(egui::vec2(180.0, 44.0));
                                        if ui.add(accept_btn).clicked() {
                                            self.exec(IpcCommand::RespondLanPair {
                                                request_id: prompt.request_id.clone(),
                                                accept: true,
                                            });
                                        }
                                        let decline_btn = egui::Button::new(
                                            egui::RichText::new("  DECLINE  ")
                                                .size(16.0)
                                                .color(egui::Color32::WHITE),
                                        )
                                        .fill(egui::Color32::from_rgb(185, 28, 28))
                                        .min_size(egui::vec2(140.0, 44.0));
                                        if ui.add(decline_btn).clicked() {
                                            self.exec(IpcCommand::RespondLanPair {
                                                request_id: prompt.request_id.clone(),
                                                accept: false,
                                            });
                                        }
                                    }
                                    PairingPromptKind::OutgoingWaiting => {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new("Cancel").size(15.0),
                                                )
                                                .min_size(egui::vec2(140.0, 40.0)),
                                            )
                                            .clicked()
                                        {
                                            self.exec(IpcCommand::RespondLanPair {
                                                request_id: prompt.request_id.clone(),
                                                accept: false,
                                            });
                                        }
                                    }
                                    PairingPromptKind::Completed
                                    | PairingPromptKind::Declined
                                    | PairingPromptKind::Error => {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new("OK").size(15.0),
                                                )
                                                .min_size(egui::vec2(120.0, 40.0)),
                                            )
                                            .clicked()
                                        {
                                            self.exec(IpcCommand::DismissPairingPrompt);
                                        }
                                    }
                                }
                            });
                        });
                    });
            });
    }
}

fn main() -> eframe::Result<()> {
    std::panic::set_hook(Box::new(|info| {
        let path = chatsync_home().join("crash-ui.log");
        let msg = format!("[{}] UI PANIC: {info}\n", chrono::Utc::now().to_rfc3339());
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, msg.as_bytes()));
    }));
    // Prevent duplicate dashboard windows on rapid relaunch.
    #[cfg(windows)]
    let _ui_instance = match acquire_ui_singleton() {
        Some(guard) => guard,
        None => return Ok(()),
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([860.0, 620.0])
            .with_title(format!("threadloom v{} — Local-First Agent Chat Sync", env!("CARGO_PKG_VERSION"))),
        ..Default::default()
    };
    eframe::run_native(
        "chatsync-ui",
        options,
        Box::new(|_cc| Ok(Box::new(DashboardApp::new()))),
    )
}

#[cfg(windows)]
struct UiMutexGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for UiMutexGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn acquire_ui_singleton() -> Option<UiMutexGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let name: Vec<u16> = "Local\\chatsync-ui.singleton\0".encode_utf16().collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Some(UiMutexGuard(std::ptr::null_mut()));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        return None;
    }
    Some(UiMutexGuard(handle))
}
