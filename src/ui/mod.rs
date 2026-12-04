mod modals;
mod widgets;

use crate::models::{
    APP_VERSION, ActiveTab, AppUpdateMsg, AppUpdateState, DEFAULT_FINALMASK_STR, EndpointPreset,
    GITHUB_REPO_URL, LogEntry, LogLevel, ReleaseInfo, ResultSort, ScanParams, Strategy, WorkerMsg,
    WorkingResult, XrayMsg, XrayUpdateState,
};
use crate::probe::spawn_worker;
use crate::proxy::{build_exported_config, parse_proxy_input};
use crate::updater::{
    format_version_tag, is_newer_version, resolve_base_dir, spawn_app_self_update,
    spawn_app_update_check, spawn_detect_xray_version, spawn_xray_download_install,
    spawn_xray_update_check, xray_bin_name,
};
use chrono::Local;
use eframe::egui;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;
use tokio::sync::watch;
use widgets::*;

pub struct CipherStudioApp {
    base_dir: PathBuf,
    xray_path: PathBuf,
    xray_version: Option<String>,
    xray_detecting: bool,
    xray_state: XrayUpdateState,
    xray_tx: Sender<XrayMsg>,
    xray_rx: Receiver<XrayMsg>,
    show_xray_modal: bool,

    proxy_input: String,
    expand_link: bool,
    expand_fm: bool,
    hide_settings: bool,
    show_about: bool,
    parsed_summary: Result<String, String>,

    target_found: NumInput,
    max_attempts: NumInput,
    timeout_secs: NumInput,
    run_ref: bool,
    strategy: Strategy,

    preset: EndpointPreset,
    ping_url: String,
    dl_url: String,
    ul_url: String,

    override_fm: bool,
    fm_input: String,

    active_tab: ActiveTab,
    result_sort: ResultSort,
    is_running: bool,
    is_stopping: bool,
    status_label: String,
    tried_count: usize,
    progress_pct: f32,

    logs: Vec<LogEntry>,
    results: Vec<WorkingResult>,

    rx: Option<Receiver<WorkerMsg>>,
    stop_tx: Option<watch::Sender<bool>>,

    app_update_state: AppUpdateState,
    app_update_tx: Sender<AppUpdateMsg>,
    app_update_rx: Receiver<AppUpdateMsg>,
}

impl CipherStudioApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_theme(&cc.egui_ctx);

        let base_dir = resolve_base_dir();
        let xray_path = base_dir.join(xray_bin_name());
        let (xray_tx, xray_rx) = mpsc::channel();
        let (app_update_tx, app_update_rx) = mpsc::channel();
        let (ping, dl, ul) = EndpointPreset::WorkerSafe.urls().unwrap();

        let mut app = Self {
            base_dir,
            xray_path: xray_path.clone(),
            xray_version: None,
            xray_detecting: false,
            xray_state: XrayUpdateState::Idle,
            xray_tx,
            xray_rx,
            show_xray_modal: false,

            proxy_input: String::new(),
            expand_link: false,
            expand_fm: false,
            hide_settings: false,
            show_about: false,
            parsed_summary: Err(
                "Waiting for a proxy link (vless://, trojan://, vmess:// or JSON)".into(),
            ),
            target_found: NumInput::new(5, 0, 500, 1),
            max_attempts: NumInput::new(40, 1, 1000, 5),
            timeout_secs: NumInput::new(15, 3, 60, 1),
            run_ref: true,
            strategy: Strategy::Engineered,
            preset: EndpointPreset::WorkerSafe,
            ping_url: ping.into(),
            dl_url: dl.into(),
            ul_url: ul.into(),
            override_fm: true,
            fm_input: DEFAULT_FINALMASK_STR.into(),
            active_tab: ActiveTab::Console,
            result_sort: ResultSort::BestPing,
            is_running: false,
            is_stopping: false,
            status_label: "IDLE".into(),
            tried_count: 0,
            progress_pct: 0.0,
            logs: Vec::new(),
            results: Vec::new(),
            rx: None,
            stop_tx: None,
            app_update_state: AppUpdateState::Idle,
            app_update_tx,
            app_update_rx,
        };
        app.push_log(
            format!("CipherForge v{APP_VERSION} ready. Xray: {}", xray_path.display()),
            LogLevel::Info,
        );
        app.push_log(
            "Paste a VLESS / Trojan / VMess link in the left panel and click 'Start Search'.",
            LogLevel::Info,
        );
        app.trigger_xray_version_detect();
        app
    }

    fn push_log(&mut self, text: impl Into<String>, level: LogLevel) {
        self.logs.push(LogEntry {
            time: Local::now().format("%H:%M:%S").to_string(),
            text: text.into(),
            level,
        });
        if self.logs.len() > 2000 {
            let drain = self.logs.len() - 2000;
            self.logs.drain(0..drain);
        }
    }

    fn refresh_proxy_badge(&mut self) {
        if self.proxy_input.trim().is_empty() {
            self.parsed_summary = Err(
                "Waiting for a proxy link (vless://, trojan://, vmess:// or JSON)".into(),
            );
            return;
        }
        self.parsed_summary = parse_proxy_input(&self.proxy_input).map(|(_, s)| s);
    }

    pub(super) fn trigger_xray_version_detect(&mut self) {
        self.xray_version = None;
        if !self.xray_path.exists() {
            self.xray_detecting = false;
            return;
        }
        self.xray_detecting = true;
        spawn_detect_xray_version(self.xray_path.clone(), self.xray_tx.clone());
    }

    pub(super) fn trigger_xray_update_check(&mut self) {
        if matches!(
            self.xray_state,
            XrayUpdateState::Checking | XrayUpdateState::Installing { .. }
        ) {
            return;
        }
        self.xray_state = XrayUpdateState::Checking;
        spawn_xray_update_check(self.xray_tx.clone());
    }

    pub(super) fn trigger_xray_install(&mut self, release: Option<ReleaseInfo>) {
        if self.is_running
            || matches!(
                self.xray_state,
                XrayUpdateState::Checking | XrayUpdateState::Installing { .. }
            )
        {
            return;
        }
        let target_path = if self.xray_path.exists() {
            self.xray_path.clone()
        } else {
            self.base_dir.join(xray_bin_name())
        };
        self.xray_state = XrayUpdateState::Installing {
            stage: "Preparing Xray Core download...".into(),
            progress: 0.02,
        };
        spawn_xray_download_install(release, target_path, self.xray_tx.clone());
    }

    pub(super) fn trigger_app_update_check(&mut self) {
        if matches!(
            self.app_update_state,
            AppUpdateState::Checking | AppUpdateState::Updating { .. }
        ) {
            return;
        }
        self.app_update_state = AppUpdateState::Checking;
        spawn_app_update_check(self.app_update_tx.clone());
    }

    pub(super) fn trigger_app_self_update(&mut self, download_url: String) {
        if self.is_running
            || matches!(
                self.app_update_state,
                AppUpdateState::Checking | AppUpdateState::Updating { .. }
            )
        {
            return;
        }
        self.app_update_state = AppUpdateState::Updating {
            stage: "Preparing update download...".into(),
            progress: 0.02,
        };
        spawn_app_self_update(download_url, self.app_update_tx.clone());
    }

    fn poll_background_tasks(&mut self) {
        let mut finished = false;
        let mut drained = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(msg) = rx.try_recv() {
                drained.push(msg);
            }
        }
        for msg in drained {
            match msg {
                WorkerMsg::Log(txt, lvl) => self.push_log(txt, lvl),
                WorkerMsg::Progress { tried, pct } => {
                    self.tried_count = tried;
                    self.progress_pct = pct;
                }
                WorkerMsg::Found(item) => self.results.push(item),
                WorkerMsg::Finished { stopped } => {
                    self.is_running = false;
                    self.is_stopping = false;
                    self.status_label = if stopped {
                        "STOPPED".into()
                    } else {
                        "DONE".into()
                    };
                    finished = true;
                }
            }
        }
        if finished {
            self.rx = None;
            self.stop_tx = None;
        }

        let mut xray_msgs = Vec::new();
        while let Ok(msg) = self.xray_rx.try_recv() {
            xray_msgs.push(msg);
        }
        for msg in xray_msgs {
            match msg {
                XrayMsg::VersionDetected(ver) => {
                    self.xray_detecting = false;
                    self.xray_version = ver;
                }
                XrayMsg::CheckResult(Ok(info)) => {
                    let latest_disp = format_version_tag(&info.tag);
                    let needs_update = match &self.xray_version {
                        Some(curr) => is_newer_version(&info.tag, curr),
                        None => true,
                    };
                    if !self.xray_path.exists() || needs_update {
                        self.push_log(
                            format!("Xray Core update available: {latest_disp}"),
                            LogLevel::Warn,
                        );
                        self.xray_state = XrayUpdateState::Available(info);
                    } else {
                        self.push_log(
                            format!("Xray Core is up to date ({latest_disp})."),
                            LogLevel::Info,
                        );
                        self.xray_state = XrayUpdateState::UpToDate(latest_disp);
                    }
                }
                XrayMsg::CheckResult(Err(e)) => {
                    self.push_log(format!("Xray update check failed: {e}"), LogLevel::Warn);
                    self.xray_state = XrayUpdateState::Error(e);
                }
                XrayMsg::Progress { stage, progress } => {
                    self.xray_state = XrayUpdateState::Installing { stage, progress };
                }
                XrayMsg::InstallDone { path, tag } => {
                    self.xray_path = path.clone();
                    self.push_log(
                        format!("Xray Core {tag} installed cleanly at {}", path.display()),
                        LogLevel::Pass,
                    );
                    self.xray_state = XrayUpdateState::Installed(tag);
                    self.trigger_xray_version_detect();
                }
                XrayMsg::InstallFailed(e) => {
                    self.push_log(format!("Xray Core install failed: {e}"), LogLevel::Fail);
                    self.xray_state = XrayUpdateState::Error(e);
                }
            }
        }

        let mut app_msgs = Vec::new();
        while let Ok(msg) = self.app_update_rx.try_recv() {
            app_msgs.push(msg);
        }
        for msg in app_msgs {
            match msg {
                AppUpdateMsg::CheckResult(Ok(info)) => {
                    if is_newer_version(&info.tag, APP_VERSION) {
                        self.push_log(
                            format!(
                                "CipherForge update available: {} -> {}",
                                info.tag, info.html_url
                            ),
                            LogLevel::Warn,
                        );
                        self.app_update_state = AppUpdateState::Available(info);
                    } else {
                        self.push_log(
                            format!("CipherForge is up to date (v{APP_VERSION})."),
                            LogLevel::Info,
                        );
                        self.app_update_state =
                            AppUpdateState::UpToDate(format_version_tag(&info.tag));
                    }
                }
                AppUpdateMsg::CheckResult(Err(e)) => {
                    self.push_log(format!("App update check failed: {e}"), LogLevel::Warn);
                    self.app_update_state = AppUpdateState::Error(e);
                }
                AppUpdateMsg::Progress { stage, progress } => {
                    self.app_update_state = AppUpdateState::Updating { stage, progress };
                }
                AppUpdateMsg::ReadyToRestart(exe_path) => {
                    self.push_log(
                        "CipherForge updated successfully. Restarting...",
                        LogLevel::Pass,
                    );
                    let mut cmd = std::process::Command::new(&exe_path);
                    if let Some(dir) = exe_path.parent() {
                        cmd.current_dir(dir);
                    }
                    match cmd.spawn() {
                        Ok(_) => std::process::exit(0),
                        Err(e) => {
                            self.app_update_state = AppUpdateState::Error(format!(
                                "Updated on disk, but auto-restart failed ({e}). Please reopen CipherForge manually."
                            ));
                        }
                    }
                }
                AppUpdateMsg::Failed(e) => {
                    self.push_log(
                        format!("CipherForge self-update failed: {e}"),
                        LogLevel::Fail,
                    );
                    self.app_update_state = AppUpdateState::Error(e);
                }
            }
        }
    }

    fn start_scan(&mut self) {
        if !self.xray_path.exists() {
            self.push_log(
                format!(
                    "Xray binary not found at: {}. Open Xray Core Manager to download or select it.",
                    self.xray_path.display()
                ),
                LogLevel::Fail,
            );
            self.show_xray_modal = true;
            return;
        }
        let (base_cfg, summary) = match parse_proxy_input(&self.proxy_input) {
            Ok(v) => v,
            Err(e) => {
                self.push_log(format!("Invalid proxy link: {e}"), LogLevel::Fail);
                return;
            }
        };
        let fm_obj = if self.override_fm {
            match serde_json::from_str::<Value>(self.fm_input.trim()) {
                Ok(v) => Some(v),
                Err(e) => {
                    self.push_log(format!("Invalid Final Mask JSON: {e}"), LogLevel::Fail);
                    return;
                }
            }
        } else {
            None
        };

        self.results.clear();
        self.tried_count = 0;
        self.progress_pct = 0.0;
        self.is_running = true;
        self.is_stopping = false;
        self.status_label = "RUNNING".into();

        let (tx, rx) = mpsc::channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        self.rx = Some(rx);
        self.stop_tx = Some(stop_tx);

        let params = ScanParams {
            xray_path: self.xray_path.clone(),
            output_path: self.base_dir.join("working_ciphers.txt"),
            base_cfg,
            summary,
            target_found: self.target_found.value,
            max_attempts: self.max_attempts.value.max(1),
            timeout_secs: (self.timeout_secs.value as u64).max(3),
            run_ref: self.run_ref,
            strategy: self.strategy,
            override_fm: self.override_fm,
            fm_obj,
            ping_url: self.ping_url.trim().to_string(),
            dl_url: self.dl_url.trim().to_string(),
            ul_url: self.ul_url.trim().to_string(),
        };
        spawn_worker(params, tx, stop_rx);
    }

    fn stop_scan(&mut self) {
        if let Some(tx) = &self.stop_tx {
            let _ = tx.send(true);
            self.is_stopping = true;
            self.status_label = "STOPPING...".into();
            self.push_log("Stop requested. Terminating active test...", LogLevel::Warn);
        }
    }

    fn best_result(&self) -> Option<&WorkingResult> {
        self.results.iter().min_by(|a, b| {
            a.ping_ms
                .cmp(&b.ping_ms)
                .then_with(|| b.ul_kbps.cmp(&a.ul_kbps))
        })
    }

    fn sorted_results(&self) -> Vec<&WorkingResult> {
        let mut list: Vec<&WorkingResult> = self.results.iter().collect();
        match self.result_sort {
            ResultSort::BestPing => {
                list.sort_by(|a, b| {
                    a.ping_ms
                        .cmp(&b.ping_ms)
                        .then_with(|| b.ul_kbps.cmp(&a.ul_kbps))
                });
            }
            ResultSort::BestUpload => {
                list.sort_by(|a, b| {
                    b.ul_kbps
                        .cmp(&a.ul_kbps)
                        .then_with(|| a.ping_ms.cmp(&b.ping_ms))
                });
            }
            ResultSort::BestDownload => {
                list.sort_by(|a, b| {
                    b.dl_kbps
                        .cmp(&a.dl_kbps)
                        .then_with(|| a.ping_ms.cmp(&b.ping_ms))
                });
            }
            ResultSort::OrderFound => {
                list.sort_by_key(|r| r.index);
            }
        }
        list
    }

    fn has_active_background_work(&self) -> bool {
        self.is_running
            || self.xray_detecting
            || matches!(
                self.xray_state,
                XrayUpdateState::Checking | XrayUpdateState::Installing { .. }
            )
            || matches!(
                self.app_update_state,
                AppUpdateState::Checking | AppUpdateState::Updating { .. }
            )
    }

    fn draw_header(&mut self, ui: &mut egui::Ui) {
        egui::Frame {
            fill: BG_CARD,
            stroke: egui::Stroke::new(1.0, BORDER_CLR),
            corner_radius: egui::CornerRadius::same(10),
            inner_margin: egui::Margin::symmetric(16, 9),
            ..Default::default()
        }
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("CipherForge")
                                .size(19.5)
                                .color(FG_TEXT)
                                .strong(),
                        );
                        egui::Frame {
                            fill: INDIGO_SOFT,
                            stroke: egui::Stroke::new(1.0, INDIGO),
                            corner_radius: egui::CornerRadius::same(6),
                            inner_margin: egui::Margin::symmetric(7, 2),
                            ..Default::default()
                        }
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(format!("v{APP_VERSION}"))
                                    .size(11.5)
                                    .color(SKY)
                                    .strong(),
                            );
                        });
                    });
                    ui.label(
                        egui::RichText::new(
                            "TLS Cipher Suite Scanner & Evolutionary Optimizer for the F&F Method",
                        )
                        .size(12.0)
                        .color(FG_MUTED),
                    );
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;

                    // Right-to-left places label on right and dot on left => "● IDLE"
                    let (st_bg, st_border, st_dot, st_fg) = match self.status_label.as_str() {
                        "RUNNING" => (EMERALD_SOFT, EMERALD, EMERALD_HI, EMERALD_HI),
                        "STOPPING..." => (BG_ELEVATED, AMBER, AMBER, AMBER),
                        "DONE" => (INDIGO_SOFT, INDIGO, SKY, SKY),
                        "STOPPED" => (ROSE_SOFT, ROSE, ROSE_HI, ROSE_HI),
                        _ => (BG_ELEVATED, BORDER_CLR, FG_MUTED, FG_SECONDARY),
                    };
                    egui::Frame {
                        fill: st_bg,
                        stroke: egui::Stroke::new(1.0, st_border),
                        corner_radius: egui::CornerRadius::same(7),
                        inner_margin: egui::Margin::symmetric(11, 5),
                        ..Default::default()
                    }
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(
                                egui::RichText::new(&self.status_label)
                                    .size(12.0)
                                    .color(st_fg)
                                    .strong(),
                            );
                            draw_dot(ui, st_dot, 3.5);
                        });
                    });

                    let app_has_update =
                        matches!(self.app_update_state, AppUpdateState::Available(_));
                    let about_btn = if app_has_update {
                        egui::Button::new(
                            egui::RichText::new("Update Available")
                                .size(12.5)
                                .color(AMBER)
                                .strong(),
                        )
                        .fill(AMBER_SOFT)
                        .stroke(egui::Stroke::new(1.0, AMBER))
                    } else {
                        egui::Button::new("About")
                    };
                    if ui.add(about_btn).clicked() {
                        self.show_about = true;
                    }

                    if ui.button("GitHub").clicked() {
                        ui.ctx()
                            .open_url(egui::OpenUrl::new_tab(GITHUB_REPO_URL));
                    }

                    let toggle_lbl = if self.hide_settings {
                        "Show Settings"
                    } else {
                        "Hide Settings"
                    };
                    if ui.button(toggle_lbl).clicked() {
                        self.hide_settings = !self.hide_settings;
                    }

                    let xray_ok = self.xray_path.exists();
                    let xray_has_update =
                        matches!(self.xray_state, XrayUpdateState::Available(_));
                    let xray_installing =
                        matches!(self.xray_state, XrayUpdateState::Installing { .. });

                    let (x_text, x_clr, x_fill, x_stroke) = if xray_installing {
                        ("Xray: Updating...".to_string(), SKY, INDIGO_SOFT, INDIGO)
                    } else if !xray_ok {
                        ("Xray Missing".to_string(), ROSE_HI, ROSE_SOFT, ROSE)
                    } else if xray_has_update {
                        let v_part = self.xray_version.as_deref().unwrap_or("Ready");
                        (
                            format!("Xray {v_part} • Update"),
                            AMBER,
                            AMBER_SOFT,
                            AMBER,
                        )
                    } else if let Some(ver) = &self.xray_version {
                        (format!("Xray {ver}"), EMERALD_HI, EMERALD_SOFT, EMERALD)
                    } else {
                        ("Xray: Ready".to_string(), EMERALD_HI, EMERALD_SOFT, EMERALD)
                    };

                    let x_btn = egui::Button::new(
                        egui::RichText::new(x_text)
                            .size(12.5)
                            .color(x_clr)
                            .strong(),
                    )
                    .fill(x_fill)
                    .stroke(egui::Stroke::new(1.0, x_stroke));

                    let x_resp = ui.add(x_btn).on_hover_text(format!(
                        "Xray Core Manager\nPath: {}\nClick to check updates, download core, or change path.",
                        self.xray_path.display()
                    ));
                    if x_resp.clicked() {
                        self.show_xray_modal = true;
                    }
                });
            });
        });
    }

    fn draw_settings_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
        let sidebar_total_h = ui.available_height();

        egui::ScrollArea::vertical()
            .id_salt("settings_sidebar_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                let card_w = ui.available_width();
                let start_y = ui.cursor().top();

                // ---- Card 1: Proxy Target ----
                sidebar_card(ui, card_w, 0.0, |ui| {
                    ui.horizontal(|ui| {
                        draw_section_title(ui, "PROXY TARGET", SKY);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            if ui
                                .button(if self.expand_link { "Compact" } else { "Expand" })
                                .clicked()
                            {
                                self.expand_link = !self.expand_link;
                            }
                            if ui.button("Load .json").clicked()
                                && let Some(path) = rfd::FileDialog::new()
                                    .add_filter("JSON", &["json"])
                                    .pick_file()
                                && let Ok(content) = std::fs::read_to_string(&path)
                            {
                                if let Ok(obj) = serde_json::from_str::<Value>(&content)
                                    && let Some(outs) =
                                        obj.get("outbounds").and_then(|v| v.as_array())
                                {
                                    for o in outs {
                                        if let Some(s) = o.get("streamSettings")
                                            && let Some(fm) =
                                                s.get("finalmask").or_else(|| s.get("finalMask"))
                                        {
                                            self.fm_input = fm.to_string();
                                            break;
                                        }
                                    }
                                }
                                self.proxy_input = content;
                                self.refresh_proxy_badge();
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Paste").color(FG_TEXT).strong(),
                                    )
                                    .fill(INDIGO),
                                )
                                .clicked()
                                && let Some(txt) = read_clipboard()
                            {
                                self.proxy_input = txt.trim().to_string();
                                self.refresh_proxy_badge();
                            }
                        });
                    });

                    let (rows, max_h) = if self.expand_link { (6, 124.0) } else { (2, 48.0) };
                    let mut changed = false;
                    egui::ScrollArea::vertical()
                        .id_salt("proxy_input_scroll")
                        .max_height(max_h)
                        .show(ui, |ui| {
                            let resp = ui.add(
                                egui::TextEdit::multiline(&mut self.proxy_input)
                                    .desired_rows(rows)
                                    .desired_width(f32::INFINITY)
                                    .margin(egui::Margin::symmetric(9, 6))
                                    .hint_text("Paste vless://, trojan://, vmess:// or Xray JSON...")
                                    .font(egui::TextStyle::Monospace),
                            );
                            if resp.changed()
                                || attach_text_context_menu(&resp, &mut self.proxy_input, true)
                            {
                                changed = true;
                            }
                        });
                    if changed {
                        self.refresh_proxy_badge();
                    }

                    ui.add_space(1.0);
                    match &self.parsed_summary {
                        Ok(s) => {
                            egui::Frame {
                                fill: EMERALD_SOFT,
                                stroke: egui::Stroke::NONE,
                                corner_radius: egui::CornerRadius::same(6),
                                inner_margin: egui::Margin::symmetric(9, 5),
                                ..Default::default()
                            }
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    draw_dot(ui, EMERALD_HI, 3.2);
                                    ui.label(
                                        egui::RichText::new("Parsed:")
                                            .size(11.5)
                                            .color(EMERALD_HI)
                                            .strong(),
                                    );
                                    ui.label(egui::RichText::new(s).size(11.5).color(FG_TEXT));
                                });
                            });
                        }
                        Err(e) if self.proxy_input.trim().is_empty() => {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                draw_dot(ui, FG_MUTED, 2.8);
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(e)
                                            .size(11.5)
                                            .color(FG_MUTED)
                                            .italics(),
                                    )
                                    .wrap(),
                                );
                            });
                        }
                        Err(e) => {
                            draw_status_banner(ui, e, ROSE_SOFT, ROSE_HI, None, false);
                        }
                    }
                });

                // ---- Card 2: Scan & Generation Engine ----
                sidebar_card(ui, card_w, 0.0, |ui| {
                    draw_section_title(ui, "SCAN & GENERATION ENGINE", INDIGO);
                    ui.add_space(2.0);

                    let row_gap = 8.0;
                    let lbl_w = (ui.available_width() - NumInput::TOTAL_WIDTH - row_gap).max(120.0);

                    draw_labeled_row(
                        ui,
                        "Target working ciphers (0 = unlimited)",
                        lbl_w,
                        NumInput::HEIGHT,
                        row_gap,
                        |ui| self.target_found.draw(ui, "num_target_found"),
                    );
                    draw_labeled_row(
                        ui,
                        "Max scan attempts",
                        lbl_w,
                        NumInput::HEIGHT,
                        row_gap,
                        |ui| self.max_attempts.draw(ui, "num_max_attempts"),
                    );
                    draw_labeled_row(
                        ui,
                        "HTTP timeout (seconds)",
                        lbl_w,
                        NumInput::HEIGHT,
                        row_gap,
                        |ui| self.timeout_secs.draw(ui, "num_timeout_secs"),
                    );

                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new("Generation Strategy")
                            .size(11.5)
                            .color(FG_MUTED),
                    );
                    egui::ComboBox::from_id_salt("strategy_cb")
                        .width(ui.available_width())
                        .selected_text(self.strategy.label())
                        .show_ui(ui, |ui| {
                            for s in Strategy::ALL {
                                ui.selectable_value(&mut self.strategy, s, s.label());
                            }
                        });

                    ui.add_space(1.0);
                    ui.checkbox(
                        &mut self.run_ref,
                        egui::RichText::new("Run [REF] F&F baseline benchmark first")
                            .size(12.5)
                            .color(FG_SECONDARY),
                    );
                });

                // ---- Card 3: Test Endpoints ----
                sidebar_card(ui, card_w, 0.0, |ui| {
                    draw_section_title(ui, "TEST ENDPOINTS", PURPLE);
                    ui.add_space(2.0);

                    let label_w = 84.0;
                    let prev_preset = self.preset;
                    draw_labeled_row(ui, "Preset", label_w, 26.0, 8.0, |ui| {
                        egui::ComboBox::from_id_salt("preset_cb")
                            .width(ui.available_width())
                            .selected_text(self.preset.label())
                            .show_ui(ui, |ui| {
                                for p in EndpointPreset::ALL {
                                    ui.selectable_value(&mut self.preset, p, p.label());
                                }
                            });
                    });
                    if self.preset != prev_preset
                        && let Some((ping, dl, ul)) = self.preset.urls()
                    {
                        self.ping_url = ping.into();
                        self.dl_url = dl.into();
                        self.ul_url = ul.into();
                    }

                    for (lbl, val) in [
                        ("Ping (204)", &mut self.ping_url),
                        ("Download", &mut self.dl_url),
                        ("Upload", &mut self.ul_url),
                    ] {
                        let mut edited = false;
                        draw_labeled_row(ui, lbl, label_w, 26.0, 8.0, |ui| {
                            let resp = ui.add(
                                egui::TextEdit::singleline(val)
                                    .desired_width(ui.available_width())
                                    .margin(egui::Margin::symmetric(8, 5))
                                    .font(egui::TextStyle::Monospace),
                            );
                            if resp.changed() || attach_text_context_menu(&resp, val, true) {
                                edited = true;
                            }
                        });
                        if edited {
                            self.preset = EndpointPreset::Custom;
                        }
                    }
                });

                // ---- Card 4: Final Mask (aligns flush with bottom of console) ----
                let used_h = ui.cursor().top() - start_y;
                let rem_h = (sidebar_total_h - used_h).max(132.0);
                let fm_min_outer_h = if self.expand_fm {
                    rem_h.max(210.0)
                } else {
                    rem_h
                };

                sidebar_card(ui, card_w, fm_min_outer_h, |ui| {
                    ui.horizontal(|ui| {
                        draw_section_title(ui, "FINAL MASK", AMBER);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            if ui
                                .button(if self.expand_fm { "Compact" } else { "Expand" })
                                .clicked()
                            {
                                self.expand_fm = !self.expand_fm;
                            }
                            if ui.button("Validate").clicked() {
                                match serde_json::from_str::<Value>(self.fm_input.trim()) {
                                    Ok(v) => {
                                        self.fm_input = v.to_string();
                                        self.push_log("Final Mask JSON is valid.", LogLevel::Info);
                                    }
                                    Err(e) => self.push_log(
                                        format!("Final Mask JSON error: {e}"),
                                        LogLevel::Fail,
                                    ),
                                }
                            }
                            if ui.button("F&F Default").clicked() {
                                self.fm_input = DEFAULT_FINALMASK_STR.into();
                            }
                        });
                    });

                    ui.checkbox(
                        &mut self.override_fm,
                        egui::RichText::new("Apply / Override finalmask JSON")
                            .size(12.5)
                            .color(FG_SECONDARY),
                    );

                    let editor_h = ui.available_height().max(54.0);
                    ui.add_enabled_ui(self.override_fm, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("fm_input_scroll")
                            .min_scrolled_height(editor_h)
                            .max_height(editor_h)
                            .show(ui, |ui| {
                                let resp = ui.add(
                                    egui::TextEdit::multiline(&mut self.fm_input)
                                        .desired_width(f32::INFINITY)
                                        .min_size(egui::vec2(ui.available_width(), editor_h))
                                        .margin(egui::Margin::symmetric(9, 7))
                                        .font(egui::TextStyle::Monospace),
                                );
                                attach_text_context_menu(&resp, &mut self.fm_input, false);
                            });
                    });
                });
            });
    }

    fn draw_main_workspace(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing = egui::vec2(10.0, 8.0);

        let best_ping_val = self.results.iter().map(|r| r.ping_ms).min();
        let best_ul_val = self.results.iter().map(|r| r.ul_kbps).max();

        let found_str = if self.target_found.value > 0 {
            format!("{} / {}", self.results.len(), self.target_found.value)
        } else {
            format!("{}", self.results.len())
        };
        let found_sub = if self.target_found.value > 0 {
            format!("Goal: {}", self.target_found.value)
        } else {
            "Unlimited".into()
        };
        let tried_sub = format!("Max: {}", self.max_attempts.value);
        let best_ping_str = best_ping_val
            .map(|p| format!("{p} ms"))
            .unwrap_or_else(|| "—".into());
        let best_ul_str = best_ul_val
            .map(|u| format!("{u} KB/s"))
            .unwrap_or_else(|| "—".into());

        // ---- Row 1: 4 Spaced KPI Cards ----
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            ui.columns(4, |cols| {
                draw_kpi(
                    &mut cols[0],
                    "FOUND",
                    &found_str,
                    &found_sub,
                    EMERALD,
                    !self.results.is_empty(),
                );
                draw_kpi(
                    &mut cols[1],
                    "TRIED",
                    &self.tried_count.to_string(),
                    &tried_sub,
                    SKY,
                    self.tried_count > 0,
                );
                draw_kpi(
                    &mut cols[2],
                    "BEST PING",
                    &best_ping_str,
                    "Lowest",
                    AMBER,
                    best_ping_val.is_some(),
                );
                draw_kpi(
                    &mut cols[3],
                    "BEST UPLOAD",
                    &best_ul_str,
                    "Peak",
                    PURPLE,
                    best_ul_val.is_some(),
                );
            });
        });

        ui.add_space(2.0);

        // ---- Row 2: Unified Action Bar & Progress Card ----
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;

                if !self.is_running {
                    let btn = egui::Button::new(
                        egui::RichText::new("Start Search")
                            .size(13.5)
                            .color(BG_MAIN)
                            .strong(),
                    )
                    .fill(EMERALD)
                    .min_size(egui::vec2(142.0, 34.0));
                    if ui.add(btn).clicked() {
                        self.start_scan();
                    }
                } else if !self.is_stopping {
                    let btn = egui::Button::new(
                        egui::RichText::new("Stop Search")
                            .size(13.5)
                            .color(FG_TEXT)
                            .strong(),
                    )
                    .fill(ROSE)
                    .min_size(egui::vec2(142.0, 34.0));
                    if ui.add(btn).clicked() {
                        self.stop_scan();
                    }
                } else {
                    let btn = egui::Button::new(
                        egui::RichText::new("Stopping...")
                            .size(13.5)
                            .color(BG_MAIN)
                            .strong(),
                    )
                    .fill(AMBER)
                    .min_size(egui::vec2(142.0, 34.0));
                    ui.add_enabled(false, btn);
                }

                let has_best = self.best_result().is_some();

                let cs_btn = egui::Button::new(
                    egui::RichText::new("Copy Best CS")
                        .size(12.5)
                        .color(if has_best { FG_TEXT } else { FG_MUTED })
                        .strong(),
                )
                .fill(if has_best { INDIGO_SOFT } else { BG_ELEVATED })
                .stroke(egui::Stroke::new(
                    1.0,
                    if has_best { INDIGO } else { BORDER_CLR },
                ))
                .min_size(egui::vec2(122.0, 34.0));

                if ui.add(cs_btn).clicked() {
                    if let Some(best) = self.best_result() {
                        let cs = best.cipher.clone();
                        let tag = best.tag.clone();
                        let ping = best.ping_ms;
                        let ul = best.ul_kbps;
                        write_clipboard(ui, &cs);
                        self.push_log(
                            format!("Copied best cipher ({tag}, Ping={ping}ms, UL={ul}KB/s)."),
                            LogLevel::Info,
                        );
                    } else {
                        self.push_log("No working ciphers found yet.", LogLevel::Warn);
                    }
                }

                let cfg_btn = egui::Button::new(
                    egui::RichText::new("Copy Best Config")
                        .size(12.5)
                        .color(if has_best { FG_TEXT } else { FG_MUTED })
                        .strong(),
                )
                .fill(if has_best { PURPLE_SOFT } else { BG_ELEVATED })
                .stroke(egui::Stroke::new(
                    1.0,
                    if has_best { PURPLE } else { BORDER_CLR },
                ))
                .min_size(egui::vec2(138.0, 34.0));

                if ui.add(cfg_btn).clicked() {
                    if let Some(best) = self.best_result() {
                        let cs = best.cipher.clone();
                        let tag = best.tag.clone();
                        let ping = best.ping_ms;
                        match build_exported_config(
                            &self.proxy_input,
                            &cs,
                            self.override_fm,
                            &self.fm_input,
                        ) {
                            Ok(exported) => {
                                write_clipboard(ui, &exported);
                                self.push_log(
                                    format!(
                                        "Copied full F&F config ({tag}, Ping={ping}ms) to clipboard!"
                                    ),
                                    LogLevel::Info,
                                );
                            }
                            Err(e) => self.push_log(format!("Export error: {e}"), LogLevel::Fail),
                        }
                    } else {
                        self.push_log("No working ciphers found yet.", LogLevel::Warn);
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let pct_int = (self.progress_pct.clamp(0.0, 1.0) * 100.0).round() as u32;
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        egui::RichText::new(format!("{pct_int}%"))
                            .size(13.5)
                            .color(if pct_int > 0 { EMERALD_HI } else { FG_MUTED })
                            .strong(),
                    );
                    ui.label(egui::RichText::new("•").size(12.0).color(BORDER_CLR));
                    ui.label(
                        egui::RichText::new(format!(
                            "{} / {} attempts",
                            self.tried_count, self.max_attempts.value
                        ))
                        .size(12.5)
                        .color(FG_MUTED),
                    );
                });
            });

            ui.add_space(9.0);
            draw_progress_bar(ui, self.progress_pct, EMERALD, 7.0);
        });

        ui.add_space(2.0);

        // ---- Row 3: Output Workspace (Console / Working Results) ----
        card_frame().show(ui, |ui| {
            let avail = ui.available_size();
            ui.set_min_size(egui::vec2(avail.x, avail.y.max(240.0)));

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                for (tab, label) in [
                    (ActiveTab::Console, "Live Console".to_string()),
                    (
                        ActiveTab::Results,
                        format!("Working Results ({})", self.results.len()),
                    ),
                ] {
                    let active = self.active_tab == tab;
                    let btn = egui::Button::new(
                        egui::RichText::new(label)
                            .size(12.5)
                            .color(if active { FG_TEXT } else { FG_MUTED })
                            .strong(),
                    )
                    .fill(if active { INDIGO_SOFT } else { BG_ELEVATED })
                    .stroke(egui::Stroke::new(
                        1.0,
                        if active { INDIGO } else { BORDER_CLR },
                    ));
                    if ui.add(btn).clicked() {
                        self.active_tab = tab;
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    match self.active_tab {
                        ActiveTab::Console => {
                            if ui.button("Clear Log").clicked() {
                                self.logs.clear();
                            }
                            if ui.button("Copy All").clicked() {
                                let all_logs = self
                                    .logs
                                    .iter()
                                    .map(|e| format!("[{}] {}", e.time, e.text))
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                write_clipboard(ui, &all_logs);
                                self.push_log(
                                    "Copied full console log to clipboard.",
                                    LogLevel::Info,
                                );
                            }
                        }
                        ActiveTab::Results => {
                            for (mode, label) in [
                                (ResultSort::OrderFound, "Order"),
                                (ResultSort::BestDownload, "Download"),
                                (ResultSort::BestUpload, "Upload"),
                                (ResultSort::BestPing, "Best Ping"),
                            ] {
                                ui.selectable_value(&mut self.result_sort, mode, label);
                            }
                            ui.label(egui::RichText::new("Sort:").size(12.0).color(FG_MUTED));
                        }
                    }
                });
            });

            ui.add_space(7.0);

            egui::Frame {
                fill: BG_INPUT,
                stroke: egui::Stroke::new(1.0, BORDER_CLR),
                corner_radius: egui::CornerRadius::same(8),
                inner_margin: egui::Margin::same(12),
                ..Default::default()
            }
            .show(ui, |ui| {
                let inner_avail = ui.available_size();
                ui.set_min_size(egui::vec2(inner_avail.x, inner_avail.y.max(180.0)));

                match self.active_tab {
                    ActiveTab::Console => self.draw_console_tab(ui),
                    ActiveTab::Results => self.draw_results_tab(ui),
                }
            });
        });
    }

    fn draw_console_tab(&mut self, ui: &mut egui::Ui) {
        let mut copy_line_req: Option<String> = None;
        let mut clear_log_req = false;

        egui::ScrollArea::vertical()
            .id_salt("console_scroll")
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                if self.logs.is_empty() {
                    ui.label(
                        egui::RichText::new("Console is empty.")
                            .size(12.5)
                            .color(FG_MUTED),
                    );
                    return;
                }
                for entry in &self.logs {
                    let color = match entry.level {
                        LogLevel::Info => SKY,
                        LogLevel::Pass => EMERALD_HI,
                        LogLevel::Fail => ROSE_HI,
                        LogLevel::Warn => AMBER,
                        LogLevel::Cipher => PURPLE,
                    };
                    let full_line = format!("[{}] {}", entry.time, entry.text);
                    let resp = ui.add(
                        egui::Label::new(
                            egui::RichText::new(&full_line)
                                .monospace()
                                .size(12.5)
                                .color(color),
                        )
                        .wrap()
                        .sense(egui::Sense::click()),
                    );
                    resp.context_menu(|ui| {
                        if ui.button("Copy Line").clicked() {
                            copy_line_req = Some(full_line.clone());
                            ui.close();
                        }
                        if ui.button("Clear Log").clicked() {
                            clear_log_req = true;
                            ui.close();
                        }
                    });
                }
            });

        if let Some(line) = copy_line_req {
            write_clipboard(ui, &line);
        }
        if clear_log_req {
            self.logs.clear();
        }
    }

    fn draw_results_tab(&mut self, ui: &mut egui::Ui) {
        let sorted = self.sorted_results();
        let mut copy_cs_msg: Option<(String, String)> = None;
        let mut copy_cfg_msg: Option<(String, String)> = None;

        egui::ScrollArea::vertical()
            .id_salt("results_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                if sorted.is_empty() {
                    ui.add_space(24.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            egui::RichText::new("No working cipher suites yet")
                                .size(15.0)
                                .color(FG_SECONDARY)
                                .strong(),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(
                                "Paste a valid proxy link and click 'Start Search' to begin scanning.",
                            )
                            .size(12.5)
                            .color(FG_MUTED),
                        );
                    });
                    return;
                }

                for r in sorted {
                    egui::Frame {
                        fill: BG_CARD,
                        stroke: egui::Stroke::new(1.0, BORDER_CLR),
                        corner_radius: egui::CornerRadius::same(8),
                        inner_margin: egui::Margin::symmetric(12, 10),
                        ..Default::default()
                    }
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(
                                egui::RichText::new(format!("#{}", r.index))
                                    .size(13.0)
                                    .color(FG_MUTED)
                                    .strong(),
                            );
                            ui.label(egui::RichText::new(&r.tag).size(13.0).color(SKY).strong());
                            draw_metric_chip(ui, &format!("Ping {} ms", r.ping_ms), AMBER);
                            draw_metric_chip(ui, &format!("DL {} KB/s", r.dl_kbps), EMERALD_HI);
                            draw_metric_chip(ui, &format!("UL {} KB/s", r.ul_kbps), PURPLE);

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new("Copy Config")
                                                    .color(FG_TEXT)
                                                    .strong(),
                                            )
                                            .fill(INDIGO),
                                        )
                                        .clicked()
                                    {
                                        copy_cfg_msg = Some((r.cipher.clone(), r.tag.clone()));
                                    }
                                    if ui.button("Copy CS").clicked() {
                                        copy_cs_msg = Some((r.cipher.clone(), r.tag.clone()));
                                    }
                                },
                            );
                        });

                        ui.add_space(6.0);

                        egui::Frame {
                            fill: BG_INPUT,
                            stroke: egui::Stroke::new(1.0, BORDER_CLR),
                            corner_radius: egui::CornerRadius::same(6),
                            inner_margin: egui::Margin::symmetric(10, 7),
                            ..Default::default()
                        }
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            let resp = ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&r.cipher)
                                        .monospace()
                                        .size(12.0)
                                        .color(FG_SECONDARY),
                                )
                                .wrap()
                                .sense(egui::Sense::click()),
                            );
                            resp.context_menu(|ui| {
                                if ui.button("Copy Cipher Suite").clicked() {
                                    copy_cs_msg = Some((r.cipher.clone(), r.tag.clone()));
                                    ui.close();
                                }
                                if ui.button("Copy Full Config").clicked() {
                                    copy_cfg_msg = Some((r.cipher.clone(), r.tag.clone()));
                                    ui.close();
                                }
                            });
                        });
                    });
                }
            });

        if let Some((cs, tag)) = copy_cs_msg {
            write_clipboard(ui, &cs);
            self.push_log(format!("Copied CS ({tag}) to clipboard."), LogLevel::Info);
        }
        if let Some((cs, tag)) = copy_cfg_msg {
            match build_exported_config(&self.proxy_input, &cs, self.override_fm, &self.fm_input) {
                Ok(exported) => {
                    write_clipboard(ui, &exported);
                    self.push_log(
                        format!("Copied full F&F config ({tag}) to clipboard!"),
                        LogLevel::Info,
                    );
                }
                Err(e) => self.push_log(format!("Export error: {e}"), LogLevel::Fail),
            }
        }
    }
}

impl eframe::App for CipherStudioApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_background_tasks();
        if self.has_active_background_work() {
            ui.ctx().request_repaint_after(Duration::from_millis(80));
        }

        self.draw_xray_window(ui.ctx());
        self.draw_about_window(ui.ctx());

        egui::CentralPanel::default()
            .frame(egui::Frame {
                fill: BG_MAIN,
                inner_margin: egui::Margin::same(12),
                ..Default::default()
            })
            .show(ui, |ui| {
                self.draw_header(ui);
                ui.add_space(10.0);

                let total_w = ui.available_width();
                let total_h = ui.available_height();

                if !self.hide_settings {
                    let gap = 12.0;
                    let left_w = (total_w * 0.39).clamp(405.0, 480.0);
                    let right_w = (total_w - left_w - gap).max(460.0);

                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;

                        ui.allocate_ui_with_layout(
                            egui::vec2(left_w, total_h),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                self.draw_settings_sidebar(ui);
                            },
                        );

                        ui.allocate_ui_with_layout(
                            egui::vec2(right_w, total_h),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                self.draw_main_workspace(ui);
                            },
                        );
                    });
                } else {
                    self.draw_main_workspace(ui);
                }
            });
    }
}