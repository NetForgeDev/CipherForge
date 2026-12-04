use super::CipherStudioApp;
use super::widgets::*;
use crate::models::{
    APP_VERSION, AppUpdateState, GITHUB_RELEASES_URL, GITHUB_REPO_URL, ReleaseInfo, XRAY_FORK_URL,
    XrayUpdateState,
};
use crate::updater::{format_version_tag, xray_bin_name, xray_expected_asset_name};
use eframe::egui;

impl CipherStudioApp {
    pub(super) fn draw_xray_window(&mut self, ctx: &egui::Context) {
        if !self.show_xray_modal {
            return;
        }
        let mut open = self.show_xray_modal;
        let mut req_check = false;
        let mut req_install: Option<Option<ReleaseInfo>> = None;
        let mut req_dismiss = false;
        let mut req_browse = false;
        let mut req_refresh = false;

        egui::Window::new("Xray Core Manager")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size([520.0, 365.0])
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                let exists = self.xray_path.exists();
                let busy = matches!(
                    self.xray_state,
                    XrayUpdateState::Checking | XrayUpdateState::Installing { .. }
                );

                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Compatible Core Source:")
                            .size(12.5)
                            .color(FG_MUTED),
                    );
                    ui.hyperlink_to("patterniha/Xray-core", XRAY_FORK_URL);
                });

                ui.add_space(6.0);

                // ---- Section 1: Installed Core Status & Path ----
                modal_section_frame().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 7.0;

                    ui.horizontal(|ui| {
                        draw_section_title(ui, "INSTALLED CORE", SKY);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let (badge_bg, badge_fg, badge_txt) = if exists {
                                (EMERALD_SOFT, EMERALD_HI, "Ready")
                            } else {
                                (ROSE_SOFT, ROSE_HI, "Not Found")
                            };
                            egui::Frame {
                                fill: badge_bg,
                                stroke: egui::Stroke::NONE,
                                corner_radius: egui::CornerRadius::same(5),
                                inner_margin: egui::Margin::symmetric(8, 2),
                                ..Default::default()
                            }
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(badge_txt)
                                        .size(11.5)
                                        .color(badge_fg)
                                        .strong(),
                                );
                            });
                        });
                    });

                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Core Version:")
                                .size(12.5)
                                .color(FG_MUTED),
                        );
                        let (ver_txt, ver_clr) = if !exists {
                            ("Not installed".to_string(), ROSE_HI)
                        } else if self.xray_detecting {
                            ("Detecting...".to_string(), SKY)
                        } else if let Some(v) = &self.xray_version {
                            (v.clone(), EMERALD_HI)
                        } else {
                            ("Unknown (custom binary)".to_string(), AMBER)
                        };
                        ui.label(egui::RichText::new(ver_txt).size(13.0).color(ver_clr).strong());
                    });

                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Binary Path:")
                                .size(12.5)
                                .color(FG_MUTED),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            if ui
                                .add_enabled(!busy && exists, egui::Button::new("Refresh"))
                                .clicked()
                            {
                                req_refresh = true;
                            }
                            if ui
                                .add_enabled(
                                    !busy && !self.is_running,
                                    egui::Button::new("Browse..."),
                                )
                                .clicked()
                            {
                                req_browse = true;
                            }
                        });
                    });

                    egui::Frame {
                        fill: BG_CARD,
                        stroke: egui::Stroke::new(1.0, BORDER_CLR),
                        corner_radius: egui::CornerRadius::same(6),
                        inner_margin: egui::Margin::symmetric(9, 6),
                        ..Default::default()
                    }
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(self.xray_path.display().to_string())
                                    .monospace()
                                    .size(11.5)
                                    .color(FG_SECONDARY),
                            )
                            .wrap(),
                        );
                    });
                });

                ui.add_space(8.0);

                // ---- Section 2: Download & Auto-Update ----
                modal_section_frame().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 8.0;

                    draw_section_title(ui, "DOWNLOAD & UPDATES", EMERALD);

                    if self.is_running {
                        draw_status_banner(
                            ui,
                            "Stop the active scan before downloading or updating Xray Core.",
                            AMBER_SOFT,
                            AMBER,
                            Some(AMBER),
                            false,
                        );
                    }

                    if !exists {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!(
                                    "No {} binary found. Download the latest compatible build directly (extracts {} only and deletes the ZIP).",
                                    xray_bin_name(),
                                    xray_bin_name()
                                ))
                                .size(12.0)
                                .color(FG_SECONDARY),
                            )
                            .wrap(),
                        );

                        ui.horizontal(|ui| {
                            let dl_btn = egui::Button::new(
                                egui::RichText::new("Download Latest Xray Core")
                                    .size(13.0)
                                    .color(BG_MAIN)
                                    .strong(),
                            )
                            .fill(EMERALD)
                            .min_size(egui::vec2(196.0, 32.0));
                            if ui.add_enabled(!busy && !self.is_running, dl_btn).clicked() {
                                req_install = Some(None);
                            }

                            if ui
                                .add_enabled(!busy, egui::Button::new("Check Latest Version"))
                                .clicked()
                            {
                                req_check = true;
                            }
                        });
                    } else {
                        ui.horizontal(|ui| {
                            let chk_btn = egui::Button::new(
                                egui::RichText::new("Check for Updates")
                                    .size(12.5)
                                    .color(FG_TEXT)
                                    .strong(),
                            )
                            .fill(INDIGO)
                            .min_size(egui::vec2(150.0, 30.0));
                            if ui.add_enabled(!busy, chk_btn).clicked() {
                                req_check = true;
                            }

                            ui.label(
                                egui::RichText::new(format!(
                                    "Extracts {} only • auto-cleans ZIP",
                                    xray_bin_name()
                                ))
                                .size(11.5)
                                .color(FG_MUTED),
                            );
                        });
                    }

                    match &self.xray_state {
                        XrayUpdateState::Idle => {}
                        XrayUpdateState::Checking => {
                            ui.label(
                                egui::RichText::new(
                                    "Checking GitHub releases for patterniha/Xray-core...",
                                )
                                .size(12.0)
                                .color(SKY),
                            );
                        }
                        XrayUpdateState::UpToDate(tag) => {
                            draw_status_banner(
                                ui,
                                &format!("Xray Core is up to date ({tag})."),
                                EMERALD_SOFT,
                                EMERALD_HI,
                                None,
                                true,
                            );
                        }
                        XrayUpdateState::Available(info) => {
                            let latest_tag = format_version_tag(&info.tag);
                            let curr_disp =
                                self.xray_version.as_deref().unwrap_or("Not installed");
                            let asset_disp = info
                                .asset_name
                                .as_deref()
                                .unwrap_or(xray_expected_asset_name());

                            egui::Frame {
                                fill: AMBER_SOFT,
                                stroke: egui::Stroke::new(1.0, AMBER),
                                corner_radius: egui::CornerRadius::same(7),
                                inner_margin: egui::Margin::symmetric(10, 8),
                                ..Default::default()
                            }
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 5.0;
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Update available: {curr_disp}  →  {latest_tag}"
                                    ))
                                    .size(13.0)
                                    .color(AMBER)
                                    .strong(),
                                );
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Package: {asset_disp}  •  Extracts {} only & deletes ZIP",
                                        xray_bin_name()
                                    ))
                                    .size(11.5)
                                    .color(FG_SECONDARY),
                                );
                                ui.add_space(2.0);
                                ui.horizontal(|ui| {
                                    let confirm_btn = egui::Button::new(
                                        egui::RichText::new("Confirm & Install Update")
                                            .size(12.5)
                                            .color(BG_MAIN)
                                            .strong(),
                                    )
                                    .fill(EMERALD);
                                    if ui
                                        .add_enabled(
                                            !self.is_running && info.download_url.is_some(),
                                            confirm_btn,
                                        )
                                        .clicked()
                                    {
                                        req_install = Some(Some(info.clone()));
                                    }

                                    if ui.button("Cancel").clicked() {
                                        req_dismiss = true;
                                    }
                                });
                            });
                        }
                        XrayUpdateState::Installing { stage, progress } => {
                            draw_progress_header(ui, stage, *progress, EMERALD);
                        }
                        XrayUpdateState::Installed(tag) => {
                            draw_status_banner(
                                ui,
                                &format!("Xray Core {tag} installed cleanly and ZIP removed!"),
                                EMERALD_SOFT,
                                EMERALD_HI,
                                None,
                                true,
                            );
                        }
                        XrayUpdateState::Error(e) => {
                            draw_status_banner(ui, e, ROSE_SOFT, ROSE_HI, None, false);
                        }
                    }
                });
            });

        self.show_xray_modal = open;

        if req_browse && let Some(p) = rfd::FileDialog::new().pick_file() {
            self.xray_path = p;
            self.xray_state = XrayUpdateState::Idle;
            self.trigger_xray_version_detect();
        }
        if req_refresh {
            self.trigger_xray_version_detect();
        }
        if req_check {
            self.trigger_xray_update_check();
        }
        if let Some(rel) = req_install {
            self.trigger_xray_install(rel);
        }
        if req_dismiss {
            self.xray_state = XrayUpdateState::Idle;
        }
    }

    pub(super) fn draw_about_window(&mut self, ctx: &egui::Context) {
        if !self.show_about {
            return;
        }
        let mut open = self.show_about;
        let mut req_check = false;
        let mut req_update_url: Option<String> = None;
        let mut req_dismiss = false;

        egui::Window::new("About & Updates")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size([520.0, 360.0])
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                let busy = matches!(
                    self.app_update_state,
                    AppUpdateState::Checking | AppUpdateState::Updating { .. }
                );

                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("CipherForge")
                            .size(21.0)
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
                                .size(12.0)
                                .color(SKY)
                                .strong(),
                        );
                    });
                });
                ui.label(
                    egui::RichText::new(
                        "TLS Cipher Suite Scanner & Evolutionary Optimizer for the F&F Method",
                    )
                    .size(12.5)
                    .color(FG_MUTED),
                );

                ui.add_space(8.0);

                modal_section_frame().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 5.0;
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Project Repository:").color(FG_SECONDARY));
                        ui.hyperlink_to("github.com/NetForgeDev/CipherForge", GITHUB_REPO_URL);
                    });
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Releases & Downloads:").color(FG_SECONDARY));
                        ui.hyperlink_to("Latest Portable Releases", GITHUB_RELEASES_URL);
                    });
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Compatible Xray Core:").color(FG_SECONDARY));
                        ui.hyperlink_to("patterniha/Xray-core", XRAY_FORK_URL);
                    });
                });

                ui.add_space(8.0);

                modal_section_frame().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 8.0;

                    draw_section_title(ui, "APPLICATION UPDATES", INDIGO);

                    if self.is_running {
                        draw_status_banner(
                            ui,
                            "Stop the active scan before installing an application update.",
                            AMBER_SOFT,
                            AMBER,
                            Some(AMBER),
                            false,
                        );
                    }

                    ui.horizontal(|ui| {
                        let chk_btn = egui::Button::new(
                            egui::RichText::new("Check for Updates")
                                .size(12.5)
                                .color(FG_TEXT)
                                .strong(),
                        )
                        .fill(INDIGO)
                        .min_size(egui::vec2(150.0, 30.0));
                        if ui.add_enabled(!busy, chk_btn).clicked() {
                            req_check = true;
                        }

                        if matches!(self.app_update_state, AppUpdateState::Idle) {
                            ui.label(
                                egui::RichText::new(
                                    "Checks GitHub & supports 1-click auto-update.",
                                )
                                .size(11.5)
                                .color(FG_MUTED),
                            );
                        }
                    });

                    match &self.app_update_state {
                        AppUpdateState::Idle => {}
                        AppUpdateState::Checking => {
                            ui.label(
                                egui::RichText::new("Checking GitHub API for latest release...")
                                    .size(12.0)
                                    .color(SKY),
                            );
                        }
                        AppUpdateState::UpToDate(tag) => {
                            draw_status_banner(
                                ui,
                                &format!("CipherForge is up to date ({tag})."),
                                EMERALD_SOFT,
                                EMERALD_HI,
                                None,
                                true,
                            );
                        }
                        AppUpdateState::Available(info) => {
                            let latest_tag = format_version_tag(&info.tag);
                            let asset_disp =
                                info.asset_name.as_deref().unwrap_or("Release ZIP");

                            egui::Frame {
                                fill: AMBER_SOFT,
                                stroke: egui::Stroke::new(1.0, AMBER),
                                corner_radius: egui::CornerRadius::same(7),
                                inner_margin: egui::Margin::symmetric(10, 8),
                                ..Default::default()
                            }
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 5.0;
                                ui.label(
                                    egui::RichText::new(format!(
                                        "New version available: v{APP_VERSION}  →  {latest_tag}"
                                    ))
                                    .size(13.0)
                                    .color(AMBER)
                                    .strong(),
                                );
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Package: {asset_disp}  •  Downloads, replaces binary & restarts automatically"
                                    ))
                                    .size(11.5)
                                    .color(FG_SECONDARY),
                                );
                                ui.add_space(2.0);
                                ui.horizontal(|ui| {
                                    if let Some(dl_url) = &info.download_url {
                                        let upd_btn = egui::Button::new(
                                            egui::RichText::new("Confirm & Update Now")
                                                .size(12.5)
                                                .color(BG_MAIN)
                                                .strong(),
                                        )
                                        .fill(EMERALD);
                                        if ui
                                            .add_enabled(!self.is_running, upd_btn)
                                            .clicked()
                                        {
                                            req_update_url = Some(dl_url.clone());
                                        }
                                    }
                                    if ui.button("Release Page").clicked() {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(&info.html_url));
                                    }
                                    if ui.button("Cancel").clicked() {
                                        req_dismiss = true;
                                    }
                                });
                            });
                        }
                        AppUpdateState::Updating { stage, progress } => {
                            draw_progress_header(ui, stage, *progress, INDIGO);
                        }
                        AppUpdateState::Error(e) => {
                            draw_status_banner(ui, e, ROSE_SOFT, ROSE_HI, None, false);
                        }
                    }
                });
            });

        self.show_about = open;

        if req_check {
            self.trigger_app_update_check();
        }
        if let Some(url) = req_update_url {
            self.trigger_app_self_update(url);
        }
        if req_dismiss {
            self.app_update_state = AppUpdateState::Idle;
        }
    }
}