use eframe::egui;

// ================= Refined Slate-Obsidian Palette =================
pub(super) const BG_MAIN: egui::Color32 = egui::Color32::from_rgb(10, 14, 24);
pub(super) const BG_CARD: egui::Color32 = egui::Color32::from_rgb(17, 24, 39);
pub(super) const BG_ELEVATED: egui::Color32 = egui::Color32::from_rgb(26, 35, 54);
pub(super) const BG_HOVER: egui::Color32 = egui::Color32::from_rgb(36, 48, 74);
pub(super) const BG_INPUT: egui::Color32 = egui::Color32::from_rgb(9, 13, 22);
pub(super) const BORDER_CLR: egui::Color32 = egui::Color32::from_rgb(38, 51, 77);
pub(super) const BORDER_FOCUS: egui::Color32 = egui::Color32::from_rgb(99, 102, 241);

pub(super) const FG_TEXT: egui::Color32 = egui::Color32::from_rgb(248, 250, 252);
pub(super) const FG_SECONDARY: egui::Color32 = egui::Color32::from_rgb(203, 213, 225);
pub(super) const FG_MUTED: egui::Color32 = egui::Color32::from_rgb(148, 163, 184);

pub(super) const INDIGO: egui::Color32 = egui::Color32::from_rgb(99, 102, 241);
pub(super) const INDIGO_SOFT: egui::Color32 = egui::Color32::from_rgb(30, 38, 76);
pub(super) const EMERALD: egui::Color32 = egui::Color32::from_rgb(16, 185, 129);
pub(super) const EMERALD_HI: egui::Color32 = egui::Color32::from_rgb(52, 211, 153);
pub(super) const EMERALD_SOFT: egui::Color32 = egui::Color32::from_rgb(14, 46, 42);
pub(super) const ROSE: egui::Color32 = egui::Color32::from_rgb(244, 63, 94);
pub(super) const ROSE_HI: egui::Color32 = egui::Color32::from_rgb(251, 113, 133);
pub(super) const ROSE_SOFT: egui::Color32 = egui::Color32::from_rgb(58, 22, 34);
pub(super) const SKY: egui::Color32 = egui::Color32::from_rgb(56, 189, 248);
pub(super) const AMBER: egui::Color32 = egui::Color32::from_rgb(251, 191, 36);
pub(super) const AMBER_SOFT: egui::Color32 = egui::Color32::from_rgb(56, 42, 16);
pub(super) const PURPLE: egui::Color32 = egui::Color32::from_rgb(192, 132, 252);
pub(super) const PURPLE_SOFT: egui::Color32 = egui::Color32::from_rgb(46, 28, 72);

pub(super) fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_MAIN;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_ELEVATED;

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, BORDER_CLR);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, FG_SECONDARY);
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(7);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, BORDER_CLR);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, FG_TEXT);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, BORDER_FOCUS);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, FG_TEXT);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(7);

    visuals.widgets.active.bg_fill = INDIGO;
    visuals.widgets.active.weak_bg_fill = INDIGO;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0, BORDER_FOCUS);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, FG_TEXT);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(7);

    visuals.selection.bg_fill = INDIGO_SOFT;
    visuals.selection.stroke = egui::Stroke::new(1.0, INDIGO);
    visuals.window_corner_radius = egui::CornerRadius::same(10);
    visuals.window_stroke = egui::Stroke::new(1.0, BORDER_CLR);
    visuals.menu_corner_radius = egui::CornerRadius::same(8);

    ctx.all_styles_mut(move |style| {
        style.visuals = visuals.clone();

        style
            .text_styles
            .insert(egui::TextStyle::Heading, egui::FontId::proportional(20.0));
        style
            .text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(13.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(12.5));
        style
            .text_styles
            .insert(egui::TextStyle::Monospace, egui::FontId::monospace(12.5));
        style
            .text_styles
            .insert(egui::TextStyle::Small, egui::FontId::proportional(11.5));

        style.spacing.item_spacing = egui::vec2(8.0, 7.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size = egui::vec2(40.0, 26.0);
        style.spacing.menu_margin = egui::Margin::same(8);
        style.spacing.window_margin = egui::Margin::same(14);
        style.spacing.icon_width = 15.0;
        style.spacing.icon_spacing = 7.0;
    });
}

// ================= Clipboard & Context Menu =================
pub(super) fn read_clipboard() -> Option<String> {
    arboard::Clipboard::new()
        .ok()
        .and_then(|mut cb| cb.get_text().ok())
}

pub(super) fn write_clipboard(ui: &egui::Ui, text: &str) {
    ui.copy_text(text.to_string());
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(text.to_string());
    }
}

/// Attaches a right-click context menu (`Paste / Copy / Cut / Clear`) to a `TextEdit`.
/// Returns `true` if `text` was modified.
pub(super) fn attach_text_context_menu(
    resp: &egui::Response,
    text: &mut String,
    trim_paste: bool,
) -> bool {
    let mut modified = false;
    resp.context_menu(|ui| {
        ui.set_min_width(135.0);
        if ui.button("Paste").clicked() {
            if let Some(clip) = read_clipboard() {
                *text = if trim_paste {
                    clip.trim().to_string()
                } else {
                    clip
                };
                modified = true;
            }
            ui.close();
        }
        if ui
            .add_enabled(!text.is_empty(), egui::Button::new("Copy"))
            .clicked()
        {
            write_clipboard(ui, text);
            ui.close();
        }
        if ui
            .add_enabled(!text.is_empty(), egui::Button::new("Cut"))
            .clicked()
        {
            write_clipboard(ui, text);
            text.clear();
            modified = true;
            ui.close();
        }
        ui.separator();
        if ui
            .add_enabled(!text.is_empty(), egui::Button::new("Clear"))
            .clicked()
        {
            text.clear();
            modified = true;
            ui.close();
        }
    });
    modified
}

// ================= Precision Numeric Stepper =================
/// Fixed-width `[ - ] [ value ] [ + ]` numeric stepper for exact vertical alignment.
pub(super) struct NumInput {
    pub(super) value: usize,
    buf: String,
    min: usize,
    max: usize,
    step: usize,
}

impl NumInput {
    pub(super) const TOTAL_WIDTH: f32 = 114.0;
    pub(super) const HEIGHT: f32 = 26.0;

    pub(super) fn new(value: usize, min: usize, max: usize, step: usize) -> Self {
        let clamped = value.clamp(min, max);
        Self {
            value: clamped,
            buf: clamped.to_string(),
            min,
            max,
            step,
        }
    }

    fn set(&mut self, v: usize) {
        self.value = v.clamp(self.min, self.max);
        self.buf = self.value.to_string();
    }

    pub(super) fn draw(&mut self, ui: &mut egui::Ui, id_salt: &str) {
        ui.allocate_ui_with_layout(
            egui::vec2(Self::TOTAL_WIDTH, Self::HEIGHT),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_width(Self::TOTAL_WIDTH);
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.spacing_mut().button_padding = egui::vec2(0.0, 0.0);

                let can_dec = self.value > self.min;
                let dec_btn = egui::Button::new(
                    egui::RichText::new("-")
                        .size(14.5)
                        .strong()
                        .color(if can_dec { FG_TEXT } else { FG_MUTED }),
                )
                .fill(BG_ELEVATED);
                if ui
                    .add_enabled_ui(can_dec, |ui| {
                        ui.add_sized(egui::vec2(26.0, Self::HEIGHT), dec_btn)
                    })
                    .inner
                    .clicked()
                {
                    self.set(self.value.saturating_sub(self.step));
                }

                let resp = ui.add_sized(
                    egui::vec2(54.0, Self::HEIGHT),
                    egui::TextEdit::singleline(&mut self.buf)
                        .id_salt(id_salt)
                        .align(egui::Align2::CENTER_CENTER)
                        .margin(egui::Margin::symmetric(4, 3))
                        .font(egui::TextStyle::Monospace),
                );

                let menu_changed = attach_text_context_menu(&resp, &mut self.buf, true);

                if resp.changed() || menu_changed {
                    self.buf.retain(|c| c.is_ascii_digit());
                    if let Ok(parsed) = self.buf.parse::<usize>() {
                        self.value = parsed.clamp(self.min, self.max);
                        if parsed > self.max {
                            self.buf = self.value.to_string();
                        }
                    }
                }

                if resp.lost_focus() {
                    if self.buf.is_empty() {
                        self.buf = self.value.to_string();
                    } else if let Ok(parsed) = self.buf.parse::<usize>() {
                        self.set(parsed);
                    } else {
                        self.buf = self.value.to_string();
                    }
                }

                let can_inc = self.value < self.max;
                let inc_btn = egui::Button::new(
                    egui::RichText::new("+")
                        .size(14.5)
                        .strong()
                        .color(if can_inc { FG_TEXT } else { FG_MUTED }),
                )
                .fill(BG_ELEVATED);
                if ui
                    .add_enabled_ui(can_inc, |ui| {
                        ui.add_sized(egui::vec2(26.0, Self::HEIGHT), inc_btn)
                    })
                    .inner
                    .clicked()
                {
                    self.set(self.value.saturating_add(self.step));
                }
            },
        );
    }
}

// ================= Shared Layout & Card Primitives =================
pub(super) fn card_frame() -> egui::Frame {
    egui::Frame {
        fill: BG_CARD,
        stroke: egui::Stroke::new(1.0, BORDER_CLR),
        corner_radius: egui::CornerRadius::same(10),
        inner_margin: egui::Margin::symmetric(14, 11),
        ..Default::default()
    }
}

pub(super) fn modal_section_frame() -> egui::Frame {
    egui::Frame {
        fill: BG_INPUT,
        stroke: egui::Stroke::new(1.0, BORDER_CLR),
        corner_radius: egui::CornerRadius::same(8),
        inner_margin: egui::Margin::symmetric(12, 10),
        ..Default::default()
    }
}

/// Sidebar card locked to an exact outer width so every card aligns flush left & right.
pub(super) fn sidebar_card(
    ui: &mut egui::Ui,
    outer_w: f32,
    min_outer_h: f32,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let inner_w = (outer_w - 26.0).max(200.0);
    let inner_min_h = (min_outer_h - 20.0).max(0.0);
    egui::Frame {
        fill: BG_CARD,
        stroke: egui::Stroke::new(1.0, BORDER_CLR),
        corner_radius: egui::CornerRadius::same(10),
        inner_margin: egui::Margin::symmetric(12, 9),
        ..Default::default()
    }
    .show(ui, |ui| {
        ui.set_width(inner_w);
        if inner_min_h > 0.0 {
            ui.set_min_height(inner_min_h);
        }
        ui.spacing_mut().item_spacing.y = 5.0;
        add_contents(ui);
    });
}

pub(super) fn draw_dot(ui: &mut egui::Ui, color: egui::Color32, radius: f32) {
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(radius * 2.0 + 2.0, radius * 2.0 + 2.0),
        egui::Sense::hover(),
    );
    ui.painter().circle_filled(rect.center(), radius, color);
}

pub(super) fn draw_section_title(ui: &mut egui::Ui, title: &str, accent: egui::Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        draw_dot(ui, accent, 3.8);
        ui.label(
            egui::RichText::new(title)
                .size(11.5)
                .color(FG_TEXT)
                .strong(),
        );
    });
}

/// Horizontal row with an exact-width left label column so adjacent controls align vertically.
pub(super) fn draw_labeled_row(
    ui: &mut egui::Ui,
    label: &str,
    label_w: f32,
    row_h: f32,
    gap: f32,
    add_control: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.allocate_ui_with_layout(
            egui::vec2(label_w, row_h),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_width(label_w);
                ui.label(egui::RichText::new(label).size(12.5).color(FG_SECONDARY));
            },
        );
        add_control(ui);
    });
}

pub(super) fn draw_kpi(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    sublabel: &str,
    accent: egui::Color32,
    has_value: bool,
) {
    egui::Frame {
        fill: BG_CARD,
        stroke: egui::Stroke::new(1.0, BORDER_CLR),
        corner_radius: egui::CornerRadius::same(10),
        inner_margin: egui::Margin::symmetric(14, 11),
        ..Default::default()
    }
    .show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height(56.0);

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            draw_dot(ui, accent, 3.5);
            ui.label(
                egui::RichText::new(label)
                    .size(11.5)
                    .color(FG_MUTED)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(egui::RichText::new(sublabel).size(11.0).color(FG_MUTED));
            });
        });

        ui.add_space(6.0);

        let val_color = if has_value { FG_TEXT } else { FG_MUTED };
        ui.label(
            egui::RichText::new(value)
                .size(21.0)
                .color(val_color)
                .strong(),
        );
    });
}

pub(super) fn draw_metric_chip(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    egui::Frame {
        fill: BG_INPUT,
        stroke: egui::Stroke::new(1.0, BORDER_CLR),
        corner_radius: egui::CornerRadius::same(6),
        inner_margin: egui::Margin::symmetric(8, 3),
        ..Default::default()
    }
    .show(ui, |ui| {
        ui.label(egui::RichText::new(text).size(12.0).color(color).strong());
    });
}

pub(super) fn draw_progress_bar(
    ui: &mut egui::Ui,
    progress: f32,
    fill_color: egui::Color32,
    height: f32,
) {
    let bar_w = ui.available_width();
    let (bar_rect, _) = ui.allocate_exact_size(egui::vec2(bar_w, height), egui::Sense::hover());
    ui.painter()
        .rect_filled(bar_rect, egui::CornerRadius::same(4), BG_ELEVATED);
    let pct = progress.clamp(0.0, 1.0);
    if pct > 0.0 {
        let mut fill_rect = bar_rect;
        fill_rect.set_width((bar_rect.width() * pct).max(10.0));
        ui.painter()
            .rect_filled(fill_rect, egui::CornerRadius::same(4), fill_color);
    }
}

pub(super) fn draw_progress_header(
    ui: &mut egui::Ui,
    stage: &str,
    progress: f32,
    bar_color: egui::Color32,
) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(stage).size(12.0).color(SKY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new(format!(
                    "{}%",
                    (progress.clamp(0.0, 1.0) * 100.0).round() as u32
                ))
                .size(12.0)
                .color(EMERALD_HI)
                .strong(),
            );
        });
    });
    draw_progress_bar(ui, progress, bar_color, 7.0);
}

pub(super) fn draw_status_banner(
    ui: &mut egui::Ui,
    text: &str,
    bg: egui::Color32,
    fg: egui::Color32,
    border: Option<egui::Color32>,
    bold: bool,
) {
    egui::Frame {
        fill: bg,
        stroke: border
            .map(|c| egui::Stroke::new(1.0, c))
            .unwrap_or(egui::Stroke::NONE),
        corner_radius: egui::CornerRadius::same(6),
        inner_margin: egui::Margin::symmetric(10, 7),
        ..Default::default()
    }
    .show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let mut rt = egui::RichText::new(text).size(12.0).color(fg);
        if bold {
            rt = rt.strong();
        }
        ui.add(egui::Label::new(rt).wrap());
    });
}