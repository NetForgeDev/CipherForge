#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cipher;
mod models;
mod probe;
mod proxy;
mod ui;
mod updater;

use eframe::egui;

fn main() -> eframe::Result<()> {
    updater::cleanup_old_self_update_binary();

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1260.0, 840.0])
        .with_min_inner_size([980.0, 680.0]);

    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        centered: true,
        ..Default::default()
    };

    eframe::run_native(
        "CipherForge",
        options,
        Box::new(|cc| Ok(Box::new(ui::CipherStudioApp::new(cc)))),
    )
}