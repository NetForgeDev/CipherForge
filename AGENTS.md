# AGENTS.md — CipherForge Engineering & Architecture Guide

This document provides complete context, architecture, invariants, and conventions for AI coding agents and contributors working on **CipherForge**.

---

## 1. Project Overview
- **Name:** CipherForge
- **Owner / Repo:** `NetForgeDev` — `https://github.com/NetForgeDev/CipherForge`
- **Purpose:** Native desktop GUI tool written in Rust for scanning, benchmarking, and evolutionarily optimizing TLS `cipherSuites` for the **F&F Method** (`fingerprint: "unsafe"` + `finalmask` fragmentation) using the [`patterniha/Xray-core`](https://github.com/patterniha/Xray-core) fork.
- **Workflow:** Accepts `vless://`, `trojan://`, `vmess://` share links or raw Xray JSON → generates/mutates TLS cipher suites → spawns isolated local `xray` SOCKS5 instances on ephemeral ports → runs a 3-stage benchmark (Ping 204 → Download KB/s → 50 KB Upload KB/s) → ranks results, exports `working_ciphers.txt`, and copies ready-to-use F&F configs/links.

---

## 2. Tech Stack & Strict Crate Constraints
- **Rust Edition:** `2024` (uses `let`-chains like `if let ... && let ...`).
- **GUI:** `eframe 0.37` / `egui` (`glow`, `default_fonts`, `clipboard`, `links`, `system_fonts`):
  - Uses `eframe::App::ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame)` (NOT legacy `update`).
  - Uses `egui::CentralPanel::default().frame(...).show(ui, |ui| ...)`, `CornerRadius`, `ui.copy_text(...)`, and `TextEdit::align(egui::Align2::CENTER_CENTER)` (NEVER deprecated `horizontal_align`).
- **Randomness:** `rand 0.9` (`rand::rng()`, `random_bool`, `random_range`, `IndexedRandom`, `SliceRandom`).
- **Networking / Async:** `tokio 1` (multi-thread runtime for scan worker; current-thread for background updaters) + `reqwest 0.13` (`rustls`, `socks` via `socks5h://` + streaming `resp.chunk().await`).
- **Archives:** `zip = { version = "2", default-features = false, features = ["deflate"] }` (pure Rust, zero C toolchain required).
- **OS & Build Integration:** `rfd 0.17` (file dialogs), `arboard 3` (system clipboard), `url 2`, `serde_json 1`, `base64 0.22`, `chrono 0.4`, `winresource 0.1` (Windows icon & copyright metadata in `build.rs`).
- **Windows Subsystem:** `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`.
  - **INVARIANT:** Every spawned child process (`xray run`, `xray version`) MUST apply `CREATE_NO_WINDOW = 0x0800_0000` on Windows so no console window flashes.

---

## 3. Code Structure & Core Subsystems
Modular Rust layout (`License: GNU GPL v3.0`, Windows EXE metadata embedded in `build.rs`):
- `src/main.rs`: Minimal entry point (`cleanup_old_self_update_binary`, viewport/icon setup, launches `ui::CipherStudioApp`).
- `src/models.rs`: Shared constants, strategy/preset/sort/tab enums, state/message types, and RAII `TempGuard`.
- `src/proxy.rs`: URI & JSON parser (`parse_proxy_input`), F&F exporter (`build_exported_config`), flexible Base64 decoder, and Xray 26.12+ normalizer (`normalize_outbound_for_xray26`).
- `src/cipher.rs`: Evolutionary `CipherDna` engine (`mutate_dna`, `render_dna`), shared pair grouping helper, and 5 browser/OS cipher templates.
- `src/probe.rs`: Ephemeral SOCKS5 config preparation, isolated `xray` process runner, 3-stage Ping/DL/UL benchmark, and background scan worker (`spawn_worker`).
- `src/updater.rs`: Shared ZIP download/single-binary extraction (`download_and_extract_single_binary`), atomic binary swap with rollback (`swap_binary_safely`), Xray Core Manager tasks, and CipherForge self-updater.
- `src/ui/widgets.rs`: Slate-Obsidian palette, theme config, clipboard & right-click context menu helpers, `NumInput` stepper, and reusable card/KPI/progress/banner/row widgets.
- `src/ui/modals.rs`: `Xray Core Manager` and `About & Updates` modal windows.
- `src/ui/mod.rs`: `CipherStudioApp` state, background task polling, header, collapsible settings sidebar, main workspace, and `eframe::App` impl.
- `.github/workflows/release.yml`: Triggered on `v*` tag push; builds Windows x64 release binary, bundles latest `xray.exe` from `patterniha/Xray-core`, zips, and publishes to GitHub Releases.
- `assets/`: Original copyright-free branding assets (`icon.svg` → `icon.png`/`icon.ico`, `social-preview.svg`, `preview.png`).
- `.cargo/config.toml`: Enables `+crt-static` on Windows MSVC targets for zero `vcruntime140.dll` / VC++ Redistributable dependency.

---

## 4. Non-Negotiable Technical Invariants
- **Xray 26.12+ Outbound Schema:**
  - VLESS, Trojan, and VMess MUST use the flat `settings` schema (`address`, `port`, `id`/`password`, `encryption`, `flow`, `security`) — NEVER legacy `vnext` or `servers` arrays.
  - `wsSettings` MUST use independent `"host"` — NEVER deprecated `headers.Host`.
  - `normalize_outbound_for_xray26` MUST remain in `prepare_temp_config` to auto-migrate legacy user-loaded `.json` files.
- **Reality Links:** Always reject `security=reality` with a clear error (uTLS does not support custom `cipherSuites`).
- **F&F Export Rules:** Inject `fp=unsafe`, `cs=<cipher>`, and (when `override_fm` is enabled) `fm=<compact_json>` / lowercase `streamSettings.finalmask` (removing `finalMask`).
- **Clean ZIP Extraction & Windows File Locking:**
  - Extract ONLY the target binary (`xray.exe`/`xray` or `CipherForge.exe`/`CipherForge`) — NEVER extract `.dat` files or docs.
  - Always scope `File` / `ZipArchive` handles so they drop BEFORE `TempGuard` deletes the temporary ZIP (Windows cannot unlink open files).
- **Scan Safety Lock:** Block Xray replacement and app self-update while `self.is_running` is `true`.
- **Windows Icon & `.old` Cleanup:** Keep `assets/icon.ico` at **max `256×256`** (Windows `.ico` specification limit) with `cargo:rerun-if-changed=assets/icon.ico` in `build.rs`; self-update `.old` cleanup retries asynchronously on startup to wait out Windows file-lock release.

---

## 5. UI / UX Standards & Known `egui 0.34` Pitfalls
- **Layout:** Responsive two-column split workspace (`left_w = (total_w * 0.39).clamp(405.0, 480.0)` collapsible settings sidebar + right KPI / unified Action-Progress / Console-Results pane).
- **Typography:** High-DPI legible sizes (`Body 13px`, `Button 12.5px`, `Monospace 12.5px`, KPI values `21px`). Never regress to tiny `9px–10px` labels.
- **Single Action Button:** Keep Start / Stop / Stopping unified in one state-aware button.
- **Known `egui 0.34` Layout Gotchas (DO NOT REINTRODUCE):**
  1. `allocate_ui_with_layout` shrinks to child size unless `ui.set_width(...)` is explicitly called inside the closure. Always lock column/card widths explicitly (`sidebar_card`, `NumInput`, `TEST ENDPOINTS` labels).
  2. `ui.horizontal` inside a `right_to_left` layout preserves `right_to_left` flow. Do NOT nest `with_layout(left_to_right)` inside a tight pill inside `right_to_left` — it expands across all remaining width.
  3. Always set explicit `item_spacing.x` inside `ui.columns(4, ...)` and nested sub-layouts so spacing overrides never leak across panels.

---

## 6. Build & Release Workflow
- Must compile with **0 warnings** (`cargo check` / `cargo build --release`).
- **Keep `AGENTS.md` in sync:** Whenever modules, crate versions, protocol/UI invariants, or roadmap items change, update `AGENTS.md` in the same task.
- Release steps (strict order):
  1. Update `version = "X.Y.Z"` in `Cargo.toml` and run `cargo check` (updates `Cargo.lock`).
  2. Commit and push to `main`: `git add . && git commit -m "..." && git push origin main`.
  3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
  4. Wait for GitHub Actions green check, then edit Release Notes on GitHub Releases if desired.

---

## 7. Roadmap / Future Ideas
- [x] Code deduplication & modular split (`models`, `proxy`, `cipher`, `probe`, `updater`, `ui/{mod,widgets,modals}`).
- [x] Windows executable copyright/product metadata via `build.rs` & GNU GPL v3.0 licensing.
- [ ] Optional concurrent multi-worker cipher testing (N parallel Xray instances on distinct ports).
- [ ] Incremental saving of `working_ciphers.txt` during scans + extracting `fm` query param from pasted share links.
- [ ] Persistent app settings (`settings.json`: strategy, endpoints, custom Xray path, timeout).
- [ ] SHA-256 release checksums in `release.yml` & cross-platform release builds (Linux / macOS).
- [ ] Cross-platform release builds (Linux / macOS) in CI.