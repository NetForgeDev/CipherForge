use crate::cipher::{CipherDna, generate_candidate};
use crate::models::{
    LogLevel, REFERENCE_CIPHER, ScanParams, TempGuard, WorkerMsg, WorkingResult,
};
use crate::proxy::normalize_outbound_for_xray26;
use rand::{Rng, RngCore};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::process::Stdio;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::watch;

fn get_free_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(listener.local_addr().map_err(|e| e.to_string())?.port())
}

fn prepare_temp_config(
    base_cfg: &Value,
    cipher_str: Option<&str>,
    test_port: u16,
    override_fm: bool,
    fm_obj: &Option<Value>,
) -> Result<Value, String> {
    let mut cfg = base_cfg.clone();
    let root = cfg
        .as_object_mut()
        .ok_or("Config root must be a JSON object")?;

    root.insert("log".into(), json!({ "loglevel": "warning" }));
    for key in ["fakedns", "dns", "api", "stats"] {
        root.remove(key);
    }

    let socks_tag = "socks-test";
    root.insert(
        "inbounds".into(),
        json!([{
            "tag": socks_tag,
            "port": test_port,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true }
        }]),
    );

    let mut proxy_tag: Option<String> = None;
    if let Some(outbounds) = root.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
        for out in outbounds.iter_mut() {
            let Some(out_obj) = out.as_object_mut() else {
                continue;
            };
            let is_tls_out = out_obj
                .get("streamSettings")
                .and_then(|s| s.as_object())
                .map(|s| {
                    s.contains_key("tlsSettings")
                        || s.get("security").and_then(|v| v.as_str()) == Some("tls")
                })
                .unwrap_or(false);

            if is_tls_out {
                normalize_outbound_for_xray26(out_obj);
                let tag = out_obj
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("proxy-test")
                    .to_string();
                out_obj.insert("tag".into(), json!(tag));
                proxy_tag = Some(tag);

                if let Some(stream) = out_obj
                    .get_mut("streamSettings")
                    .and_then(|s| s.as_object_mut())
                {
                    if override_fm
                        && let Some(fm) = fm_obj
                    {
                        stream.remove("finalMask");
                        stream.insert("finalmask".into(), fm.clone());
                    }
                    if let Some(cs) = cipher_str {
                        let tls = stream.entry("tlsSettings").or_insert_with(|| json!({}));
                        if let Some(tls_obj) = tls.as_object_mut() {
                            tls_obj.insert("cipherSuites".into(), json!(cs));
                            tls_obj.insert("fingerprint".into(), json!("unsafe"));
                        }
                    }
                }
                break;
            }
        }
    }

    let p_tag = proxy_tag
        .ok_or("No TLS outbound found. Make sure your proxy uses TLS (not Reality).")?;
    root.insert(
        "routing".into(),
        json!({
            "domainStrategy": "AsIs",
            "rules": [{
                "type": "field",
                "inboundTag": [socks_tag],
                "outboundTag": p_tag
            }]
        }),
    );

    Ok(cfg)
}

async fn run_single_probe(
    params: &ScanParams,
    cipher: &str,
    payload: &[u8],
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<(u64, u64, u64), String> {
    let port = get_free_port()?;
    let cfg = prepare_temp_config(
        &params.base_cfg,
        Some(cipher),
        port,
        params.override_fm,
        &params.fm_obj,
    )?;

    let temp_name = format!(
        "xray_cs_{}_{}.json",
        std::process::id(),
        rand::rng().random_range(10000..99999)
    );
    let cfg_path = std::env::temp_dir().join(temp_name);
    let cfg_bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
    std::fs::write(&cfg_path, cfg_bytes).map_err(|e| e.to_string())?;
    let _guard = TempGuard(cfg_path.clone());

    let mut cmd = tokio::process::Command::new(&params.xray_path);
    cmd.arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(parent) = params.xray_path.parent() {
        cmd.current_dir(parent);
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch xray: {e}"))?;

    let start_wait = Instant::now();
    let mut ready = false;
    while start_wait.elapsed() < Duration::from_secs(5) {
        if *stop_rx.borrow() {
            let _ = child.kill().await;
            return Err("Cancelled".into());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let mut msg = String::new();
            if let Some(mut out) = child.stdout.take() {
                let _ = out.read_to_string(&mut msg).await;
            }
            if let Some(mut err) = child.stderr.take() {
                let mut e_str = String::new();
                let _ = err.read_to_string(&mut e_str).await;
                if !e_str.is_empty() {
                    msg.push('\n');
                    msg.push_str(&e_str);
                }
            }
            let clean = msg.trim();
            return Err(if clean.is_empty() {
                format!("Xray exited with {status}")
            } else {
                format!("Xray error: {clean}")
            });
        }
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(45)).await;
    }

    if !ready {
        let _ = child.kill().await;
        return Err("Xray startup timeout (port did not open in 5s)".into());
    }

    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
        .map_err(|e| format!("Proxy build error: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(params.timeout_secs))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let probe_fut = async {
        let t0 = Instant::now();
        let resp = client
            .get(&params.ping_url)
            .send()
            .await
            .map_err(|e| format!("Ping error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Ping HTTP {}", resp.status()));
        }
        let ping_ms = t0.elapsed().as_millis() as u64;

        let t1 = Instant::now();
        let dl_resp = client
            .get(&params.dl_url)
            .send()
            .await
            .map_err(|e| format!("Ping OK ({ping_ms}ms) | DL error: {e}"))?;
        if !dl_resp.status().is_success() {
            return Err(format!(
                "Ping OK ({ping_ms}ms) | DL HTTP {}",
                dl_resp.status()
            ));
        }
        let dl_bytes = dl_resp
            .bytes()
            .await
            .map_err(|e| format!("Ping OK ({ping_ms}ms) | DL read error: {e}"))?;
        let dl_secs = t1.elapsed().as_secs_f64().max(0.001);
        let dl_kbps = ((dl_bytes.len() as f64 / 1024.0) / dl_secs) as u64;

        let t2 = Instant::now();
        let ul_resp = client
            .post(&params.ul_url)
            .body(payload.to_vec())
            .send()
            .await
            .map_err(|e| format!("Ping OK ({ping_ms}ms), DL {dl_kbps}KB/s | UL error: {e}"))?;
        if !ul_resp.status().is_success() {
            return Err(format!(
                "Ping OK ({ping_ms}ms), DL {dl_kbps}KB/s | UL HTTP {}",
                ul_resp.status()
            ));
        }
        let ul_secs = t2.elapsed().as_secs_f64().max(0.001);
        let ul_kbps = (((payload.len() as f64) / 1024.0) / ul_secs) as u64;
        if ul_kbps < 3 {
            return Err(format!("Upload throttled ({ul_kbps} KB/s)"));
        }

        Ok((ping_ms, dl_kbps, ul_kbps))
    };

    let result = tokio::select! {
        _ = stop_rx.changed() => Err("Cancelled".into()),
        res = probe_fut => res,
    };

    let _ = child.kill().await;
    let _ = child.wait().await;
    result
}

pub fn spawn_worker(params: ScanParams, tx: Sender<WorkerMsg>, mut stop_rx: watch::Receiver<bool>) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Tokio runtime failed");

        rt.block_on(async move {
            let mut rng = rand::rng();
            let mut payload = vec![0u8; 50 * 1024];
            rng.fill_bytes(&mut payload);

            let mut tested = HashSet::new();
            let mut winning_dnas: Vec<(u64, u64, CipherDna)> = Vec::new();
            let mut found_list: Vec<WorkingResult> = Vec::new();

            let _ = tx.send(WorkerMsg::Log(
                "----------------------------------------------------------------".into(),
                LogLevel::Info,
            ));
            let _ = tx.send(WorkerMsg::Log(
                format!("Target: {}", params.summary),
                LogLevel::Info,
            ));
            let _ = tx.send(WorkerMsg::Log(
                format!(
                    "Engine: {}  |  Stop after: {}",
                    params.strategy.label(),
                    if params.target_found == 0 {
                        "Unlimited".into()
                    } else {
                        params.target_found.to_string()
                    }
                ),
                LogLevel::Info,
            ));

            if params.run_ref && !*stop_rx.borrow() {
                tested.insert(REFERENCE_CIPHER.to_string());
                match run_single_probe(&params, REFERENCE_CIPHER, &payload, &mut stop_rx).await {
                    Ok((ping, dl, ul)) => {
                        let _ = tx.send(WorkerMsg::Log(
                            format!(
                                "[REF] [PASS] Ping: {ping}ms | DL: {dl} KB/s | UL: {ul} KB/s"
                            ),
                            LogLevel::Info,
                        ));
                    }
                    Err(e) if e != "Cancelled" => {
                        let _ = tx.send(WorkerMsg::Log(format!("[REF] [FAIL] {e}"), LogLevel::Warn));
                    }
                    Err(_) => {}
                }
            }

            for attempt in 1..=params.max_attempts {
                if *stop_rx.borrow() {
                    break;
                }
                if params.target_found > 0 && found_list.len() >= params.target_found {
                    break;
                }

                let (mut label, mut cs, mut dna) = (String::new(), String::new(), None);
                for _ in 0..30 {
                    let cand = generate_candidate(params.strategy, &winning_dnas, &mut rng);
                    label = cand.0;
                    cs = cand.1;
                    dna = cand.2;
                    if !tested.contains(&cs) {
                        break;
                    }
                }
                tested.insert(cs.clone());

                match run_single_probe(&params, &cs, &payload, &mut stop_rx).await {
                    Ok((ping, dl, ul)) => {
                        if let Some(d) = dna {
                            winning_dnas.push((ping, ul, d));
                        }
                        let item = WorkingResult {
                            index: found_list.len() + 1,
                            tag: label.clone(),
                            ping_ms: ping,
                            dl_kbps: dl,
                            ul_kbps: ul,
                            cipher: cs.clone(),
                        };
                        found_list.push(item.clone());
                        let _ = tx.send(WorkerMsg::Found(item));
                        let _ = tx.send(WorkerMsg::Log(
                            format!(
                                "[{attempt}/{}] [{label}] [PASS] Ping: {ping}ms | DL: {dl} KB/s | UL: {ul} KB/s",
                                params.max_attempts
                            ),
                            LogLevel::Pass,
                        ));
                        let _ = tx.send(WorkerMsg::Log(format!("   -> {cs}"), LogLevel::Cipher));
                    }
                    Err(e) if e != "Cancelled" => {
                        let _ = tx.send(WorkerMsg::Log(
                            format!("[{attempt}/{}] [{label}] [FAIL] {e}", params.max_attempts),
                            LogLevel::Fail,
                        ));
                    }
                    Err(_) => break,
                }

                let pct = if params.target_found > 0 {
                    (found_list.len() as f32 / params.target_found as f32).min(1.0)
                } else {
                    attempt as f32 / params.max_attempts as f32
                };
                let _ = tx.send(WorkerMsg::Progress {
                    tried: attempt,
                    pct,
                });
            }

            if !found_list.is_empty() {
                found_list.sort_by(|a, b| {
                    a.ping_ms
                        .cmp(&b.ping_ms)
                        .then_with(|| b.ul_kbps.cmp(&a.ul_kbps))
                });
                let mut content = String::new();
                for r in &found_list {
                    content.push_str(&format!(
                        "[{}] Ping={}ms | DL={}KB/s | UL={}KB/s\n{}\n\n",
                        r.tag, r.ping_ms, r.dl_kbps, r.ul_kbps, r.cipher
                    ));
                }
                if let Err(e) = std::fs::write(&params.output_path, content) {
                    let _ = tx.send(WorkerMsg::Log(
                        format!("Failed saving results: {e}"),
                        LogLevel::Warn,
                    ));
                } else {
                    let _ = tx.send(WorkerMsg::Log(
                        format!(
                            "Saved {} working cipher(s) to {}",
                            found_list.len(),
                            params.output_path.display()
                        ),
                        LogLevel::Info,
                    ));
                }
            } else if !*stop_rx.borrow() {
                let _ = tx.send(WorkerMsg::Log(
                    "Finished with 0 working ciphers found.".into(),
                    LogLevel::Warn,
                ));
            }

            let _ = tx.send(WorkerMsg::Finished {
                stopped: *stop_rx.borrow(),
            });
        });
    });
}