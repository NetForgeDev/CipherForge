use base64::Engine as _;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use url::Url;

fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => {
                out.push('%');
                out.push(
                    char::from_digit((b >> 4) as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
                out.push(
                    char::from_digit((b & 0x0F) as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
            }
        }
    }
    out
}

fn decode_base64_flexible(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.split('#').next().unwrap_or("").trim();
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|_| "Invalid VMess Base64 payload".to_string())
}

pub fn build_exported_config(
    raw_input: &str,
    cipher: &str,
    override_fm: bool,
    fm_input: &str,
) -> Result<String, String> {
    let text = raw_input.trim();
    if text.is_empty() {
        return Err("No proxy link or JSON entered.".into());
    }

    let fm_str = if override_fm {
        let parsed: Value = serde_json::from_str(fm_input.trim())
            .map_err(|e| format!("Invalid Final Mask JSON: {e}"))?;
        Some((
            serde_json::to_string(&parsed).map_err(|e| e.to_string())?,
            parsed,
        ))
    } else {
        None
    };

    if text.starts_with('{') {
        let base: Value = serde_json::from_str(text).map_err(|e| format!("Invalid JSON: {e}"))?;
        let mut cfg = if base.get("outbounds").is_some() {
            base
        } else {
            json!({ "outbounds": [base] })
        };
        if let Some(outs) = cfg.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
            for out in outs.iter_mut() {
                if let Some(stream) = out
                    .get_mut("streamSettings")
                    .and_then(|s| s.as_object_mut())
                    && (stream.contains_key("tlsSettings")
                        || stream.get("security").and_then(|v| v.as_str()) == Some("tls"))
                {
                    if let Some((_, fm_val)) = &fm_str {
                        stream.remove("finalMask");
                        stream.insert("finalmask".into(), fm_val.clone());
                    }
                    let tls = stream.entry("tlsSettings").or_insert_with(|| json!({}));
                    if let Some(tls_obj) = tls.as_object_mut() {
                        tls_obj.insert("fingerprint".into(), json!("unsafe"));
                        tls_obj.insert("cipherSuites".into(), json!(cipher));
                    }
                    break;
                }
            }
        }
        return serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string());
    }

    let lower = text.to_lowercase();
    if lower.starts_with("vless://") || lower.starts_with("trojan://") {
        let u = Url::parse(text).map_err(|e| format!("Invalid URI: {e}"))?;
        let scheme = u.scheme();
        let host = u.host_str().ok_or("Missing host in URI")?;
        let port = u.port().unwrap_or(443);
        let user = u.username();

        let mut pairs: Vec<(String, String)> = u
            .query_pairs()
            .filter_map(|(k, v)| {
                let key = k.into_owned();
                if key == "fp" || key == "cs" {
                    return None;
                }
                if fm_str.is_some() && (key == "fm" || key == "finalmask") {
                    return None;
                }
                Some((key, v.into_owned()))
            })
            .collect();

        pairs.push(("fp".into(), "unsafe".into()));
        pairs.push(("cs".into(), cipher.into()));
        if let Some((fm_compact, _)) = &fm_str {
            pairs.push(("fm".into(), fm_compact.clone()));
        }

        let query_str = pairs
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    percent_encode_component(k),
                    percent_encode_component(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&");

        let mut out = format!("{scheme}://{user}@{host}:{port}?{query_str}");
        if let Some(frag) = u.fragment()
            && !frag.is_empty()
        {
            out.push('#');
            out.push_str(frag);
        }
        return Ok(out);
    }

    if lower.starts_with("vmess://") {
        let decoded = decode_base64_flexible(&text[8..])?;
        let mut vm: Value =
            serde_json::from_slice(&decoded).map_err(|e| format!("Invalid VMess JSON: {e}"))?;
        if let Some(obj) = vm.as_object_mut() {
            obj.insert("fp".into(), json!("unsafe"));
            obj.insert("cs".into(), json!(cipher));
            if let Some((fm_compact, _)) = &fm_str {
                obj.insert("fm".into(), json!(fm_compact));
            }
        }
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&vm).map_err(|e| e.to_string())?);
        return Ok(format!("vmess://{encoded}"));
    }

    Err("Unsupported format for link export.".into())
}

#[allow(clippy::too_many_arguments)]
fn build_stream_settings(
    network: &str,
    security: &str,
    sni: &str,
    alpn_raw: &str,
    host_header: &str,
    path: &str,
    allow_insecure: bool,
    mode: &str,
    service_name: &str,
    authority: &str,
    extra_raw: &str,
) -> Result<Value, String> {
    let mut net = network.trim().to_lowercase();
    if net.is_empty() || net == "raw" {
        net = "tcp".to_string();
    }
    let sec = if security.trim().is_empty() {
        "none".to_string()
    } else {
        security.trim().to_lowercase()
    };

    if sec == "reality" {
        return Err("Reality links use uTLS and do not support custom TLS cipherSuites.".into());
    }

    let mut stream = json!({
        "network": net,
        "security": sec,
    });

    if sec == "tls" {
        let mut tls_cfg = json!({ "fingerprint": "unsafe" });
        if !sni.is_empty() {
            tls_cfg["serverName"] = json!(sni);
        }
        if !alpn_raw.is_empty() {
            let alpns: Vec<String> = alpn_raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !alpns.is_empty() {
                tls_cfg["alpn"] = json!(alpns);
            }
        }
        if allow_insecure {
            tls_cfg["allowInsecure"] = json!(true);
        }
        stream["tlsSettings"] = tls_cfg;
    }

    let clean_path = if path.is_empty() { "/" } else { path };

    match net.as_str() {
        "ws" => {
            let mut ws = json!({ "path": clean_path });
            if !host_header.is_empty() {
                ws["host"] = json!(host_header);
            }
            stream["wsSettings"] = ws;
        }
        "xhttp" | "splithttp" => {
            let key = if net == "xhttp" {
                "xhttpSettings"
            } else {
                "splithttpSettings"
            };
            let mut x = json!({ "path": clean_path });
            if !host_header.is_empty() {
                x["host"] = json!(host_header);
            }
            if !mode.is_empty() {
                x["mode"] = json!(mode);
            }
            if !extra_raw.is_empty()
                && let Ok(parsed_extra) = serde_json::from_str::<Value>(extra_raw)
            {
                x["extra"] = parsed_extra;
            }
            stream[key] = x;
        }
        "httpupgrade" => {
            let mut hu = json!({ "path": clean_path });
            if !host_header.is_empty() {
                hu["host"] = json!(host_header);
            }
            stream["httpupgradeSettings"] = hu;
        }
        "grpc" => {
            let svc = if !service_name.is_empty() {
                service_name
            } else {
                path
            };
            let mut g = json!({ "serviceName": svc });
            if mode == "multi" {
                g["multiMode"] = json!(true);
            }
            if !authority.is_empty() {
                g["authority"] = json!(authority);
            }
            stream["grpcSettings"] = g;
        }
        "h2" => {
            let mut h2 = json!({ "path": clean_path });
            if !host_header.is_empty() {
                let hosts: Vec<String> = host_header
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                h2["host"] = json!(hosts);
            }
            stream["httpSettings"] = h2;
        }
        _ => {}
    }

    Ok(stream)
}

pub fn parse_proxy_input(raw: &str) -> Result<(Value, String), String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("Paste a vless://, trojan://, vmess:// link or JSON config.".into());
    }

    if text.starts_with('{') {
        let obj: Value = serde_json::from_str(text).map_err(|e| format!("Invalid JSON: {e}"))?;
        if obj.get("outbounds").is_some() {
            return Ok((obj, "JSON Config".into()));
        }
        if let Some(proto) = obj.get("protocol").and_then(|v| v.as_str())
            && obj.get("settings").is_some()
        {
            return Ok((
                json!({ "outbounds": [obj] }),
                format!("JSON Outbound ({})", proto.to_uppercase()),
            ));
        }
        return Err("JSON must contain 'outbounds' or a valid outbound object.".into());
    }

    let lower = text.to_lowercase();

    if lower.starts_with("vless://") || lower.starts_with("trojan://") {
        let is_vless = lower.starts_with("vless://");
        let u = Url::parse(text).map_err(|e| format!("Invalid URI: {e}"))?;
        let host = u
            .host_str()
            .map(|h| h.trim_matches(|c| c == '[' || c == ']').to_string())
            .filter(|h| !h.is_empty())
            .ok_or("Missing host in URI")?;
        let port = u.port().unwrap_or(443);
        let cred = percent_decode_str(u.username());
        if cred.is_empty() {
            return Err(if is_vless {
                "Missing UUID in VLESS link"
            } else {
                "Missing password in Trojan link"
            }
            .into());
        }

        let qs: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let q = |key: &str, default: &'static str| -> &str {
            qs.get(key).map(|s| s.as_str()).unwrap_or(default)
        };

        let security = q("security", if is_vless { "none" } else { "tls" });
        let network = q("type", "tcp");
        let sni = q("sni", "");
        let insecure = matches!(
            qs.get("allowInsecure")
                .or_else(|| qs.get("insecure"))
                .map(|s| s.as_str()),
            Some("1" | "true" | "True")
        );

        let stream = build_stream_settings(
            network,
            security,
            sni,
            q("alpn", ""),
            q("host", ""),
            q("path", "/"),
            insecure,
            q("mode", ""),
            q("serviceName", ""),
            q("authority", ""),
            q("extra", ""),
        )?;

        let outbound = if is_vless {
            let mut settings = json!({
                "address": host,
                "port": port,
                "id": cred,
                "encryption": q("encryption", "none"),
            });
            if let Some(flow) = qs.get("flow")
                && !flow.is_empty()
            {
                settings["flow"] = json!(flow);
            }
            json!({
                "tag": "proxy",
                "protocol": "vless",
                "settings": settings,
                "streamSettings": stream
            })
        } else {
            json!({
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "address": host,
                    "port": port,
                    "password": cred
                },
                "streamSettings": stream
            })
        };

        let remark = u
            .fragment()
            .map(percent_decode_str)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.clone());
        let proto_name = if is_vless { "VLESS" } else { "TROJAN" };
        let sni_disp = if sni.is_empty() { &host } else { sni };
        let summary = format!(
            "{proto_name} • {} • {} • SNI: {sni_disp} ({remark})",
            network.to_uppercase(),
            security.to_uppercase()
        );
        return Ok((json!({ "outbounds": [outbound] }), summary));
    }

    if lower.starts_with("vmess://") {
        let decoded = decode_base64_flexible(&text[8..])?;
        let vm: Value =
            serde_json::from_slice(&decoded).map_err(|e| format!("Invalid VMess JSON: {e}"))?;
        let field = |k: &str, default: &'static str| -> &str {
            vm.get(k)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(default)
        };

        let host = field("add", "").to_string();
        let port: u16 = match vm.get("port") {
            Some(Value::Number(n)) => n.as_u64().unwrap_or(443) as u16,
            Some(Value::String(s)) => s.parse().unwrap_or(443),
            _ => 443,
        };
        let uuid = field("id", "").to_string();
        if host.is_empty() || uuid.is_empty() {
            return Err("Invalid VMess link (missing address or id).".into());
        }

        let scy = field("scy", "auto");
        let network = field("net", "tcp");
        let security = if field("tls", "").eq_ignore_ascii_case("tls") {
            "tls"
        } else {
            "none"
        };
        let sni = field("sni", "");

        let stream = build_stream_settings(
            network,
            security,
            sni,
            field("alpn", ""),
            field("host", ""),
            field("path", "/"),
            false,
            field("type", ""),
            "",
            "",
            "",
        )?;
        let outbound = json!({
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "address": host,
                "port": port,
                "id": uuid,
                "security": scy
            },
            "streamSettings": stream
        });
        let remark = field("ps", "").to_string();
        let remark_disp = if remark.is_empty() { &host } else { &remark };
        let sni_disp = if sni.is_empty() { &host } else { sni };
        let summary = format!(
            "VMESS • {} • {} • SNI: {sni_disp} ({remark_disp})",
            network.to_uppercase(),
            security.to_uppercase()
        );
        return Ok((json!({ "outbounds": [outbound] }), summary));
    }

    Err("Unsupported format. Use vless://, trojan://, vmess://, or Xray JSON.".into())
}

/// Auto-migrates legacy `vnext`/`servers` outbound schemas and `wsSettings.headers.Host`
/// to the flat Xray 26.12+ format so imported `.json` configs work without errors or warnings.
pub fn normalize_outbound_for_xray26(out_obj: &mut Map<String, Value>) {
    let proto = out_obj
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();

    if let Some(settings) = out_obj.get_mut("settings").and_then(|s| s.as_object_mut())
        && !settings.contains_key("address")
    {
        match proto.as_str() {
            "vless" | "vmess" => {
                if let Some(first) = settings
                    .get("vnext")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .cloned()
                    && let Some(vnext_obj) = first.as_object()
                {
                    for key in ["address", "port"] {
                        if let Some(val) = vnext_obj.get(key) {
                            settings.insert(key.into(), val.clone());
                        }
                    }
                    if let Some(user) = vnext_obj
                        .get("users")
                        .and_then(|u| u.as_array())
                        .and_then(|a| a.first())
                        .and_then(|u| u.as_object())
                    {
                        for key in [
                            "id",
                            "encryption",
                            "flow",
                            "security",
                            "level",
                            "email",
                            "seed",
                        ] {
                            if let Some(val) = user.get(key)
                                && !val.is_null()
                            {
                                settings.insert(key.into(), val.clone());
                            }
                        }
                    }
                    if proto == "vless" && !settings.contains_key("encryption") {
                        settings.insert("encryption".into(), json!("none"));
                    }
                    settings.remove("vnext");
                }
            }
            "trojan" => {
                if let Some(first) = settings
                    .get("servers")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .cloned()
                    && let Some(srv_obj) = first.as_object()
                {
                    for key in ["address", "port", "password", "flow", "level", "email"] {
                        if let Some(val) = srv_obj.get(key)
                            && !val.is_null()
                        {
                            settings.insert(key.into(), val.clone());
                        }
                    }
                    settings.remove("servers");
                }
            }
            _ => {}
        }
    }

    if let Some(ws) = out_obj
        .get_mut("streamSettings")
        .and_then(|s| s.get_mut("wsSettings"))
        .and_then(|w| w.as_object_mut())
    {
        let mut moved_host: Option<Value> = None;
        let mut drop_headers = false;
        if let Some(headers) = ws.get_mut("headers").and_then(|h| h.as_object_mut()) {
            moved_host = headers.remove("Host").or_else(|| headers.remove("host"));
            drop_headers = headers.is_empty();
        }
        if drop_headers {
            ws.remove("headers");
        }
        if let Some(host_val) = moved_host
            && !ws.contains_key("host")
        {
            ws.insert("host".into(), host_val);
        }
    }
}