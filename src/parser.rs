use crate::config::{NodeConfig, Profile, ProfileKind, Protocol, TlsMode, Transport, new_id};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use qrcode::{Color as QrColor, QrCode};
use serde_json::Value;
use std::collections::HashMap;
use url::Url;

pub fn decode_base64_flex(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim().replace(['\r', '\n', ' '], "");
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&trimmed) {
            return Ok(bytes);
        }
    }
    Err("Invalid base64 payload".to_string())
}

pub fn decode_base64_str(input: &str) -> Result<String, String> {
    let bytes = decode_base64_flex(input)?;
    String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in base64: {e}"))
}

pub struct ImportOutcome {
    pub profiles: Vec<Profile>,
    pub skipped: usize,
}

pub fn import_text(input: &str, subscription_id: Option<&str>) -> Result<ImportOutcome, String> {
    let trimmed = input.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("Пустой ввод".to_string());
    }

    if is_wireguard_conf(trimmed) {
        let prof = parse_wireguard_conf(trimmed, subscription_id, None)?;
        return Ok(ImportOutcome {
            profiles: vec![prof],
            skipped: 0,
        });
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return import_json_configs(trimmed, subscription_id);
    }

    let expanded = if !trimmed.contains("://")
        && let Ok(decoded) = decode_base64_str(trimmed)
        && (decoded.contains("://")
            || decoded.trim_start().starts_with('{')
            || decoded.trim_start().starts_with('[')
            || is_wireguard_conf(&decoded))
    {
        decoded
    } else {
        trimmed.to_string()
    };

    let trimmed_exp = expanded.trim().trim_start_matches('\u{feff}');
    if is_wireguard_conf(trimmed_exp) {
        let prof = parse_wireguard_conf(trimmed_exp, subscription_id, None)?;
        return Ok(ImportOutcome {
            profiles: vec![prof],
            skipped: 0,
        });
    }
    if trimmed_exp.starts_with('{') || trimmed_exp.starts_with('[') {
        return import_json_configs(trimmed_exp, subscription_id);
    }

    let mut profiles = Vec::new();
    for line in expanded.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(profile) = parse_share_link(line, subscription_id) {
            profiles.push(profile);
        }
    }

    if profiles.is_empty() {
        Err("Не найдено поддерживаемых ссылок (vless, vmess, trojan, ss, hy2, tuic, socks, wg), JSON или .conf"
            .to_string())
    } else {
        Ok(ImportOutcome { profiles, skipped: 0 })
    }
}

fn import_json_configs(raw: &str, subscription_id: Option<&str>) -> Result<ImportOutcome, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Некорректный JSON: {e}"))?;
    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return Err("Ожидался JSON-объект или массив конфигураций".to_string()),
    };

    let mut profiles = Vec::new();
    let mut skipped = 0usize;

    for item in items {
        let Some(outbounds) = item.get("outbounds").and_then(|o| o.as_array()) else {
            continue;
        };

        // Detect Xray JSON (uses "protocol") vs sing-box JSON (uses "type")
        let is_xray = outbounds.iter().any(|o| o.get("protocol").is_some());
        if is_xray {
            match parse_xray_entry(item, outbounds, subscription_id) {
                Some(Ok(prof)) => profiles.push(prof),
                Some(Err(())) => skipped += 1,
                None => {}
            }
        } else {
            let name = item
                .get("remarks")
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    outbounds.iter().find_map(|ob| {
                        let t = ob.get("type").and_then(|x| x.as_str()).unwrap_or("");
                        if !matches!(t, "direct" | "block" | "dns" | "selector" | "urltest") {
                            ob.get("tag").and_then(|x| x.as_str()).map(str::to_string)
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_else(|| "Custom sing-box JSON".to_string());
            let raw_item = serde_json::to_string_pretty(item).unwrap_or_else(|_| raw.to_string());
            profiles.push(Profile {
                id: new_id("prof"),
                name,
                subscription_id: subscription_id.map(str::to_string),
                raw_link: None,
                kind: ProfileKind::RawJson(raw_item),
            });
        }
    }

    if profiles.is_empty() {
        if skipped > 0 {
            Err("В JSON найдены только узлы с неподдерживаемым ядром sing-box транспортом (например xhttp)".to_string())
        } else {
            Err("В JSON не найдено подходящих конфигураций с секцией outbounds".to_string())
        }
    } else {
        Ok(ImportOutcome { profiles, skipped })
    }
}

fn parse_xray_entry(
    entry: &Value,
    outbounds: &[Value],
    subscription_id: Option<&str>,
) -> Option<Result<Profile, ()>> {
    let mut nodes: Vec<NodeConfig> = Vec::new();
    let mut saw_proxy = false;

    for ob in outbounds {
        let proto = ob
            .get("protocol")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(proto.as_str(), "" | "freedom" | "blackhole" | "loopback" | "dns") {
            continue;
        }
        saw_proxy = true;
        if let Some(node) = parse_xray_outbound(ob, &proto) {
            let dup = nodes.iter().any(|n| {
                n.protocol == node.protocol
                    && n.server == node.server
                    && n.port == node.port
                    && n.uuid == node.uuid
                    && n.password == node.password
                    && n.sni == node.sni
                    && n.path == node.path
            });
            if !dup {
                nodes.push(node);
            }
        }
    }

    if !saw_proxy {
        return None;
    }
    if nodes.is_empty() {
        return Some(Err(()));
    }

    let remarks = entry
        .get("remarks")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let desc = entry
        .get("meta")
        .and_then(|m| m.get("serverDescription"))
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let name = match (remarks, desc) {
        (Some(r), Some(d)) if !r.contains(d) => format!("{r} · {d}"),
        (Some(r), _) => r,
        (None, _) => format!("{}:{}", nodes[0].server, nodes[0].port),
    };

    let kind = if nodes.len() == 1 {
        ProfileKind::Structured(Box::new(nodes.into_iter().next().unwrap()))
    } else {
        ProfileKind::Group(nodes)
    };

    Some(Ok(Profile {
        id: new_id("prof"),
        name,
        subscription_id: subscription_id.map(str::to_string),
        raw_link: None,
        kind,
    }))
}

fn parse_xray_outbound(ob: &Value, proto: &str) -> Option<NodeConfig> {
    let settings = ob.get("settings")?;
    let stream = ob.get("streamSettings");
    let net = stream
        .and_then(|s| s.get("network"))
        .and_then(|x| x.as_str())
        .unwrap_or("tcp")
        .to_ascii_lowercase();

    // sing-box 1.14 does not implement Xray's xhttp/splithttp transport
    if matches!(net.as_str(), "xhttp" | "splithttp") {
        return None;
    }

    let mut node = NodeConfig::default();

    match proto {
        "vless" => {
            let vnext = settings.get("vnext")?.as_array()?.first()?;
            let user = vnext.get("users")?.as_array()?.first()?;
            node.protocol = Protocol::Vless;
            node.server = vnext.get("address")?.as_str()?.to_string();
            node.port = vnext.get("port")?.as_u64()? as u16;
            node.uuid = user.get("id")?.as_str()?.to_string();
            node.flow = user
                .get("flow")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
        }
        "vmess" => {
            let vnext = settings.get("vnext")?.as_array()?.first()?;
            let user = vnext.get("users")?.as_array()?.first()?;
            node.protocol = Protocol::Vmess;
            node.server = vnext.get("address")?.as_str()?.to_string();
            node.port = vnext.get("port")?.as_u64()? as u16;
            node.uuid = user.get("id")?.as_str()?.to_string();
        }
        "trojan" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            node.protocol = Protocol::Trojan;
            node.server = srv.get("address")?.as_str()?.to_string();
            node.port = srv.get("port")?.as_u64()? as u16;
            node.password = srv.get("password")?.as_str()?.to_string();
        }
        "shadowsocks" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            node.protocol = Protocol::Shadowsocks;
            node.server = srv.get("address")?.as_str()?.to_string();
            node.port = srv.get("port")?.as_u64()? as u16;
            node.method = srv.get("method")?.as_str()?.to_string();
            node.password = srv.get("password")?.as_str()?.to_string();
        }
        "hysteria" | "hysteria2" => {
            node.protocol = Protocol::Hysteria2;
            node.server = settings.get("address")?.as_str()?.to_string();
            node.port = settings.get("port")?.as_u64()? as u16;
            node.password = stream
                .and_then(|s| s.get("hysteriaSettings"))
                .and_then(|h| h.get("auth"))
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
            node.tls = TlsMode::Tls;
        }
        "socks" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            node.protocol = Protocol::Socks;
            node.server = srv.get("address")?.as_str()?.to_string();
            node.port = srv.get("port")?.as_u64()? as u16;
            if let Some(u) = srv.get("users").and_then(|x| x.as_array()).and_then(|a| a.first()) {
                node.uuid = u.get("user").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                node.password = u.get("pass").and_then(|x| x.as_str()).unwrap_or_default().to_string();
            }
        }
        _ => return None,
    }

    if let Some(s) = stream {
        node.transport = match net.as_str() {
            "ws" | "websocket" => {
                if let Some(ws) = s.get("wsSettings") {
                    node.path = ws.get("path").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                    node.host = ws.get("host").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                    if let Some(hdrs) = ws.get("headers").and_then(|x| x.as_object()) {
                        for (k, v) in hdrs {
                            if let Some(vs) = v.as_str() {
                                node.headers.insert(k.clone(), vs.to_string());
                            }
                        }
                    }
                }
                Transport::Ws
            }
            "grpc" => {
                if let Some(grpc) = s.get("grpcSettings") {
                    node.path = grpc
                        .get("serviceName")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default()
                        .to_string();
                }
                Transport::Grpc
            }
            "httpupgrade" => {
                if let Some(hu) = s.get("httpupgradeSettings") {
                    node.path = hu.get("path").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                    node.host = hu.get("host").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                }
                Transport::HttpUpgrade
            }
            _ => Transport::Tcp,
        };

        let sec = s
            .get("security")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match sec.as_str() {
            "reality" => {
                node.tls = TlsMode::Reality;
                if let Some(rs) = s.get("realitySettings") {
                    node.sni = rs.get("serverName").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                    node.reality_public_key = rs.get("publicKey").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                    node.reality_short_id = rs.get("shortId").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                    if let Some(fp) = rs.get("fingerprint").and_then(|x| x.as_str())
                        && !fp.is_empty()
                    {
                        node.fingerprint = fp.to_string();
                    }
                }
            }
            "tls" => {
                node.tls = TlsMode::Tls;
                if let Some(ts) = s.get("tlsSettings") {
                    node.sni = ts.get("serverName").and_then(|x| x.as_str()).unwrap_or_default().to_string();
                    if let Some(fp) = ts.get("fingerprint").and_then(|x| x.as_str())
                        && !fp.is_empty()
                    {
                        node.fingerprint = fp.to_string();
                    }
                    if let Some(alpn) = ts.get("alpn").and_then(|x| x.as_array()) {
                        node.alpn = alpn
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect();
                    }
                    let verify_by_name = ts
                        .get("verifyPeerCertByName")
                        .and_then(|x| x.as_str())
                        .is_some_and(|v| !v.is_empty() && v != node.sni);
                    let pinned = ts
                        .get("pinnedPeerCertSha256")
                        .and_then(|x| x.as_str())
                        .is_some_and(|v| !v.is_empty());
                    node.insecure = ts
                        .get("allowInsecure")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false)
                        || verify_by_name
                        || pinned;
                }
            }
            _ => {
                if node.protocol != Protocol::Hysteria2 {
                    node.tls = TlsMode::None;
                }
            }
        }
    }

    Some(node)
}

pub fn parse_share_link(link: &str, subscription_id: Option<&str>) -> Result<Profile, String> {
    let link = link.trim();
    let lower = link.to_ascii_lowercase();
    let (name, node) = if lower.starts_with("vless://") {
        parse_vless(link)?
    } else if lower.starts_with("vmess://") {
        parse_vmess(link)?
    } else if lower.starts_with("trojan://") {
        parse_trojan(link)?
    } else if lower.starts_with("ss://") {
        parse_shadowsocks(link)?
    } else if lower.starts_with("hy2://") || lower.starts_with("hysteria2://") {
        parse_hysteria2(link)?
    } else if lower.starts_with("tuic://") {
        parse_tuic(link)?
    } else if lower.starts_with("socks://") || lower.starts_with("socks5://") {
        parse_socks(link)?
    } else if lower.starts_with("wg://") || lower.starts_with("wireguard://") {
        parse_wireguard_uri(link)?
    } else {
        return Err("Неподдерживаемая схема ссылки".to_string());
    };

    Ok(Profile {
        id: new_id("prof"),
        name: if name.trim().is_empty() {
            format!("{}:{}", node.server, node.port)
        } else {
            name
        },
        subscription_id: subscription_id.map(str::to_string),
        raw_link: Some(link.to_string()),
        kind: ProfileKind::Structured(Box::new(node)),
    })
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn decode_fragment(url: &Url) -> String {
    url.fragment().map(percent_decode_str).unwrap_or_default()
}

fn percent_decode_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_transport(kind: Option<&str>) -> Transport {
    match kind.unwrap_or("tcp").to_ascii_lowercase().as_str() {
        "ws" | "websocket" => Transport::Ws,
        "grpc" => Transport::Grpc,
        "httpupgrade" => Transport::HttpUpgrade,
        _ => Transport::Tcp,
    }
}

fn apply_common_tls_and_transport(node: &mut NodeConfig, q: &HashMap<String, String>) {
    if let Some(t) = q.get("type").or_else(|| q.get("net")) {
        node.transport = parse_transport(Some(t));
    }
    if let Some(path) = q.get("path").or_else(|| q.get("servicename")) {
        node.path = path.clone();
    }
    if let Some(host) = q.get("host") {
        node.host = host.clone();
    }
    if let Some(sni) = q.get("sni").or_else(|| q.get("servername")) {
        node.sni = sni.clone();
    }
    if let Some(fp) = q.get("fp") {
        node.fingerprint = fp.clone();
    }
    if let Some(alpn) = q.get("alpn") {
        node.alpn = alpn
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(flow) = q.get("flow") {
        node.flow = flow.clone();
    }
    if let Some(insecure) = q.get("allowinsecure").or_else(|| q.get("insecure")) {
        node.insecure = insecure == "1" || insecure.eq_ignore_ascii_case("true");
    }
    match q.get("security").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("none") | Some("") => node.tls = TlsMode::None,
        Some("reality") => {
            node.tls = TlsMode::Reality;
            if let Some(pbk) = q.get("pbk") {
                node.reality_public_key = pbk.clone();
            }
            if let Some(sid) = q.get("sid") {
                node.reality_short_id = sid.clone();
            }
        }
        Some("tls") => node.tls = TlsMode::Tls,
        _ => {}
    }
}

fn parse_vless(link: &str) -> Result<(String, NodeConfig), String> {
    let url = Url::parse(link).map_err(|e| format!("VLESS URL error: {e}"))?;
    let server = url
        .host_str()
        .ok_or_else(|| "VLESS: отсутствует сервер".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let mut node = NodeConfig {
        protocol: Protocol::Vless,
        server,
        port,
        uuid: url.username().to_string(),
        tls: TlsMode::None,
        ..Default::default()
    };
    apply_common_tls_and_transport(&mut node, &q);
    Ok((decode_fragment(&url), node))
}

fn parse_trojan(link: &str) -> Result<(String, NodeConfig), String> {
    let url = Url::parse(link).map_err(|e| format!("Trojan URL error: {e}"))?;
    let server = url
        .host_str()
        .ok_or_else(|| "Trojan: отсутствует сервер".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let mut node = NodeConfig {
        protocol: Protocol::Trojan,
        server,
        port,
        password: url.username().to_string(),
        tls: TlsMode::Tls,
        ..Default::default()
    };
    apply_common_tls_and_transport(&mut node, &q);
    Ok((decode_fragment(&url), node))
}

fn parse_vmess(link: &str) -> Result<(String, NodeConfig), String> {
    let body = link
        .strip_prefix("vmess://")
        .or_else(|| link.strip_prefix("VMESS://"))
        .ok_or_else(|| "Invalid vmess prefix".to_string())?;
    let json_str = decode_base64_str(body)?;
    let v: Value =
        serde_json::from_str(&json_str).map_err(|e| format!("VMess JSON error: {e}"))?;

    let str_field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let port = v
        .get("port")
        .and_then(|x| {
            x.as_u64()
                .or_else(|| x.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(443) as u16;
    let tls_str = str_field("tls");
    let mut node = NodeConfig {
        protocol: Protocol::Vmess,
        server: str_field("add"),
        port,
        uuid: str_field("id"),
        transport: parse_transport(v.get("net").and_then(|x| x.as_str())),
        path: str_field("path"),
        host: str_field("host"),
        tls: if tls_str.eq_ignore_ascii_case("tls") {
            TlsMode::Tls
        } else {
            TlsMode::None
        },
        sni: str_field("sni"),
        fingerprint: {
            let fp = str_field("fp");
            if fp.is_empty() {
                "chrome".to_string()
            } else {
                fp
            }
        },
        ..Default::default()
    };
    if node.server.is_empty() || node.uuid.is_empty() {
        return Err("VMess: не заполнены add или id".to_string());
    }
    if node.sni.is_empty() && !node.host.is_empty() {
        node.sni = node.host.clone();
    }
    Ok((str_field("ps"), node))
}

fn parse_shadowsocks(link: &str) -> Result<(String, NodeConfig), String> {
    let rest = &link[5..]; // strip ss://
    let (main_part, name) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode_str(f)),
        None => (rest, String::new()),
    };
    let main_part = main_part.split('?').next().unwrap_or(main_part);

    let (method, password, server, port) = if let Some((userinfo, hostport)) = main_part.split_once('@')
    {
        let decoded = if userinfo.contains(':') {
            userinfo.to_string()
        } else {
            decode_base64_str(userinfo)?
        };
        let (m, p) = decoded
            .split_once(':')
            .ok_or_else(|| "SS: некорректные method:password".to_string())?;
        let (h, pt) = split_host_port(hostport)?;
        (m.to_string(), p.to_string(), h, pt)
    } else {
        let decoded = decode_base64_str(main_part)?;
        let (userinfo, hostport) = decoded
            .split_once('@')
            .ok_or_else(|| "SS: отсутствует @".to_string())?;
        let (m, p) = userinfo
            .split_once(':')
            .ok_or_else(|| "SS: некорректные method:password".to_string())?;
        let (h, pt) = split_host_port(hostport)?;
        (m.to_string(), p.to_string(), h, pt)
    };

    let node = NodeConfig {
        protocol: Protocol::Shadowsocks,
        server,
        port,
        method,
        password,
        tls: TlsMode::None,
        ..Default::default()
    };
    Ok((name, node))
}

fn parse_hysteria2(link: &str) -> Result<(String, NodeConfig), String> {
    let normalized = if link.to_ascii_lowercase().starts_with("hy2://") {
        format!("hysteria2://{}", &link[6..])
    } else {
        link.to_string()
    };
    let url = Url::parse(&normalized).map_err(|e| format!("Hysteria2 URL error: {e}"))?;
    let server = url
        .host_str()
        .ok_or_else(|| "Hysteria2: отсутствует сервер".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let mut node = NodeConfig {
        protocol: Protocol::Hysteria2,
        server,
        port,
        password: url.username().to_string(),
        tls: TlsMode::Tls,
        ..Default::default()
    };
    apply_common_tls_and_transport(&mut node, &q);
    node.tls = TlsMode::Tls;
    if let Some(obfs) = q.get("obfs") {
        node.obfs = obfs.clone();
    }
    if let Some(op) = q.get("obfs-password") {
        node.obfs_password = op.clone();
    }
    node.up_mbps = q.get("up").and_then(|v| v.parse().ok());
    node.down_mbps = q.get("down").and_then(|v| v.parse().ok());
    Ok((decode_fragment(&url), node))
}

fn parse_tuic(link: &str) -> Result<(String, NodeConfig), String> {
    let url = Url::parse(link).map_err(|e| format!("TUIC URL error: {e}"))?;
    let server = url
        .host_str()
        .ok_or_else(|| "TUIC: отсутствует сервер".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let mut node = NodeConfig {
        protocol: Protocol::Tuic,
        server,
        port,
        uuid: url.username().to_string(),
        password: url.password().unwrap_or_default().to_string(),
        tls: TlsMode::Tls,
        ..Default::default()
    };
    apply_common_tls_and_transport(&mut node, &q);
    node.tls = TlsMode::Tls;
    if let Some(cc) = q.get("congestion_control") {
        node.congestion_control = cc.clone();
    }
    Ok((decode_fragment(&url), node))
}

fn parse_socks(link: &str) -> Result<(String, NodeConfig), String> {
    let url = Url::parse(link).map_err(|e| format!("SOCKS URL error: {e}"))?;
    let server = url
        .host_str()
        .ok_or_else(|| "SOCKS: отсутствует сервер".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(1080);
    let node = NodeConfig {
        protocol: Protocol::Socks,
        server,
        port,
        uuid: url.username().to_string(),
        password: url.password().unwrap_or_default().to_string(),
        tls: TlsMode::None,
        ..Default::default()
    };
    Ok((decode_fragment(&url), node))
}

fn split_host_port(hp: &str) -> Result<(String, u16), String> {
    let hp = hp.trim().trim_end_matches('/');
    if let Some(rest) = hp.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| "Некорректный IPv6 host:port".to_string())?;
        let port = port_part
            .parse::<u16>()
            .map_err(|_| "Некорректный порт".to_string())?;
        Ok((host.to_string(), port))
    } else {
        let (host, port_part) = hp
            .rsplit_once(':')
            .ok_or_else(|| "Отсутствует порт".to_string())?;
        let port = port_part
            .parse::<u16>()
            .map_err(|_| "Некорректный порт".to_string())?;
        Ok((host.to_string(), port))
    }
}

fn is_wireguard_conf(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("[interface]") && lower.contains("[peer]")
}

pub fn parse_wireguard_conf(
    input: &str,
    subscription_id: Option<&str>,
    fallback_name: Option<&str>,
) -> Result<Profile, String> {
    let mut section = String::new();
    let mut private_key = String::new();
    let mut peer_public_key = String::new();
    let mut preshared_key = String::new();
    let mut endpoint = String::new();
    let mut local_address = Vec::new();
    let mut mtu: Option<u32> = None;
    let mut reserved = Vec::new();
    let mut amnezia_jc = None;
    let mut amnezia_jmin = None;
    let mut amnezia_jmax = None;
    let mut amnezia_s1 = None;
    let mut amnezia_s2 = None;
    let mut amnezia_h1 = None;
    let mut amnezia_h2 = None;
    let mut amnezia_h3 = None;
    let mut amnezia_h4 = None;
    let mut name = fallback_name.unwrap_or("").to_string();

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#').or_else(|| line.strip_prefix(';')) {
            let c = comment.trim();
            if name.is_empty()
                && let Some(n) = c.strip_prefix("Name:").or_else(|| c.strip_prefix("name:"))
            {
                name = n.trim().to_string();
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match (section.as_str(), key.as_str()) {
            ("interface", "privatekey") => private_key = val.to_string(),
            ("interface", "address") => {
                for a in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let normalized = if a.contains('/') {
                        a.to_string()
                    } else if a.contains(':') {
                        format!("{a}/128")
                    } else {
                        format!("{a}/32")
                    };
                    local_address.push(normalized);
                }
            }
            ("interface", "mtu") => mtu = val.parse().ok(),
            ("interface", "jc") => amnezia_jc = val.parse().ok(),
            ("interface", "jmin") => amnezia_jmin = val.parse().ok(),
            ("interface", "jmax") => amnezia_jmax = val.parse().ok(),
            ("interface", "s1") => amnezia_s1 = val.parse().ok(),
            ("interface", "s2") => amnezia_s2 = val.parse().ok(),
            ("interface", "h1") => amnezia_h1 = val.parse().ok(),
            ("interface", "h2") => amnezia_h2 = val.parse().ok(),
            ("interface", "h3") => amnezia_h3 = val.parse().ok(),
            ("interface", "h4") => amnezia_h4 = val.parse().ok(),
            ("peer", "publickey") => peer_public_key = val.to_string(),
            ("peer", "presharedkey") => preshared_key = val.to_string(),
            ("peer", "endpoint") => endpoint = val.to_string(),
            ("peer", "reserved") => {
                reserved = val
                    .split([',', ' '])
                    .filter_map(|p| p.trim().parse::<u8>().ok())
                    .collect();
            }
            _ => {}
        }
    }

    if private_key.is_empty() || peer_public_key.is_empty() || endpoint.is_empty() {
        return Err("WireGuard .conf: требуются PrivateKey, PublicKey и Endpoint".to_string());
    }
    let (server, port) = split_host_port(&endpoint)?;
    if local_address.is_empty() {
        local_address.push("10.0.0.2/32".to_string());
    }

    let node = NodeConfig {
        protocol: Protocol::Wireguard,
        server: server.clone(),
        port,
        password: private_key,
        tls: TlsMode::None,
        local_address,
        mtu,
        reserved,
        peer_public_key,
        preshared_key,
        amnezia_jc,
        amnezia_jmin,
        amnezia_jmax,
        amnezia_s1,
        amnezia_s2,
        amnezia_h1,
        amnezia_h2,
        amnezia_h3,
        amnezia_h4,
        ..Default::default()
    };

    Ok(Profile {
        id: new_id("prof"),
        name: if name.is_empty() {
            format!("WG {server}:{port}")
        } else {
            name
        },
        subscription_id: subscription_id.map(str::to_string),
        raw_link: None,
        kind: ProfileKind::Structured(Box::new(node)),
    })
}

fn parse_wireguard_uri(link: &str) -> Result<(String, NodeConfig), String> {
    let url = Url::parse(link).map_err(|e| format!("WireGuard URL error: {e}"))?;
    let server = url
        .host_str()
        .ok_or_else(|| "WireGuard: отсутствует сервер".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(51820);
    let q = query_map(&url);
    let priv_key = url.username();
    let priv_decoded = percent_decode_str(if priv_key.is_empty() {
        q.get("privatekey").map(String::as_str).unwrap_or("")
    } else {
        priv_key
    });
    let pub_key = q
        .get("publickey")
        .or_else(|| q.get("pbk"))
        .cloned()
        .unwrap_or_default();
    if priv_decoded.is_empty() || pub_key.is_empty() {
        return Err("WireGuard URI: отсутствуют ключи".to_string());
    }
    let addrs = q
        .get("address")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(|a| {
                    if a.contains('/') {
                        a.to_string()
                    } else if a.contains(':') {
                        format!("{a}/128")
                    } else {
                        format!("{a}/32")
                    }
                })
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["10.0.0.2/32".to_string()]);
    let reserved = q
        .get("reserved")
        .map(|s| {
            s.split([',', '-'])
                .filter_map(|p| p.trim().parse::<u8>().ok())
                .collect()
        })
        .unwrap_or_default();

    let node = NodeConfig {
        protocol: Protocol::Wireguard,
        server,
        port,
        password: priv_decoded,
        tls: TlsMode::None,
        local_address: addrs,
        mtu: q.get("mtu").and_then(|m| m.parse().ok()),
        reserved,
        peer_public_key: pub_key,
        preshared_key: q
            .get("presharedkey")
            .or_else(|| q.get("psk"))
            .cloned()
            .unwrap_or_default(),
        ..Default::default()
    };
    Ok((decode_fragment(&url), node))
}

#[derive(Debug, Clone, Default)]
pub struct SubHeaderMeta {
    pub title: Option<String>,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_ts: Option<u64>,
    pub update_interval_hours: Option<u32>,
    pub web_page_url: Option<String>,
}

/// Parses subscription metadata headers emitted by Remnawave, Marzban, and 3x-ui panels.
pub fn parse_subscription_headers(
    userinfo: Option<&str>,
    profile_title: Option<&str>,
    update_interval: Option<&str>,
    web_page_url: Option<&str>,
) -> SubHeaderMeta {
    let mut meta = SubHeaderMeta::default();
    if let Some(ui) = userinfo {
        for part in ui.split([';', ',']) {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let val = v.trim().parse::<u64>().ok();
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => meta.upload_bytes = val,
                "download" => meta.download_bytes = val,
                "total" => meta.total_bytes = val,
                "expire" => meta.expire_ts = val.filter(|&x| x > 0),
                _ => {}
            }
        }
    }
    if let Some(raw_title) = profile_title.map(str::trim).filter(|s| !s.is_empty()) {
        let decoded = if let Some(b64) = raw_title
            .strip_prefix("base64:")
            .or_else(|| raw_title.strip_prefix("BASE64:"))
        {
            decode_base64_str(b64.trim()).unwrap_or_else(|_| raw_title.to_string())
        } else {
            percent_decode_str(raw_title)
        };
        let clean = decoded.trim().to_string();
        if !clean.is_empty() {
            meta.title = Some(clean);
        }
    }
    if let Some(iv) = update_interval {
        meta.update_interval_hours = iv.trim().parse::<u32>().ok().filter(|&h| h > 0);
    }
    if let Some(u) = web_page_url.map(str::trim).filter(|s| s.starts_with("http")) {
        meta.web_page_url = Some(u.to_string());
    }
    meta
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepLinkAction {
    ImportSubscription { url: String, name: String },
    ImportText(String),
}

/// Parses deep-links from SingLite or compatible panels (Remnawave, Marzban, 3x-ui, Hiddify, Happ, v2rayTun).
pub fn parse_deep_link(uri: &str) -> Result<DeepLinkAction, String> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "singlite://import/",
        "hiddify://import/",
        "v2raytun://import/",
        "happ://add/",
        "streisand://import/",
    ] {
        if lower.starts_with(prefix) {
            let rest = &trimmed[prefix.len()..];
            let (raw_url, frag) = rest.split_once('#').unwrap_or((rest, ""));
            let decoded_url = percent_decode_str(raw_url.trim());
            let decoded_name = percent_decode_str(frag.trim());
            if decoded_url.starts_with("http://") || decoded_url.starts_with("https://") {
                return Ok(DeepLinkAction::ImportSubscription {
                    url: decoded_url,
                    name: decoded_name,
                });
            }
            return Ok(DeepLinkAction::ImportText(rest.to_string()));
        }
    }

    if let Ok(parsed) = Url::parse(trimmed)
        && matches!(
            parsed.scheme(),
            "singlite" | "hiddify" | "happ" | "v2raytun" | "streisand"
        )
    {
        let q = query_map(&parsed);
        if let Some(sub_url) = q.get("url").cloned() {
            let name = q
                .get("name")
                .cloned()
                .unwrap_or_else(|| decode_fragment(&parsed));
            return Ok(DeepLinkAction::ImportSubscription { url: sub_url, name });
        }
    }

    if lower.contains("://") || is_wireguard_conf(trimmed) {
        return Ok(DeepLinkAction::ImportText(trimmed.to_string()));
    }
    Err("Неизвестный формат deep-link".to_string())
}

pub fn export_profile_uri(profile: &Profile) -> Result<String, String> {
    if let Some(raw) = profile
        .raw_link
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(raw.to_string());
    }
    let node = match &profile.kind {
        ProfileKind::Structured(n) => n.as_ref(),
        ProfileKind::Group(nodes) => nodes
            .first()
            .ok_or_else(|| "Пустая группа узлов".to_string())?,
        ProfileKind::RawJson(raw) => return Ok(raw.clone()),
    };
    let frag = url::form_urlencoded::byte_serialize(profile.name.as_bytes()).collect::<String>();
    let host = if node.server.contains(':') && !node.server.starts_with('[') {
        format!("[{}]", node.server)
    } else {
        node.server.clone()
    };
    let enc = |s: &str| -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() };
    match node.protocol {
        Protocol::Vless => {
            let mut params = vec![format!(
                "type={}",
                match node.transport {
                    Transport::Ws => "ws",
                    Transport::Grpc => "grpc",
                    Transport::HttpUpgrade => "httpupgrade",
                    Transport::Tcp => "tcp",
                }
            )];
            match node.tls {
                TlsMode::Reality => {
                    params.push("security=reality".into());
                    if !node.reality_public_key.is_empty() {
                        params.push(format!("pbk={}", enc(&node.reality_public_key)));
                    }
                    if !node.reality_short_id.is_empty() {
                        params.push(format!("sid={}", enc(&node.reality_short_id)));
                    }
                }
                TlsMode::Tls => params.push("security=tls".into()),
                TlsMode::None => params.push("security=none".into()),
            }
            if !node.sni.is_empty() {
                params.push(format!("sni={}", enc(&node.sni)));
            }
            if !node.fingerprint.is_empty() {
                params.push(format!("fp={}", enc(&node.fingerprint)));
            }
            if !node.flow.is_empty() {
                params.push(format!("flow={}", enc(&node.flow)));
            }
            if !node.path.is_empty() {
                params.push(format!("path={}", enc(&node.path)));
            }
            if !node.host.is_empty() {
                params.push(format!("host={}", enc(&node.host)));
            }
            Ok(format!(
                "vless://{}@{}:{}?{}#{frag}",
                node.uuid,
                host,
                node.port,
                params.join("&")
            ))
        }
        Protocol::Trojan => Ok(format!(
            "trojan://{}@{}:{}?sni={}#{frag}",
            enc(&node.password),
            host,
            node.port,
            enc(&node.sni)
        )),
        Protocol::Shadowsocks => {
            let user = STANDARD_NO_PAD.encode(format!("{}:{}", node.method, node.password));
            Ok(format!("ss://{user}@{host}:{}#{frag}", node.port))
        }
        Protocol::Hysteria2 => Ok(format!(
            "hy2://{}@{host}:{}?sni={}#{frag}",
            enc(&node.password),
            node.port,
            enc(&node.sni)
        )),
        Protocol::Tuic => Ok(format!(
            "tuic://{}:{}@{host}:{}?sni={}#{frag}",
            node.uuid,
            enc(&node.password),
            node.port,
            enc(&node.sni)
        )),
        Protocol::Socks => Ok(format!(
            "socks5://{}:{}@{host}:{}#{frag}",
            enc(&node.uuid),
            enc(&node.password),
            node.port
        )),
        Protocol::Vmess => {
            let json = serde_json::json!({
                "v": "2",
                "ps": profile.name,
                "add": node.server,
                "port": node.port,
                "id": node.uuid,
                "net": match node.transport {
                    Transport::Ws => "ws",
                    Transport::Grpc => "grpc",
                    _ => "tcp",
                },
                "host": node.host,
                "path": node.path,
                "tls": if node.tls == TlsMode::Tls { "tls" } else { "" },
                "sni": node.sni,
            });
            Ok(format!("vmess://{}", STANDARD_NO_PAD.encode(json.to_string())))
        }
        Protocol::Wireguard => Ok(format!(
            "wg://{}@{host}:{}?publickey={}&address={}#{frag}",
            enc(&node.password),
            node.port,
            enc(&node.peer_public_key),
            enc(&node.local_address.join(","))
        )),
    }
}

/// Renders an RGBA square QR code image with quiet zone for Slint display.
pub fn render_qr_rgba(text: &str, size: u32) -> Result<(u32, Vec<u8>), String> {
    let code = QrCode::new(text.as_bytes()).map_err(|e| format!("QR encode error: {e}"))?;
    let w = code.width() as u32;
    let quiet = 4u32;
    let total_mods = w + quiet * 2;
    let scale = (size / total_mods).max(2);
    let out_dim = total_mods * scale;
    let mut rgba = vec![255u8; (out_dim * out_dim * 4) as usize];
    let colors = code.to_colors();
    for my in 0..w {
        for mx in 0..w {
            if colors[(my * w + mx) as usize] == QrColor::Dark {
                let bx = (mx + quiet) * scale;
                let by = (my + quiet) * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        let idx = (((by + dy) * out_dim + (bx + dx)) * 4) as usize;
                        rgba[idx] = 20;
                        rgba[idx + 1] = 20;
                        rgba[idx + 2] = 24;
                        rgba[idx + 3] = 255;
                    }
                }
            }
        }
    }
    Ok((out_dim, rgba))
}

pub fn decode_qr_luma(width: u32, height: u32, luma: &[u8]) -> Option<String> {
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(width as usize, height as usize, |x, y| {
        luma.get(y * width as usize + x).copied().unwrap_or(255)
    });
    for grid in img.detect_grids() {
        if let Ok((_meta, content)) = grid.decode()
            && !content.trim().is_empty()
        {
            return Some(content.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_link() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=yahoo.com&fp=chrome&pbk=pubKey123&sid=ab12&flow=xtls-rprx-vision#Germany%20Node%20%26%20Fast";
        let prof = parse_share_link(link, None).expect("vless parse");
        assert_eq!(prof.name, "Germany Node & Fast");
        let ProfileKind::Structured(node) = prof.kind else {
            panic!("expected structured");
        };
        assert_eq!(node.protocol, Protocol::Vless);
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 443);
        assert_eq!(node.tls, TlsMode::Reality);
        assert_eq!(node.reality_public_key, "pubKey123");
        assert_eq!(node.reality_short_id, "ab12");
        assert_eq!(node.flow, "xtls-rprx-vision");
    }

    #[test]
    fn parses_base64_subscription_bundle() {
        let raw_links = "trojan://pass123@t.example.com:443?sni=t.example.com#Trojan1\nhy2://secret@h.example.com:8443?sni=h.example.com&obfs=salamander&obfs-password=op#Hy2";
        let encoded = STANDARD.encode(raw_links);
        let res = import_text(&encoded, Some("sub_1")).expect("import base64");
        assert_eq!(res.profiles.len(), 2);
        assert_eq!(res.profiles[0].subscription_id.as_deref(), Some("sub_1"));
        assert_eq!(res.profiles[1].name, "Hy2");
    }

    #[test]
    fn parses_vmess_and_shadowsocks() {
        let vmess_json = r#"{"add":"vm.example.com","port":443,"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","net":"ws","path":"/ws","host":"cdn.example.com","tls":"tls","ps":"VMessNode"}"#;
        let vmess = format!("vmess://{}", STANDARD.encode(vmess_json));
        let ss_user = STANDARD.encode("aes-256-gcm:my-pass");
        let ss = format!("ss://{ss_user}@ss.example.com:8388#SSNode");
        let res = import_text(&format!("{vmess}\n{ss}"), None).expect("vmess + ss");
        assert_eq!(res.profiles.len(), 2);
        assert_eq!(res.profiles[0].name, "VMessNode");
        assert_eq!(res.profiles[1].name, "SSNode");
    }

    #[test]
    fn parses_xray_json_array_with_group_hy2_ws_and_xhttp_skip() {
        let json = r#"[
          {
            "remarks": "🇦🇹 Вена ⚡",
            "meta": { "serverDescription": "Австрия" },
            "outbounds": [
              {
                "tag": "rt",
                "protocol": "vless",
                "settings": { "vnext": [{ "address": "a.example.com", "port": 8443, "users": [{ "id": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision" }] }] },
                "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "serverName": "vandrel.cloud", "publicKey": "pbk1", "shortId": "3f8ad1", "fingerprint": "firefox" } }
              },
              {
                "tag": "hy2",
                "protocol": "hysteria",
                "settings": { "address": "at.example.com", "port": 443, "version": 2 },
                "streamSettings": { "network": "hysteria", "hysteriaSettings": { "version": 2, "auth": "secret-auth" }, "security": "tls", "tlsSettings": { "serverName": "at.example.com", "fingerprint": "firefox", "alpn": ["h3"] } }
              },
              { "tag": "direct", "protocol": "freedom" }
            ]
          },
          {
            "remarks": "🇸🇪 №10 LTE",
            "outbounds": [
              {
                "tag": "proxy",
                "protocol": "vless",
                "settings": { "vnext": [{ "address": "185.178.208.140", "port": 443, "users": [{ "id": "11111111-1111-1111-1111-111111111111", "flow": "" }] }] },
                "streamSettings": {
                  "network": "ws",
                  "wsSettings": { "path": "/cart/sync", "host": "uch.pro", "headers": { "X-Whitelist-Header": "hdr1" } },
                  "security": "tls",
                  "tlsSettings": { "serverName": "185.178.208.140", "pinnedPeerCertSha256": "abc123" }
                }
              }
            ]
          },
          {
            "remarks": "OnlyXhttp",
            "outbounds": [
              {
                "tag": "proxy",
                "protocol": "vless",
                "settings": { "vnext": [{ "address": "x.example.com", "port": 443, "users": [{ "id": "11111111-1111-1111-1111-111111111111" }] }] },
                "streamSettings": { "network": "xhttp", "security": "reality" }
              }
            ]
          }
        ]"#;
        let res = import_text(json, None).expect("xray json array");
        assert_eq!(res.profiles.len(), 2);
        assert_eq!(res.skipped, 1);
        assert_eq!(res.profiles[0].name, "🇦🇹 Вена ⚡ · Австрия");
        assert!(matches!(res.profiles[0].kind, ProfileKind::Group(ref g) if g.len() == 2));
        let ProfileKind::Structured(ref n) = res.profiles[1].kind else {
            panic!("expected structured ws node");
        };
        assert_eq!(n.transport, Transport::Ws);
        assert_eq!(n.headers.get("X-Whitelist-Header").map(String::as_str), Some("hdr1"));
        assert!(n.insecure);
    }

    #[test]
    fn parses_wireguard_conf_and_panel_headers_and_qr_roundtrip() {
        let conf = "[Interface]\nPrivateKey = priv123=\nAddress = 10.7.0.2/32, fd00::2/128\nMTU = 1380\nJc = 4\n[Peer]\nPublicKey = pub456=\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0";
        let res = import_text(conf, None).expect("wg conf import");
        assert_eq!(res.profiles.len(), 1);
        let ProfileKind::Structured(ref n) = res.profiles[0].kind else {
            panic!("expected structured wg");
        };
        assert_eq!(n.protocol, Protocol::Wireguard);
        assert_eq!(n.server, "wg.example.com");
        assert_eq!(n.port, 51820);
        assert_eq!(n.mtu, Some(1380));
        assert_eq!(n.amnezia_jc, Some(4));
        assert_eq!(n.local_address, vec!["10.7.0.2/32", "fd00::2/128"]);

        let title_b64 = format!("base64:{}", STANDARD.encode("Remnawave RU"));
        let meta = parse_subscription_headers(
            Some("upload=1024; download=2048; total=10737418240; expire=1900000000"),
            Some(&title_b64),
            Some("6"),
            Some("https://panel.example.com/sub"),
        );
        assert_eq!(meta.title.as_deref(), Some("Remnawave RU"));
        assert_eq!(meta.total_bytes, Some(10737418240));
        assert_eq!(meta.update_interval_hours, Some(6));

        let dl = parse_deep_link("singlite://import/https%3A%2F%2Fsub.example.com%2Fabc#MySub").unwrap();
        assert_eq!(
            dl,
            DeepLinkAction::ImportSubscription {
                url: "https://sub.example.com/abc".into(),
                name: "MySub".into(),
            }
        );

        let uri = export_profile_uri(&res.profiles[0]).unwrap();
        let (dim, rgba) = render_qr_rgba(&uri, 224).unwrap();
        let luma: Vec<u8> = rgba.as_chunks::<4>().0.iter().map(|p| p[0]).collect();
        assert_eq!(decode_qr_luma(dim, dim, &luma).as_deref(), Some(uri.as_str()));
    }
}
