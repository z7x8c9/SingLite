use crate::config::{
    AppConfig, DnsPreset, NodeConfig, Profile, ProfileKind, Protocol, ProxyMode, RoutingMode,
    Settings, TlsMode, Transport, TunAppMode, adguard_rules_path, data_dir, rulesets_dir,
    split_app_rules,
};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub fn build_runtime_config(
    app: &AppConfig,
    profile: &Profile,
    clash_port: u16,
    clash_secret: &str,
) -> Result<Value, String> {
    match &profile.kind {
        ProfileKind::RawJson(raw) => {
            let mut val: Value =
                serde_json::from_str(raw).map_err(|e| format!("Ошибка JSON профиля: {e}"))?;
            if let Some(obj) = val.as_object_mut()
                && !obj.contains_key("experimental")
            {
                obj.insert(
                    "experimental".to_string(),
                    json!({
                        "clash_api": {
                            "external_controller": format!("127.0.0.1:{clash_port}"),
                            "secret": clash_secret
                        }
                    }),
                );
            }
            Ok(val)
        }
        ProfileKind::Structured(node) => Ok(generate_structured_config(
            &app.settings,
            std::slice::from_ref(node.as_ref()),
            None,
            clash_port,
            clash_secret,
        )),
        ProfileKind::Group(nodes) => {
            if nodes.is_empty() {
                return Err("Пустая группа узлов".to_string());
            }
            let selected = app
                .selected_nodes
                .get(&profile.id)
                .copied()
                .filter(|&i| i < nodes.len());
            Ok(generate_structured_config(
                &app.settings,
                nodes,
                selected,
                clash_port,
                clash_secret,
            ))
        }
    }
}

fn generate_structured_config(
    settings: &Settings,
    nodes: &[NodeConfig],
    selected_node: Option<usize>,
    clash_port: u16,
    clash_secret: &str,
) -> Value {
    let listen = if settings.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen,
        "listen_port": settings.mixed_port
    })];

    if settings.proxy_mode == ProxyMode::Tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "SingLiteTUN",
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": false,
            "stack": "mixed"
        }));
    }

    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    if nodes.len() == 1 {
        if nodes[0].protocol == Protocol::Wireguard {
            endpoints.push(build_wireguard_endpoint(&nodes[0], "proxy"));
        } else {
            outbounds.push(build_proxy_outbound(&nodes[0], "proxy"));
        }
    } else {
        let mut node_tags = Vec::with_capacity(nodes.len());
        for (i, n) in nodes.iter().enumerate() {
            let tag = format!("n{i}");
            if n.protocol == Protocol::Wireguard {
                endpoints.push(build_wireguard_endpoint(n, &tag));
            } else {
                outbounds.push(build_proxy_outbound(n, &tag));
            }
            node_tags.push(tag);
        }
        let mut selector_outbounds = Vec::with_capacity(node_tags.len() + 1);
        selector_outbounds.push("auto".to_string());
        selector_outbounds.extend(node_tags.iter().cloned());
        let default_tag = selected_node
            .filter(|&i| i < nodes.len())
            .map(|i| format!("n{i}"))
            .unwrap_or_else(|| "auto".to_string());

        outbounds.insert(
            0,
            json!({
                "type": "urltest",
                "tag": "auto",
                "outbounds": node_tags,
                "url": "http://cp.cloudflare.com/generate_204",
                "interval": "3m",
                "tolerance": 80
            }),
        );
        outbounds.insert(
            0,
            json!({
                "type": "selector",
                "tag": "proxy",
                "outbounds": selector_outbounds,
                "default": default_tag
            }),
        );
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let local_dns = settings.local_dns.trim();
    let local_dns_server = if local_dns.is_empty()
        || local_dns.eq_ignore_ascii_case("local")
        || local_dns.eq_ignore_ascii_case("system")
    {
        json!({
            "tag": "local-dns",
            "type": "local"
        })
    } else {
        json!({
            "tag": "local-dns",
            "type": "udp",
            "server": local_dns
        })
    };

    let mut dns_servers = vec![local_dns_server];

    let remote_server = match settings.dns_preset {
        DnsPreset::Cloudflare => Some("1.1.1.1"),
        DnsPreset::Google => Some("8.8.8.8"),
        DnsPreset::Quad9 => Some("9.9.9.9"),
        DnsPreset::Local => None,
    };

    let has_remote_dns = if let Some(ip) = remote_server {
        dns_servers.push(json!({
            "tag": "remote-dns",
            "type": "https",
            "server": ip,
            "detour": "proxy"
        }));
        true
    } else {
        false
    };

    let mut dns_rules = Vec::new();
    let (direct_domains, direct_ips) = split_rules(&settings.direct_rules);
    let (proxy_domains, proxy_ips) = split_rules(&settings.proxy_rules);
    let (block_domains, block_ips) = split_rules(&settings.block_rules);

    let dns_final = if !has_remote_dns {
        "local-dns"
    } else if settings.routing_mode == RoutingMode::Whitelist {
        if !proxy_domains.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": proxy_domains,
                "server": "remote-dns"
            }));
        }
        "local-dns"
    } else {
        if settings.routing_mode == RoutingMode::SmartSplit && !direct_domains.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": direct_domains,
                "server": "local-dns"
            }));
        }
        "remote-dns"
    };

    let mut route_rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];

    if let Some(rule) = make_match_rule(&block_domains, &block_ips) {
        let mut obj = rule;
        obj.insert("action".to_string(), json!("reject"));
        route_rules.push(Value::Object(obj));
    }

    let mut rule_sets = Vec::new();
    let ag_path = adguard_rules_path();
    if settings.adguard_block && ag_path.is_file() {
        rule_sets.push(json!({
            "tag": "adguard-dns",
            "type": "local",
            "format": "source",
            "path": ag_path.to_string_lossy()
        }));
        route_rules.push(json!({
            "rule_set": "adguard-dns",
            "action": "reject"
        }));
    }

    // Preconfigured community .srs rule-sets cached under data/rulesets/
    for key in &settings.geosite_rules {
        for (tag, action) in preset_tags_for_key(key) {
            let path = ruleset_path(tag);
            if !path.is_file() {
                continue;
            }
            rule_sets.push(json!({
                "tag": tag,
                "type": "local",
                "format": "binary",
                "path": path.to_string_lossy()
            }));
            if *action == "reject" {
                route_rules.push(json!({
                    "rule_set": tag,
                    "action": "reject"
                }));
            } else {
                route_rules.push(json!({
                    "rule_set": tag,
                    "outbound": action
                }));
            }
        }
    }

    let is_tun = settings.proxy_mode == ProxyMode::Tun;
    let tun_whitelist = is_tun && settings.tun_app_mode == TunAppMode::Whitelist;
    if is_tun {
        match settings.tun_app_mode {
            TunAppMode::All => {}
            TunAppMode::Blacklist => {
                let (names, paths) = split_app_rules(&settings.direct_apps);
                if let Some(mut obj) = make_process_rule(&names, &paths) {
                    obj.insert("outbound".to_string(), json!("direct"));
                    route_rules.push(Value::Object(obj));
                }
            }
            TunAppMode::Whitelist => {
                let (names, paths) = split_app_rules(&settings.proxy_apps);
                if let Some(mut obj) = make_process_rule(&names, &paths) {
                    obj.insert("outbound".to_string(), json!("proxy"));
                    route_rules.push(Value::Object(obj));
                }
            }
        }
    }

    if !tun_whitelist {
        match settings.routing_mode {
            RoutingMode::SmartSplit => {
                if let Some(mut obj) = make_match_rule(&proxy_domains, &proxy_ips) {
                    obj.insert("outbound".to_string(), json!("proxy"));
                    route_rules.push(Value::Object(obj));
                }
                if let Some(mut obj) = make_match_rule(&direct_domains, &direct_ips) {
                    obj.insert("outbound".to_string(), json!("direct"));
                    route_rules.push(Value::Object(obj));
                }
            }
            RoutingMode::Global => {}
            RoutingMode::Whitelist => {
                if let Some(mut obj) = make_match_rule(&proxy_domains, &proxy_ips) {
                    obj.insert("outbound".to_string(), json!("proxy"));
                    route_rules.push(Value::Object(obj));
                }
            }
        }
    }

    let route_final = if tun_whitelist || settings.routing_mode == RoutingMode::Whitelist {
        "direct"
    } else {
        "proxy"
    };

    let mut route_obj = json!({
        "rules": route_rules,
        "final": route_final,
        "auto_detect_interface": true,
        "default_domain_resolver": "local-dns"
    });
    if !rule_sets.is_empty()
        && let Some(m) = route_obj.as_object_mut()
    {
        m.insert("rule_set".to_string(), Value::Array(rule_sets));
    }

    let mut root = json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "strategy": "ipv4_only",
            "final": dns_final
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_obj,
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}"),
                "secret": clash_secret
            }
        }
    });
    if !endpoints.is_empty()
        && let Some(m) = root.as_object_mut()
    {
        m.insert("endpoints".to_string(), Value::Array(endpoints));
    }
    root
}

fn split_rules(items: &[String]) -> (Vec<String>, Vec<String>) {
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    for raw in items {
        let item = raw.trim();
        if item.is_empty() || item.starts_with('#') {
            continue;
        }
        if item.contains('/') || item.parse::<std::net::IpAddr>().is_ok() {
            ips.push(item.to_string());
        } else {
            domains.push(item.trim_start_matches('.').to_string());
        }
    }
    (domains, ips)
}

fn make_match_rule(domains: &[String], ips: &[String]) -> Option<Map<String, Value>> {
    if domains.is_empty() && ips.is_empty() {
        return None;
    }
    let mut obj = Map::new();
    if !domains.is_empty() {
        obj.insert("domain_suffix".to_string(), json!(domains));
    }
    if !ips.is_empty() {
        obj.insert("ip_cidr".to_string(), json!(ips));
    }
    Some(obj)
}

fn make_process_rule(names: &[String], paths: &[String]) -> Option<Map<String, Value>> {
    if names.is_empty() && paths.is_empty() {
        return None;
    }
    let mut obj = Map::new();
    if !names.is_empty() {
        obj.insert("process_name".to_string(), json!(names));
    }
    if !paths.is_empty() {
        obj.insert("process_path".to_string(), json!(paths));
    }
    Some(obj)
}

fn build_proxy_outbound(node: &NodeConfig, tag: &str) -> Value {
    let mut map = Map::new();
    map.insert("tag".to_string(), json!(tag));
    map.insert("server".to_string(), json!(node.server));
    map.insert("server_port".to_string(), json!(node.port));

    match node.protocol {
        Protocol::Vless => {
            map.insert("type".to_string(), json!("vless"));
            map.insert("uuid".to_string(), json!(node.uuid));
            if !node.flow.is_empty() {
                map.insert("flow".to_string(), json!(node.flow));
            }
        }
        Protocol::Vmess => {
            map.insert("type".to_string(), json!("vmess"));
            map.insert("uuid".to_string(), json!(node.uuid));
            map.insert("security".to_string(), json!("auto"));
        }
        Protocol::Trojan => {
            map.insert("type".to_string(), json!("trojan"));
            map.insert("password".to_string(), json!(node.password));
        }
        Protocol::Shadowsocks => {
            map.insert("type".to_string(), json!("shadowsocks"));
            map.insert("method".to_string(), json!(node.method));
            map.insert("password".to_string(), json!(node.password));
        }
        Protocol::Hysteria2 => {
            map.insert("type".to_string(), json!("hysteria2"));
            map.insert("password".to_string(), json!(node.password));
            if let Some(up) = node.up_mbps {
                map.insert("up_mbps".to_string(), json!(up));
            }
            if let Some(down) = node.down_mbps {
                map.insert("down_mbps".to_string(), json!(down));
            }
            if !node.obfs.is_empty() {
                map.insert(
                    "obfs".to_string(),
                    json!({
                        "type": node.obfs,
                        "password": node.obfs_password
                    }),
                );
            }
        }
        Protocol::Tuic => {
            map.insert("type".to_string(), json!("tuic"));
            map.insert("uuid".to_string(), json!(node.uuid));
            if !node.password.is_empty() {
                map.insert("password".to_string(), json!(node.password));
            }
            if !node.congestion_control.is_empty() {
                map.insert("congestion_control".to_string(), json!(node.congestion_control));
            }
        }
        Protocol::Socks => {
            map.insert("type".to_string(), json!("socks"));
            map.insert("version".to_string(), json!("5"));
            if !node.uuid.is_empty() {
                map.insert("username".to_string(), json!(node.uuid));
            }
            if !node.password.is_empty() {
                map.insert("password".to_string(), json!(node.password));
            }
        }
        Protocol::Wireguard => {
            // WireGuard is emitted in top-level `endpoints` on sing-box 1.11+.
            map.insert("type".to_string(), json!("direct"));
        }
    }

    if let Some(tls) = build_tls_object(node) {
        map.insert("tls".to_string(), tls);
    }

    if let Some(transport) = build_transport_object(node) {
        map.insert("transport".to_string(), transport);
    }

    Value::Object(map)
}

fn build_tls_object(node: &NodeConfig) -> Option<Value> {
    if node.tls == TlsMode::None {
        return None;
    }
    let mut tls = Map::new();
    tls.insert("enabled".to_string(), json!(true));
    if !node.sni.is_empty() {
        tls.insert("server_name".to_string(), json!(node.sni));
    }
    if node.insecure {
        tls.insert("insecure".to_string(), json!(true));
    }
    if !node.alpn.is_empty() {
        tls.insert("alpn".to_string(), json!(node.alpn));
    }
    if !node.fingerprint.is_empty() && !matches!(node.protocol, Protocol::Hysteria2 | Protocol::Tuic)
    {
        tls.insert(
            "utls".to_string(),
            json!({
                "enabled": true,
                "fingerprint": node.fingerprint
            }),
        );
    }
    if node.tls == TlsMode::Reality {
        tls.insert(
            "reality".to_string(),
            json!({
                "enabled": true,
                "public_key": node.reality_public_key,
                "short_id": node.reality_short_id
            }),
        );
    }
    Some(Value::Object(tls))
}

fn build_transport_object(node: &NodeConfig) -> Option<Value> {
    match node.transport {
        Transport::Tcp => None,
        Transport::Ws => {
            let mut tr = Map::new();
            tr.insert("type".to_string(), json!("ws"));
            if !node.path.is_empty() {
                tr.insert("path".to_string(), json!(node.path));
            }
            let mut hdrs = Map::new();
            if !node.host.is_empty() {
                hdrs.insert("Host".to_string(), json!(node.host));
            }
            for (k, v) in &node.headers {
                if !k.is_empty() {
                    hdrs.insert(k.clone(), json!(v));
                }
            }
            if !hdrs.is_empty() {
                tr.insert("headers".to_string(), Value::Object(hdrs));
            }
            Some(Value::Object(tr))
        }
        Transport::HttpUpgrade => {
            let mut tr = Map::new();
            tr.insert("type".to_string(), json!("httpupgrade"));
            if !node.path.is_empty() {
                tr.insert("path".to_string(), json!(node.path));
            }
            if !node.host.is_empty() {
                tr.insert("host".to_string(), json!(node.host));
            }
            Some(Value::Object(tr))
        }
        Transport::Grpc => {
            let mut tr = Map::new();
            tr.insert("type".to_string(), json!("grpc"));
            if !node.path.is_empty() {
                tr.insert("service_name".to_string(), json!(node.path));
            }
            Some(Value::Object(tr))
        }
    }
}

pub fn find_core_binary() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("sing-box.exe"));
        candidates.push(dir.join("bin").join("sing-box.exe"));
    }
    candidates.push(data_dir().join("bin").join("sing-box.exe"));

    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }

    if let Ok(path_env) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_env) {
            let candidate = p.join("sing-box.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn core_version(bin: &Path) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.arg("version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .next()
        .map(|l| l.trim().replace("sing-box version ", ""))
}

pub fn install_latest_core() -> Result<(PathBuf, String), String> {
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(60)))
            .build(),
    );

    let release_json: String = agent
        .get("https://api.github.com/repos/SagerNet/sing-box/releases/latest")
        .header("User-Agent", "SingLite/0.1")
        .call()
        .map_err(|e| format!("Не удалось запросить GitHub API: {e}"))?
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("Ошибка чтения ответа GitHub: {e}"))?;

    let v: Value = serde_json::from_str(&release_json)
        .map_err(|e| format!("Ошибка разбора ответа GitHub: {e}"))?;

    let download_url = v
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|asset| {
                let name = asset.get("name")?.as_str()?;
                if name.ends_with("-windows-amd64.zip") && !name.contains("legacy") {
                    asset.get("browser_download_url")?.as_str().map(str::to_string)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| "Подходящий архив sing-box для windows-amd64 не найден".to_string())?;

    let zip_bytes = agent
        .get(&download_url)
        .header("User-Agent", "SingLite/0.1")
        .call()
        .map_err(|e| format!("Ошибка загрузки sing-box: {e}"))?
        .body_mut()
        .with_config()
        .limit(80 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| format!("Ошибка чтения архива sing-box: {e}"))?;

    let cursor = std::io::Cursor::new(zip_bytes);
    let mut archive =
        zip::ZipArchive::new(cursor).map_err(|e| format!("Не удалось открыть zip: {e}"))?;

    let bin_dir = data_dir().join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| format!("Не удалось создать папку bin: {e}"))?;
    let target = bin_dir.join("sing-box.exe");

    let mut found = false;
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("Ошибка чтения zip-записи: {e}"))?;
        if file
            .name()
            .map(|n| n.ends_with("sing-box.exe"))
            .unwrap_or(false)
        {
            let mut buf = Vec::with_capacity(file.size() as usize);
            file.read_to_end(&mut buf)
                .map_err(|e| format!("Ошибка распаковки sing-box.exe: {e}"))?;
            let tmp = bin_dir.join("sing-box.exe.tmp");
            fs::write(&tmp, &buf).map_err(|e| format!("Ошибка записи sing-box.exe: {e}"))?;
            fs::rename(&tmp, &target).map_err(|e| format!("Ошибка установки sing-box.exe: {e}"))?;
            found = true;
            break;
        }
    }

    if !found {
        return Err("В архиве не найден sing-box.exe".to_string());
    }

    let ver = core_version(&target).unwrap_or_else(|| "installed".to_string());
    Ok((target, ver))
}

pub fn pick_free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(19090)
}

pub fn tcp_ping(profile: &Profile) -> Option<u32> {
    let (host, port) = match &profile.kind {
        ProfileKind::Structured(n) => (n.server.as_str(), n.port),
        ProfileKind::Group(nodes) => {
            return nodes.iter().take(3).filter_map(|n| ping_addr(&n.server, n.port)).min();
        }
        ProfileKind::RawJson(raw) => {
            let v: Value = serde_json::from_str(raw).ok()?;
            let arr = v.get("outbounds")?.as_array()?;
            let node = arr.iter().find(|o| {
                let t = o.get("type").and_then(|x| x.as_str()).unwrap_or("");
                !matches!(t, "direct" | "block" | "dns" | "selector" | "urltest")
            })?;
            let h = node.get("server")?.as_str()?.to_string();
            let p = node.get("server_port")?.as_u64()? as u16;
            return ping_addr(&h, p);
        }
    };
    ping_addr(host, port)
}

pub fn tcp_ping_nodes(nodes: &[NodeConfig]) -> Vec<Option<u32>> {
    std::thread::scope(|s| {
        let handles: Vec<_> = nodes
            .iter()
            .map(|n| s.spawn(move || ping_addr(&n.server, n.port)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or(None)).collect()
    })
}

pub fn parse_adguard_filter_domains(raw: &str) -> Vec<String> {
    raw.lines()
        .filter_map(|line| {
            let s = line.trim();
            let rest = s.strip_prefix("||")?.strip_suffix('^')?;
            if rest.is_empty()
                || !rest.contains('.')
                || !rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return None;
            }
            Some(rest.to_ascii_lowercase())
        })
        .collect()
}

pub fn count_cached_adguard_domains() -> usize {
    let Ok(raw) = fs::read_to_string(adguard_rules_path()) else {
        return 0;
    };
    serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|v| v["rules"][0]["domain_suffix"].as_array().map(|a| a.len()))
        .unwrap_or(0)
}

pub fn sync_adguard_blocklist() -> Result<usize, String> {
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(25)))
            .build(),
    );
    let body = agent
        .get("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt")
        .header("User-Agent", "SingLite")
        .call()
        .map_err(|e| format!("Ошибка загрузки AdGuard DNS: {e}"))?
        .body_mut()
        .with_config()
        .limit(24 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| format!("Ошибка чтения AdGuard DNS: {e}"))?;

    let domains = parse_adguard_filter_domains(&body);
    if domains.is_empty() {
        return Err("Список доменов AdGuard DNS пуст".to_string());
    }
    let count = domains.len();
    let rs = json!({
        "version": 2,
        "rules": [{ "domain_suffix": domains }]
    });
    let serialized = serde_json::to_string(&rs).map_err(|e| format!("JSON error: {e}"))?;
    let path = adguard_rules_path();
    let _ = fs::create_dir_all(data_dir());
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serialized).map_err(|e| format!("Ошибка записи adguard_rules: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("Ошибка сохранения adguard_rules: {e}"))?;
    Ok(count)
}

fn build_wireguard_endpoint(node: &NodeConfig, tag: &str) -> Value {
    let addrs = if node.local_address.is_empty() {
        vec!["10.0.0.2/32".to_string()]
    } else {
        node.local_address.clone()
    };
    let mut peer = json!({
        "address": node.server,
        "port": node.port,
        "public_key": node.peer_public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"]
    });
    if let Some(p) = peer.as_object_mut() {
        if !node.preshared_key.is_empty() {
            p.insert("pre_shared_key".to_string(), json!(node.preshared_key));
        }
        if !node.reserved.is_empty() {
            p.insert("reserved".to_string(), json!(node.reserved));
        }
    }
    let mut ep = json!({
        "type": "wireguard",
        "tag": tag,
        "system": false,
        "address": addrs,
        "private_key": node.password,
        "peers": [peer]
    });
    if let Some(mtu) = node.mtu
        && let Some(m) = ep.as_object_mut()
    {
        m.insert("mtu".to_string(), json!(mtu));
    }
    ep
}

pub fn preset_tags_for_key(key: &str) -> &'static [(&'static str, &'static str)] {
    match key {
        "ru" => &[
            ("geosite-category-ru", "direct"),
            ("geoip-ru", "direct"),
        ],
        "ads" => &[("geosite-category-ads-all", "reject")],
        "youtube" => &[("geosite-youtube", "proxy")],
        "discord" => &[("geosite-discord", "proxy")],
        "openai" => &[("geosite-openai", "proxy")],
        _ => &[],
    }
}

pub fn ruleset_path(tag: &str) -> PathBuf {
    rulesets_dir().join(format!("{tag}.srs"))
}

fn ruleset_download_url(tag: &str) -> String {
    if tag.starts_with("geoip-") {
        format!("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs")
    } else {
        format!("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs")
    }
}

pub fn sync_selected_rulesets(keys: &[String]) -> Result<usize, String> {
    let dir = rulesets_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку rulesets: {e}"))?;
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .build(),
    );
    let mut downloaded = 0usize;
    for key in keys {
        for (tag, _) in preset_tags_for_key(key) {
            let dest = ruleset_path(tag);
            let url = ruleset_download_url(tag);
            let bytes = agent
                .get(&url)
                .header("User-Agent", "SingLite")
                .call()
                .map_err(|e| format!("Ошибка загрузки {tag}: {e}"))?
                .body_mut()
                .with_config()
                .limit(20 * 1024 * 1024)
                .read_to_vec()
                .map_err(|e| format!("Ошибка чтения {tag}: {e}"))?;
            let tmp = dest.with_extension("srs.tmp");
            fs::write(&tmp, &bytes).map_err(|e| format!("Ошибка записи {tag}: {e}"))?;
            fs::rename(&tmp, &dest).map_err(|e| format!("Ошибка сохранения {tag}: {e}"))?;
            downloaded += 1;
        }
    }
    Ok(downloaded)
}

pub fn query_clash_connections(clash_port: u16, clash_secret: &str) -> Result<Value, String> {
    let url = format!("http://127.0.0.1:{clash_port}/connections");
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(2)))
            .build(),
    );
    let body = agent
        .get(&url)
        .header("Authorization", &format!("Bearer {clash_secret}"))
        .call()
        .map_err(|e| format!("Clash API error: {e}"))?
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("Clash read error: {e}"))?;
    let v: Value = serde_json::from_str(&body).map_err(|e| format!("Clash JSON error: {e}"))?;
    let items: Vec<Value> = v
        .get("connections")
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter()
                .rev()
                .take(40)
                .map(|conn| {
                    let md = &conn["metadata"];
                    let host = md["host"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .or_else(|| md["destinationIP"].as_str())
                        .unwrap_or("?");
                    let port = md["destinationPort"].as_str().unwrap_or("");
                    let proc_path = md["processPath"].as_str().unwrap_or("");
                    let proc_name = Path::new(proc_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("-");
                    let chains: Vec<&str> = conn["chains"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                        .unwrap_or_default();
                    json!({
                        "process": proc_name,
                        "host": if port.is_empty() { host.to_string() } else { format!("{host}:{port}") },
                        "chain": chains.last().copied().unwrap_or("direct"),
                        "upload": conn["upload"].as_u64().unwrap_or(0),
                        "download": conn["download"].as_u64().unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({ "connections": items }))
}

pub fn run_network_diagnostics(
    active_profile: Option<&Profile>,
    is_admin: bool,
    core_path: Option<&Path>,
    core_ver: Option<&str>,
) -> Value {
    let mut checks = Vec::new();
    checks.push(json!({
        "name": "Ядро sing-box",
        "ok": core_path.is_some(),
        "detail": core_ver.unwrap_or("не найдено")
    }));
    checks.push(json!({
        "name": "Права TUN",
        "ok": is_admin,
        "detail": if is_admin { "Администратор (TUN доступен)" } else { "Обычный пользователь (доступен System Proxy)" }
    }));
    let dns_ok = ("google.com", 443u16).to_socket_addrs().is_ok_and(|mut it| it.next().is_some());
    checks.push(json!({
        "name": "Системный DNS",
        "ok": dns_ok,
        "detail": if dns_ok { "google.com резолвится" } else { "Ошибка разрешения имён" }
    }));
    if let Some(p) = active_profile {
        let ms = tcp_ping(p);
        checks.push(json!({
            "name": format!("Профиль: {}", p.name),
            "ok": ms.is_some(),
            "detail": match ms {
                Some(v) => format!("TCP OK · {v} ms"),
                None => "Таймаут TCP подключения".to_string(),
            }
        }));
    }
    json!({ "checks": checks })
}

fn ping_addr(host: &str, port: u16) -> Option<u32> {
    let addr = (host, port).to_socket_addrs().ok()?.next()?;
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(2500)).ok()?;
    Some(start.elapsed().as_millis().max(1) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_share_link;

    #[test]
    fn generates_singbox_1_14_compatible_config() {
        let mut app = AppConfig::default();
        app.settings.proxy_mode = ProxyMode::Tun;
        app.settings.routing_mode = RoutingMode::SmartSplit;
        app.settings.direct_rules = vec!["ru".to_string(), "192.168.0.0/16".to_string()];
        app.settings.block_rules = vec!["ads.example.com".to_string()];

        let prof = parse_share_link(
            "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?security=reality&sni=google.com&pbk=abc&sid=01#Test",
            None,
        )
        .unwrap();

        let cfg = build_runtime_config(&app, &prof, 19090, "sec").unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][1]["type"], "tun");
        assert_eq!(cfg["route"]["final"], "proxy");
        assert_eq!(cfg["route"]["default_domain_resolver"], "local-dns");
        assert_eq!(cfg["dns"]["servers"][0]["type"], "local");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "https");
        assert_eq!(cfg["dns"]["rules"][0]["domain_suffix"], json!(["ru"]));
    }

    #[test]
    fn generates_group_urltest_and_ws_headers() {
        let app = AppConfig::default();
        let mut headers = std::collections::HashMap::new();
        headers.insert("X-Whitelist-Header".to_string(), "val1".to_string());
        let n1 = NodeConfig {
            protocol: Protocol::Vless,
            server: "1.2.3.4".to_string(),
            port: 443,
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            transport: Transport::Ws,
            host: "example.com".to_string(),
            path: "/ws".to_string(),
            headers,
            ..Default::default()
        };

        let n2 = NodeConfig {
            protocol: Protocol::Hysteria2,
            server: "hy.example.com".to_string(),
            port: 443,
            password: "pw".to_string(),
            ..Default::default()
        };

        let prof = Profile {
            id: "g1".to_string(),
            name: "Group".to_string(),
            subscription_id: None,
            raw_link: None,
            kind: ProfileKind::Group(vec![n1, n2]),
        };

        let cfg = build_runtime_config(&app, &prof, 19090, "sec").unwrap();
        assert_eq!(cfg["outbounds"][0]["type"], "selector");
        assert_eq!(cfg["outbounds"][0]["tag"], "proxy");
        assert_eq!(cfg["outbounds"][0]["default"], "auto");
        assert_eq!(cfg["outbounds"][0]["outbounds"], json!(["auto", "n0", "n1"]));
        assert_eq!(cfg["outbounds"][1]["type"], "urltest");
        assert_eq!(cfg["outbounds"][1]["tag"], "auto");
        assert_eq!(
            cfg["outbounds"][2]["transport"]["headers"]["X-Whitelist-Header"],
            "val1"
        );
        assert_eq!(cfg["outbounds"][3]["type"], "hysteria2");
        assert!(cfg["outbounds"][3]["tls"]["utls"].is_null());
    }

    #[test]
    fn generates_process_split_tunnel_rules() {
        let mut app = AppConfig::default();
        app.settings.proxy_mode = ProxyMode::Tun;
        app.settings.tun_app_mode = TunAppMode::Blacklist;
        app.settings.direct_apps = vec!["cs2.exe".to_string(), r"C:\Games\dota2.exe".to_string()];
        app.settings.proxy_apps = vec!["discord.exe".to_string()];
        let prof = parse_share_link(
            "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443#Test",
            None,
        )
        .unwrap();
        let cfg = build_runtime_config(&app, &prof, 19090, "sec").unwrap();
        assert_eq!(cfg["inbounds"][1]["stack"], "mixed");
        assert_eq!(cfg["inbounds"][1]["strict_route"], false);
        assert_eq!(cfg["route"]["final"], "proxy");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["process_name"] == json!(["cs2.exe"])
            && r["process_path"] == json!([r"C:\Games\dota2.exe"])
            && r["outbound"] == "direct"));

        app.settings.tun_app_mode = TunAppMode::Whitelist;
        let cfg_wl = build_runtime_config(&app, &prof, 19090, "sec").unwrap();
        assert_eq!(cfg_wl["route"]["final"], "direct");
        let rules_wl = cfg_wl["route"]["rules"].as_array().unwrap();
        assert!(rules_wl.iter().any(|r| r["process_name"] == json!(["discord.exe"]) && r["outbound"] == "proxy"));
    }

    #[test]
    fn parses_adguard_dns_filter_rules() {
        let raw = "! Title: AdGuard\n||doubleclick.net^\n||bad.example.com^$important\n||tracker-1.io^\n127.0.0.1 localhost\n";
        let domains = parse_adguard_filter_domains(raw);
        assert_eq!(domains, vec!["doubleclick.net", "tracker-1.io"]);
    }

    #[test]
    fn generates_wireguard_endpoint_and_ruleset_entries() {
        let mut app = AppConfig::default();
        app.settings.geosite_rules = vec!["ads".into(), "ru".into()];
        let prof = crate::parser::parse_wireguard_conf(
            "[Interface]\nPrivateKey = priv=\nAddress = 10.0.0.2/32\nMTU = 1400\n[Peer]\nPublicKey = pub=\nEndpoint = wg.example.com:51820",
            None,
            Some("WGTest"),
        )
        .unwrap();
        let cfg = build_runtime_config(&app, &prof, 19090, "sec").unwrap();
        assert_eq!(cfg["endpoints"][0]["type"], "wireguard");
        assert_eq!(cfg["endpoints"][0]["tag"], "proxy");
        assert_eq!(cfg["endpoints"][0]["mtu"], 1400);
        assert_eq!(preset_tags_for_key("ru").len(), 2);
    }
}
