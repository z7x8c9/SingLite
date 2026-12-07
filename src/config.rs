use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    SystemProxy,
    Tun,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    SmartSplit,
    Global,
    Whitelist,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsPreset {
    Cloudflare,
    Google,
    Quad9,
    Local,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunAppMode {
    All,
    Blacklist,
    Whitelist,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub proxy_mode: ProxyMode,
    pub routing_mode: RoutingMode,
    pub tun_app_mode: TunAppMode,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub dns_preset: DnsPreset,
    pub local_dns: String,
    pub direct_rules: Vec<String>,
    pub proxy_rules: Vec<String>,
    pub block_rules: Vec<String>,
    pub direct_apps: Vec<String>,
    pub proxy_apps: Vec<String>,
    pub adguard_block: bool,
    pub autostart: bool,
    pub auto_connect: bool,
    pub start_minimized: bool,
    pub theme: String,
    pub sort_mode: String,
    pub lang: String,
    pub hotkey: String,
    pub ui_style: String,
    pub geosite_rules: Vec<String>,
    pub kill_switch: bool,
    pub sub_auto_update_hours: u32,
    pub uri_handler: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            proxy_mode: ProxyMode::SystemProxy,
            routing_mode: RoutingMode::SmartSplit,
            tun_app_mode: TunAppMode::All,
            mixed_port: 2080,
            allow_lan: false,
            dns_preset: DnsPreset::Cloudflare,
            local_dns: "local".to_string(),
            direct_rules: vec!["localhost".to_string(), "ru".to_string()],
            proxy_rules: Vec::new(),
            block_rules: Vec::new(),
            direct_apps: Vec::new(),
            proxy_apps: Vec::new(),
            adguard_block: true,
            autostart: false,
            auto_connect: false,
            start_minimized: false,
            theme: "light".to_string(),
            sort_mode: "default".to_string(),
            lang: "ru".to_string(),
            hotkey: "Ctrl+Alt+V".to_string(),
            ui_style: "ios".to_string(),
            geosite_rules: Vec::new(),
            kill_switch: false,
            sub_auto_update_hours: 12,
            uri_handler: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    Socks,
    Wireguard,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Ws,
    Grpc,
    HttpUpgrade,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    None,
    Tls,
    Reality,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    pub method: String,
    pub flow: String,
    pub transport: Transport,
    pub path: String,
    pub host: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    pub tls: TlsMode,
    pub sni: String,
    pub alpn: Vec<String>,
    pub fingerprint: String,
    pub insecure: bool,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub obfs: String,
    pub obfs_password: String,
    pub congestion_control: String,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub local_address: Vec<String>,
    pub mtu: Option<u32>,
    pub reserved: Vec<u8>,
    pub peer_public_key: String,
    pub preshared_key: String,
    pub amnezia_jc: Option<u16>,
    pub amnezia_jmin: Option<u16>,
    pub amnezia_jmax: Option<u16>,
    pub amnezia_s1: Option<u16>,
    pub amnezia_s2: Option<u16>,
    pub amnezia_h1: Option<u32>,
    pub amnezia_h2: Option<u32>,
    pub amnezia_h3: Option<u32>,
    pub amnezia_h4: Option<u32>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            protocol: Protocol::Vless,
            server: String::new(),
            port: 443,
            uuid: String::new(),
            password: String::new(),
            method: String::new(),
            flow: String::new(),
            transport: Transport::Tcp,
            path: String::new(),
            host: String::new(),
            headers: HashMap::new(),
            tls: TlsMode::Tls,
            sni: String::new(),
            alpn: Vec::new(),
            fingerprint: "chrome".to_string(),
            insecure: false,
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            obfs: String::new(),
            obfs_password: String::new(),
            congestion_control: "bbr".to_string(),
            up_mbps: None,
            down_mbps: None,
            local_address: Vec::new(),
            mtu: None,
            reserved: Vec::new(),
            peer_public_key: String::new(),
            preshared_key: String::new(),
            amnezia_jc: None,
            amnezia_jmin: None,
            amnezia_jmax: None,
            amnezia_s1: None,
            amnezia_s2: None,
            amnezia_h1: None,
            amnezia_h2: None,
            amnezia_h3: None,
            amnezia_h4: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ProfileKind {
    Structured(Box<NodeConfig>),
    Group(Vec<NodeConfig>),
    RawJson(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub raw_link: Option<String>,
    pub kind: ProfileKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub upload_bytes: Option<u64>,
    #[serde(default)]
    pub download_bytes: Option<u64>,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub expire_ts: Option<u64>,
    #[serde(default)]
    pub update_interval_hours: Option<u32>,
    #[serde(default)]
    pub web_page_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppConfig {
    pub active_profile_id: Option<String>,
    pub profiles: Vec<Profile>,
    pub subscriptions: Vec<Subscription>,
    pub selected_nodes: HashMap<String, usize>,
    pub settings: Settings,
}

pub fn app_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        return dir.to_path_buf();
    }
    PathBuf::from(".")
}

/// Stores SingLite settings, profiles, runtime JSON, and core binary inside the application folder (`<exe_dir>/data`).
pub fn data_dir() -> PathBuf {
    app_dir().join("data")
}

pub fn migrate_legacy_data_if_needed() {
    let dst = data_dir();
    if dst.join("config.json").exists() {
        return;
    }
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return;
    };
    let legacy = PathBuf::from(local).join("SingLite");
    if legacy == dst || !legacy.join("config.json").exists() {
        return;
    }
    let _ = fs::create_dir_all(&dst);
    let _ = fs::copy(legacy.join("config.json"), dst.join("config.json"));
    let legacy_bin = legacy.join("bin").join("sing-box.exe");
    let dst_bin = dst.join("bin").join("sing-box.exe");
    if legacy_bin.is_file() && !dst_bin.exists() {
        let _ = fs::create_dir_all(dst.join("bin"));
        let _ = fs::copy(legacy_bin, dst_bin);
    }
    let legacy_emoji = legacy.join("emoji_cache");
    if legacy_emoji.is_dir() && let Ok(entries) = fs::read_dir(legacy_emoji) {
        let dst_emoji = dst.join("emoji_cache");
        let _ = fs::create_dir_all(&dst_emoji);
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_file()) {
                let _ = fs::copy(entry.path(), dst_emoji.join(entry.file_name()));
            }
        }
    }
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.json")
}

pub fn runtime_core_config_path() -> PathBuf {
    data_dir().join("runtime_singbox.json")
}

pub fn daemon_info_path() -> PathBuf {
    data_dir().join("daemon.json")
}

pub fn adguard_rules_path() -> PathBuf {
    data_dir().join("adguard_rules.json")
}

pub fn rulesets_dir() -> PathBuf {
    data_dir().join("rulesets")
}

pub fn themes_dir() -> PathBuf {
    data_dir().join("themes")
}

pub fn crash_log_path() -> PathBuf {
    data_dir().join("crash.log")
}

pub fn new_id(prefix: &str) -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{prefix}_{ts:x}_{seq}")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn has_active_rules(rules: &[String]) -> bool {
    rules.iter().any(|s| {
        let t = s.trim();
        !t.is_empty() && !t.starts_with('#')
    })
}

/// Splits raw process rules into `(process_name, process_path)` for sing-box route rules.
pub fn split_app_rules(items: &[String]) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut paths = Vec::new();
    for raw in items {
        let item = raw.trim().trim_matches('"');
        if item.is_empty() || item.starts_with('#') {
            continue;
        }
        if item.contains('\\') || item.contains('/') {
            paths.push(item.to_string());
        } else {
            names.push(item.to_string());
        }
    }
    (names, paths)
}

/// Parses a human shortcut like `"Ctrl+Alt+V"` or `"F9"` into Win32 `(modifiers, vk)`.
pub fn parse_hotkey(spec: &str) -> Option<(u32, u32)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut mods: u32 = 0;
    let mut vk: Option<u32> = None;
    for part in trimmed.split('+').map(str::trim).filter(|p| !p.is_empty()) {
        let upper = part.to_ascii_uppercase();
        match upper.as_str() {
            "CTRL" | "CONTROL" => mods |= 0x0002, // MOD_CONTROL
            "ALT" => mods |= 0x0001,              // MOD_ALT
            "SHIFT" => mods |= 0x0004,            // MOD_SHIFT
            "WIN" | "SUPER" => mods |= 0x0008,    // MOD_WIN
            k if k.len() == 1 && k.as_bytes()[0].is_ascii_alphanumeric() => {
                vk = Some(k.as_bytes()[0] as u32);
            }
            k if k.starts_with('F') => {
                if let Ok(n) = k[1..].parse::<u32>()
                    && (1..=12).contains(&n)
                {
                    vk = Some(0x70 + (n - 1));
                }
            }
            _ => return None,
        }
    }
    vk.map(|v| (mods, v))
}

impl AppConfig {
    pub fn load() -> Self {
        let path = config_path();
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&raw)
        {
            let mut migrated = false;
            if cfg.settings.local_dns == "1.1.1.1" {
                cfg.settings.local_dns = "local".to_string();
                migrated = true;
            }
            // Empty Whitelist routes 100% direct and silently breaks VPN IP switching
            if cfg.settings.routing_mode == RoutingMode::Whitelist
                && !has_active_rules(&cfg.settings.proxy_rules)
            {
                cfg.settings.routing_mode = RoutingMode::SmartSplit;
                migrated = true;
            }
            if migrated {
                let _ = cfg.save();
            }
            return cfg;
        }
        Self::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let dir = data_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("Failed to create data dir: {e}"))?;
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize config: {e}"))?;
        let path = config_path();
        let tmp = dir.join("config.json.tmp");
        fs::write(&tmp, data).map_err(|e| format!("Failed to write temp config: {e}"))?;
        fs::rename(&tmp, &path).map_err(|e| format!("Failed to save config: {e}"))?;
        Ok(())
    }

    pub fn active_profile(&self) -> Option<&Profile> {
        let id = self.active_profile_id.as_deref()?;
        self.profiles.iter().find(|p| p.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::{has_active_rules, parse_hotkey, split_app_rules};

    #[test]
    fn detects_active_routing_rules() {
        assert!(!has_active_rules(&[]));
        assert!(!has_active_rules(&["  ".into(), "# comment".into()]));
        assert!(has_active_rules(&["# ignore".into(), "ipify.org".into()]));
    }

    #[test]
    fn parses_app_rules_and_hotkeys() {
        let (names, paths) = split_app_rules(&[
            "discord.exe".into(),
            r"C:\Games\cs2.exe".into(),
            "# comment".into(),
        ]);
        assert_eq!(names, vec!["discord.exe"]);
        assert_eq!(paths, vec![r"C:\Games\cs2.exe"]);

        assert_eq!(parse_hotkey("Ctrl+Alt+V"), Some((0x0002 | 0x0001, b'V' as u32)));
        assert_eq!(parse_hotkey("F9"), Some((0, 0x78)));
        assert_eq!(parse_hotkey(""), None);
    }
}
