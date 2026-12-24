use crate::config::{
    AppConfig, DnsPreset, NodeConfig, Profile, ProfileKind, Protocol, ProxyMode, RoutingMode,
    Settings, Subscription, TlsMode, Transport, TunAppMode, data_dir, parse_hotkey, themes_dir,
};
use crate::custom_ui::{ensure_starter_theme, list_custom_themes, run_custom_ui_window};
use crate::icon::{
    PadlockVariant, render_padlock_body_rgba, render_padlock_rgba, render_padlock_shackle_rgba,
};
use crate::parser::{export_profile_uri, render_qr_rgba};
use crate::win::{
    apply_padlock_window_icon_variant, apply_window_rounding, capture_screen_qr,
    copy_to_clipboard, minimize_window, open_config_file_dialog, open_exe_file_dialog,
    open_folder_in_explorer, read_clipboard_text_or_qr, toggle_window_maximize,
};
use serde::Deserialize;
use serde_json::{Value, json};
use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, Timer, TimerMode,
    VecModel,
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

slint::include_modules!();

#[derive(Debug, Clone, Deserialize, Default)]
pub(crate) struct ApiGroupState {
    #[serde(default)]
    pub(crate) selected: String,
    #[serde(default)]
    pub(crate) active_index: Option<usize>,
    #[serde(default)]
    pub(crate) delays: HashMap<String, u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ApiStatus {
    pub(crate) status: String,
    pub(crate) error: Option<String>,
    pub(crate) is_admin: bool,
    pub(crate) core_installed: bool,
    pub(crate) core_path: Option<String>,
    pub(crate) core_version: Option<String>,
    pub(crate) daemon_ram_mb: f64,
    pub(crate) core_ram_mb: Option<f64>,
    pub(crate) traffic: ApiTraffic,
    #[serde(default)]
    pub(crate) group_state: Option<ApiGroupState>,
    #[serde(default)]
    pub(crate) adguard_count: usize,
    pub(crate) config: AppConfig,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub(crate) struct ApiTraffic {
    pub(crate) up_bps: u64,
    pub(crate) down_bps: u64,
    pub(crate) up_total: u64,
    pub(crate) down_total: u64,
    pub(crate) connections: usize,
}

pub(crate) struct UiShared {
    pub(crate) port: String,
    pub(crate) token: String,
    pub(crate) pings: Mutex<HashMap<String, Option<u32>>>,
    pub(crate) node_pings: Mutex<HashMap<String, Vec<Option<u32>>>>,
    pub(crate) expanded_groups: Mutex<HashSet<String>>,
    pub(crate) ext_ip_state: Mutex<(String, String)>,
    pub(crate) last_ip_key: Mutex<String>,
    pub(crate) last_status: Mutex<Option<ApiStatus>>,
    pub(crate) emoji_mem: Mutex<HashMap<String, Option<SharedPixelBuffer<Rgba8Pixel>>>>,
    pub(crate) emoji_fetching: Mutex<HashSet<String>>,
    pub(crate) dirty_routing: Mutex<bool>,
    pub(crate) last_lock_variant: Mutex<Option<PadlockVariant>>,
    pub(crate) last_profiles_sig: Mutex<String>,
    pub(crate) last_subs_sig: Mutex<String>,
    pub(crate) server_search: Mutex<String>,
    pub(crate) visible_profiles_limit: Mutex<usize>,
}

impl UiShared {
    pub(crate) fn api_get(&self, path: &str) -> Result<String, String> {
        let url = format!("http://127.0.0.1:{}{path}", self.port);
        let agent = ureq::Agent::new_with_config(
            ureq::config::Config::builder()
                .timeout_global(Some(Duration::from_secs(4)))
                .build(),
        );
        let mut resp = agent
            .get(&url)
            .header("X-SingLite-Token", &self.token)
            .call()
            .map_err(|e| format!("API error: {e}"))?;
        resp.body_mut()
            .read_to_string()
            .map_err(|e| format!("API read error: {e}"))
    }

    pub(crate) fn api_post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let url = format!("http://127.0.0.1:{}{path}", self.port);
        let agent = ureq::Agent::new_with_config(
            ureq::config::Config::builder()
                .timeout_global(Some(Duration::from_secs(120)))
                .build(),
        );
        let body_str = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
        let mut resp = agent
            .post(&url)
            .header("X-SingLite-Token", &self.token)
            .header("Content-Type", "application/json")
            .send(&body_str)
            .map_err(|e| format!("API error: {e}"))?;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("API read error: {e}"))?;
        let val: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if let Some(err) = val.get("error").and_then(|e| e.as_str()) {
            return Err(err.to_string());
        }
        Ok(val)
    }
}

fn rgba_to_image(size: u32, rgba: Vec<u8>) -> Image {
    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba, size, size);
    Image::from_rgba8(buf)
}

fn padlock_image(variant: PadlockVariant) -> Image {
    rgba_to_image(64, render_padlock_rgba(64, variant))
}

fn emoji_cache_dir() -> PathBuf {
    data_dir().join("emoji_cache")
}

fn decode_png_rgba(bytes: &[u8]) -> Option<SharedPixelBuffer<Rgba8Pixel>> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let raw = &buf[..info.buffer_size()];
    let rgba = match info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => raw
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[1], c[2], 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => raw
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[0], c[0], c[1]])
            .collect(),
        png::ColorType::Grayscale => raw.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        _ => return None,
    };
    Some(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
        &rgba,
        info.width,
        info.height,
    ))
}

pub(crate) fn extract_first_emoji_hex(name: &str) -> (Option<String>, String) {
    let chars: Vec<char> = name.chars().collect();
    let mut flag_hex: Option<String> = None;
    let mut fallback_hex: Option<String> = None;
    let mut cleaned = String::with_capacity(name.len());

    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let cp = c as u32;
        if (0x1F1E6..=0x1F1FF).contains(&cp)
            && i + 1 < chars.len()
            && (0x1F1E6..=0x1F1FF).contains(&(chars[i + 1] as u32))
        {
            if flag_hex.is_none() {
                flag_hex = Some(format!("{:x}-{:x}", cp, chars[i + 1] as u32));
            }
            i += 2;
            continue;
        }
        if is_emoji_char(cp) {
            if fallback_hex.is_none() {
                fallback_hex = Some(format!("{cp:x}"));
            }
            i += 1;
            if i < chars.len() && chars[i] == '\u{fe0f}' {
                i += 1;
            }
            continue;
        }
        if cp == 0xFE0F || cp == 0x200D {
            i += 1;
            continue;
        }
        cleaned.push(c);
        i += 1;
    }

    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    (flag_hex.or(fallback_hex), collapsed)
}

fn is_emoji_char(cp: u32) -> bool {
    matches!(
        cp,
        0x2600..=0x27BF | 0x1F300..=0x1FAFF
    )
}

fn get_or_fetch_twemoji(shared: &Arc<UiShared>, hex: &str, weak: slint::Weak<MainWindow>) -> Option<Image> {
    if let Some(cached) = shared.emoji_mem.lock().unwrap().get(hex) {
        return cached.clone().map(Image::from_rgba8);
    }

    let path = emoji_cache_dir().join(format!("{hex}.png"));
    if let Ok(bytes) = fs::read(&path)
        && let Some(pix) = decode_png_rgba(&bytes)
    {
        shared
            .emoji_mem
            .lock()
            .unwrap()
            .insert(hex.to_string(), Some(pix.clone()));
        return Some(Image::from_rgba8(pix));
    }

    let should_fetch = {
        let mut f = shared.emoji_fetching.lock().unwrap();
        f.insert(hex.to_string())
    };
    if should_fetch {
        let hex_own = hex.to_string();
        let sh = Arc::clone(shared);
        std::thread::spawn(move || {
            let agent = ureq::Agent::new_with_config(
                ureq::config::Config::builder()
                    .timeout_global(Some(Duration::from_secs(6)))
                    .build(),
            );
            let urls = [
                format!("https://cdn.jsdelivr.net/gh/twitter/twemoji@14.0.2/assets/72x72/{hex_own}.png"),
                format!("https://raw.githubusercontent.com/twitter/twemoji/master/assets/72x72/{hex_own}.png"),
            ];
            let mut decoded = None;
            for u in urls {
                if let Ok(mut resp) = agent.get(&u).call()
                    && let Ok(bytes) = resp.body_mut().with_config().limit(512 * 1024).read_to_vec()
                    && let Some(pix) = decode_png_rgba(&bytes)
                {
                    let _ = fs::create_dir_all(emoji_cache_dir());
                    let _ = fs::write(emoji_cache_dir().join(format!("{hex_own}.png")), &bytes);
                    decoded = Some(pix);
                    break;
                }
            }
            sh.emoji_mem.lock().unwrap().insert(hex_own, decoded);
            let sh2 = Arc::clone(&sh);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade()
                    && let Some(st) = sh2.last_status.lock().unwrap().clone()
                {
                    apply_status_to_ui(&ui, &sh2, &st);
                }
            });
        });
    }
    None
}

fn country_en(ru: &'static str) -> &'static str {
    match ru {
        "Австрия" => "Austria",
        "Германия" => "Germany",
        "Нидерланды" => "Netherlands",
        "Польша" => "Poland",
        "США" => "USA",
        "Россия" => "Russia",
        "Швеция" => "Sweden",
        "Литва" => "Lithuania",
        "Латвия" => "Latvia",
        "Эстония" => "Estonia",
        "Финляндия" => "Finland",
        "Великобритания" => "UK",
        "Франция" => "France",
        "Швейцария" => "Switzerland",
        "Турция" => "Turkey",
        "Япония" => "Japan",
        "Сингапур" => "Singapore",
        "Канада" => "Canada",
        "Казахстан" => "Kazakhstan",
        "Украина" => "Ukraine",
        "Италия" => "Italy",
        "Испания" => "Spain",
        "Европа" => "Europe",
        "Другие" => "Other",
        _ => "Other",
    }
}

fn extract_country(name: &str) -> &'static str {
    let chars: Vec<char> = name.chars().collect();
    for w in chars.windows(2) {
        let a = w[0] as u32;
        let b = w[1] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let c1 = char::from_u32(a - 0x1F1E6 + 65).unwrap_or(' ');
            let c2 = char::from_u32(b - 0x1F1E6 + 65).unwrap_or(' ');
            return match (c1, c2) {
                ('A', 'T') => "Австрия",
                ('D', 'E') => "Германия",
                ('N', 'L') => "Нидерланды",
                ('P', 'L') => "Польша",
                ('U', 'S') => "США",
                ('R', 'U') => "Россия",
                ('S', 'E') => "Швеция",
                ('L', 'T') => "Литва",
                ('L', 'V') => "Латвия",
                ('E', 'E') => "Эстония",
                ('F', 'I') => "Финляндия",
                ('G', 'B') | ('U', 'K') => "Великобритания",
                ('F', 'R') => "Франция",
                ('C', 'H') => "Швейцария",
                ('T', 'R') => "Турция",
                ('J', 'P') => "Япония",
                ('S', 'G') => "Сингапур",
                ('C', 'A') => "Канада",
                ('K', 'Z') => "Казахстан",
                ('U', 'A') => "Украина",
                ('I', 'T') => "Италия",
                ('E', 'S') => "Испания",
                ('E', 'U') => "Европа",
                _ => "Другие",
            };
        }
    }
    let low = name.to_lowercase();
    let rules: &[(&[&str], &str)] = &[
        (&["австри", "вена", "austria"], "Австрия"),
        (&["герман", "франкфурт", "germany"], "Германия"),
        (&["нидерланд", "амстердам", "netherlands"], "Нидерланды"),
        (&["польш", "варшав", "poland"], "Польша"),
        (&["сша", "нью-йорк", "usa"], "США"),
        (&["росс", "москв", "russia"], "Россия"),
        (&["швец", "sweden"], "Швеция"),
        (&["литв", "lithuania"], "Литва"),
        (&["финлянд", "finland"], "Финляндия"),
        (&["великобрит", "лондон"], "Великобритания"),
        (&["франц", "париж", "france"], "Франция"),
        (&["турц", "turkey"], "Турция"),
        (&["европ", "автоматическ"], "Европа"),
    ];
    for (keys, label) in rules {
        if keys.iter().any(|k| low.contains(k)) {
            return label;
        }
    }
    "Прочее"
}

pub(crate) fn extract_country_lang(name: &str, en: bool) -> &'static str {
    let ru = extract_country(name);
    if en { country_en(ru) } else { ru }
}

pub(crate) fn describe_node_parts(n: &NodeConfig) -> (String, String) {
    let proto = match n.protocol {
        Protocol::Vless => "VLESS",
        Protocol::Vmess => "VMess",
        Protocol::Trojan => "Trojan",
        Protocol::Shadowsocks => "SS",
        Protocol::Hysteria2 => "Hy2",
        Protocol::Tuic => "TUIC",
        Protocol::Socks => "SOCKS",
        Protocol::Wireguard => "WG",
    };
    let tls = match n.tls {
        TlsMode::Reality => "+Reality",
        TlsMode::Tls => "+TLS",
        TlsMode::None => "",
    };
    (format!("{proto}{tls}"), format!("{}:{}", n.server, n.port))
}

fn country_code_to_twemoji_hex(cc: &str) -> Option<String> {
    let bytes: Vec<u8> = cc
        .trim()
        .to_ascii_uppercase()
        .bytes()
        .filter(u8::is_ascii_alphabetic)
        .collect();
    if bytes.len() != 2 {
        return None;
    }
    Some(format!(
        "{:x}-{:x}",
        0x1F1E6u32 + (bytes[0] - b'A') as u32,
        0x1F1E6u32 + (bytes[1] - b'A') as u32
    ))
}

pub(crate) fn describe_profile_lang(p: &Profile, en: bool) -> String {
    match &p.kind {
        ProfileKind::RawJson(_) => "Raw JSON".to_string(),
        ProfileKind::Group(nodes) => {
            if let Some(f) = nodes.first() {
                if en {
                    format!("Group ({} nodes) · {}:{}", nodes.len(), f.server, f.port)
                } else {
                    format!("Группа ({} узлов) · {}:{}", nodes.len(), f.server, f.port)
                }
            } else if en {
                format!("Group ({})", nodes.len())
            } else {
                format!("Группа ({})", nodes.len())
            }
        }
        ProfileKind::Structured(n) => {
            let (proto, addr) = describe_node_parts(n);
            format!("{proto} · {addr}")
        }
    }
}

pub(crate) fn fmt_rate(bps: u64) -> String {
    if bps == 0 {
        "0 KB/s".to_string()
    } else if bps < 1024 * 1024 {
        format!("{:.1} KB/s", bps as f64 / 1024.0)
    } else {
        format!("{:.2} MB/s", bps as f64 / (1024.0 * 1024.0))
    }
}

pub(crate) fn fmt_bytes(b: u64) -> String {
    if b == 0 {
        "0 MB".to_string()
    } else if b < 1024 * 1024 * 1024 {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", b as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn unix_to_ymd(ts: u64) -> (i32, u32, u32) {
    let days = (ts / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32)
}

pub(crate) fn format_sub_meta(s: &Subscription, en: bool) -> (String, String) {
    let mut parts = Vec::new();
    let used = s.upload_bytes.unwrap_or(0) + s.download_bytes.unwrap_or(0);
    if let Some(total) = s.total_bytes
        && total > 0
    {
        parts.push(format!("{} / {}", fmt_bytes(used), fmt_bytes(total)));
    } else if used > 0 {
        parts.push(fmt_bytes(used));
    }
    if let Some(exp) = s.expire_ts
        && exp > 0
    {
        let (y, m, d) = unix_to_ymd(exp);
        let prefix = if en { "exp" } else { "до" };
        parts.push(format!("{prefix} {y:04}-{m:02}-{d:02}"));
    }
    let iv = s
        .update_interval_hours
        .map(|h| if en { format!("{h}h") } else { format!("{h}ч") })
        .unwrap_or_default();
    if !iv.is_empty() {
        parts.push(format!("auto {iv}"));
    }
    (parts.join(" · "), iv)
}

pub(crate) fn reload_ui_process(port: &str, token: &str) {
    if let Ok(exe) = std::env::current_exe() {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--ui")
            .env("SINGLITE_PORT", port)
            .env("SINGLITE_TOKEN", token);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let _ = cmd.spawn();
    }
    let _ = slint::quit_event_loop();
}

thread_local! {
    static TOAST_TIMER: RefCell<Option<Timer>> = const { RefCell::new(None) };
}

fn show_toast(ui: &MainWindow, msg: &str) {
    ui.set_toast_text(msg.into());
    ui.set_toast_visible(true);
    let weak = ui.as_weak();
    let t = Timer::default();
    t.start(TimerMode::SingleShot, Duration::from_millis(2600), move || {
        if let Some(u) = weak.upgrade() {
            u.set_toast_visible(false);
        }
    });
    TOAST_TIMER.with(|slot| *slot.borrow_mut() = Some(t));
}

fn apply_ext_ip_to_ui(ui: &MainWindow, shared: &Arc<UiShared>, weak: &slint::Weak<MainWindow>) {
    let (ip, cc) = shared.ext_ip_state.lock().unwrap().clone();
    let en = ui.get_en_lang();
    if ip.is_empty() {
        ui.set_ext_ip_text(if en { "Checking…" } else { "Проверка…" }.into());
        ui.set_ext_ip_has_flag(false);
        return;
    }
    let label = if cc.is_empty() {
        ip
    } else {
        format!("{ip} · {cc}")
    };
    ui.set_ext_ip_text(label.into());
    if let Some(hex) = country_code_to_twemoji_hex(&cc)
        && let Some(img) = get_or_fetch_twemoji(shared, &hex, weak.clone())
    {
        ui.set_ext_ip_has_flag(true);
        ui.set_ext_ip_flag_icon(img);
    } else {
        ui.set_ext_ip_has_flag(false);
    }
}

fn refresh_ip_async(shared: &Arc<UiShared>, weak: slint::Weak<MainWindow>) {
    let sh = Arc::clone(shared);
    std::thread::spawn(move || {
        let res = sh.api_get("/api/ip").ok().and_then(|s| serde_json::from_str::<Value>(&s).ok());
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                if let Some(v) = res {
                    let ip = v.get("ip").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let cc = v.get("country").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    if !ip.is_empty() {
                        *sh.ext_ip_state.lock().unwrap() = (ip, cc);
                    }
                } else if sh.ext_ip_state.lock().unwrap().0.is_empty() {
                    ui.set_ext_ip_text("—".into());
                    return;
                }
                apply_ext_ip_to_ui(&ui, &sh, &weak);
            }
        });
    });
}

pub(crate) fn status_lock_variant(conn_code: i32, has_error: bool) -> PadlockVariant {
    match conn_code {
        2 => PadlockVariant::Closed,
        1 => PadlockVariant::Connecting,
        _ if has_error => PadlockVariant::Failed,
        _ => PadlockVariant::Open,
    }
}

pub(crate) fn apply_initial_window_chrome(shared: &Arc<UiShared>, title: &'static str) -> Timer {
    let apply_now = |v: PadlockVariant| {
        apply_padlock_window_icon_variant(title, v);
        apply_window_rounding(title);
    };
    let cur = shared.last_lock_variant.lock().unwrap().unwrap_or(PadlockVariant::Open);
    apply_now(cur);
    let sh_init = Arc::clone(shared);
    let timer = Timer::default();
    timer.start(TimerMode::SingleShot, Duration::from_millis(80), move || {
        let v = sh_init.last_lock_variant.lock().unwrap().unwrap_or(PadlockVariant::Open);
        apply_padlock_window_icon_variant(title, v);
        apply_window_rounding(title);
    });
    timer
}

fn check_app_update_async(shared: &Arc<UiShared>, weak: slint::Weak<MainWindow>, notify_if_current: bool) {
    if let Some(u) = weak.upgrade() {
        let en = u.get_en_lang();
        u.set_app_update_state(1);
        u.set_app_update_label(if en { "Checking…" } else { "Проверка…" }.into());
    }
    let sh = Arc::clone(shared);
    std::thread::spawn(move || {
        let res = sh.api_post("/api/app/check-update", &json!({}));
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(u) = weak.upgrade() {
                let en = u.get_en_lang();
                match res {
                    Ok(v) if v.get("update_available").and_then(|x| x.as_bool()).unwrap_or(false) => {
                        let ver = v.get("latest").and_then(|x| x.as_str()).unwrap_or("");
                        u.set_app_update_state(2);
                        u.set_app_update_label(
                            if en {
                                format!("Update v{ver}")
                            } else {
                                format!("Доступно v{ver}")
                            }
                            .into(),
                        );
                    }
                    Ok(v) => {
                        let cur = v
                            .get("current")
                            .and_then(|x| x.as_str())
                            .unwrap_or(env!("CARGO_PKG_VERSION"));
                        u.set_app_update_state(0);
                        u.set_app_update_label(
                            if en {
                                format!("Up to date v{cur}")
                            } else {
                                format!("Актуально v{cur}")
                            }
                            .into(),
                        );
                        if notify_if_current {
                            show_toast(
                                &u,
                                &if en {
                                    format!("Already on latest version v{cur}")
                                } else {
                                    format!("Установлена последняя версия v{cur}")
                                },
                            );
                        }
                    }
                    Err(e) => {
                        u.set_app_update_state(4);
                        u.set_app_update_label(if en { "Check failed" } else { "Ошибка проверки" }.into());
                        if notify_if_current {
                            show_toast(&u, &e);
                        }
                    }
                }
            }
        });
    });
}

fn apply_status_to_ui(ui: &MainWindow, shared: &Arc<UiShared>, st: &ApiStatus) {
    let weak = ui.as_weak();
    let conn_code = match st.status.as_str() {
        "connected" => 2,
        "connecting" => 1,
        _ => 0,
    };
    let lock_variant = status_lock_variant(conn_code, st.error.is_some());

    let en = st.config.settings.lang == "en";
    ui.set_en_lang(en);
    ui.set_conn_status(conn_code);
    {
        let mut last_v = shared.last_lock_variant.lock().unwrap();
        if *last_v != Some(lock_variant) {
            *last_v = Some(lock_variant);
            ui.set_brand_icon(padlock_image(lock_variant));
            apply_padlock_window_icon_variant("SingLite — VPN клиент", lock_variant);
        }
    }
    ui.set_core_installed(st.core_installed);
    let ver_s = st
        .core_version
        .as_deref()
        .unwrap_or(if en { "missing" } else { "нет ядра" });
    let core_ram_s = st
        .core_ram_mb
        .map(|m| format!("{m:.1} MB"))
        .unwrap_or_else(|| "—".to_string());
    ui.set_sys_info_line(
        if en {
            format!(
                "sing-box {ver_s} · Daemon: {:.1} MB · Core: {core_ram_s}",
                st.daemon_ram_mb
            )
        } else {
            format!(
                "sing-box {ver_s} · Фон: {:.1} MB · Ядро: {core_ram_s}",
                st.daemon_ram_mb
            )
        }
        .into(),
    );
    ui.set_core_path_info(
        st.core_path
            .as_deref()
            .map(|p| {
                if en {
                    format!("Path: {p}")
                } else {
                    format!("Путь: {p}")
                }
            })
            .unwrap_or_else(|| {
                if en {
                    "sing-box.exe core is not installed".to_string()
                } else {
                    "Ядро sing-box.exe не установлено".to_string()
                }
            })
            .into(),
    );
    ui.set_show_tun_admin(
        st.config.settings.proxy_mode == ProxyMode::Tun && !st.is_admin,
    );
    ui.set_error_text(st.error.as_deref().unwrap_or("").into());

    ui.set_is_tun(st.config.settings.proxy_mode == ProxyMode::Tun);
    ui.set_routing_mode(match st.config.settings.routing_mode {
        RoutingMode::SmartSplit => 0,
        RoutingMode::Global => 1,
        RoutingMode::Whitelist => 2,
    });
    let sort_idx = match st.config.settings.sort_mode.as_str() {
        "country" => 1,
        "ping" => 2,
        _ => 0,
    };
    ui.set_sort_mode(sort_idx);
    ui.set_dark_mode(st.config.settings.theme == "dark");

    ui.set_stat_down(fmt_rate(st.traffic.down_bps).into());
    ui.set_stat_up(fmt_rate(st.traffic.up_bps).into());
    ui.set_stat_total(
        format!(
            "{} / {}",
            fmt_bytes(st.traffic.down_total),
            fmt_bytes(st.traffic.up_total)
        )
        .into(),
    );
    ui.set_stat_conns(st.traffic.connections.to_string().into());

    if let Some(active) = st.config.active_profile() {
        let (hex_opt, clean_name) = extract_first_emoji_hex(&active.name);
        ui.set_active_profile_name(
            if clean_name.is_empty() {
                active.name.clone()
            } else {
                clean_name
            }
            .into(),
        );
        ui.set_active_profile_desc(describe_profile_lang(active, en).into());
        if let Some(hex) = hex_opt
            && let Some(img) = get_or_fetch_twemoji(shared, &hex, weak.clone())
        {
            ui.set_active_has_flag(true);
            ui.set_active_flag_icon(img);
        } else {
            ui.set_active_has_flag(false);
        }
    } else {
        ui.set_active_profile_name(
            if en {
                "No profile selected"
            } else {
                "Профиль не выбран"
            }
            .into(),
        );
        ui.set_active_profile_desc("".into());
        ui.set_active_has_flag(false);
    }

    let pings = shared.pings.lock().unwrap().clone();
    let node_pings = shared.node_pings.lock().unwrap().clone();
    let expanded_set = shared.expanded_groups.lock().unwrap().clone();
    let gs = st.group_state.clone().unwrap_or_default();

    // Auto-refresh external IP when connection state, active profile, or routing changes
    let ip_key = format!(
        "{}|{:?}|{:?}|{:?}|{:?}",
        st.status,
        st.config.active_profile_id,
        st.config.settings.routing_mode,
        st.config.settings.proxy_mode,
        st.config.selected_nodes.get(st.config.active_profile_id.as_deref().unwrap_or(""))
    );
    if st.status != "connecting" {
        let changed = {
            let mut prev = shared.last_ip_key.lock().unwrap();
            if *prev == ip_key {
                false
            } else {
                *prev = ip_key;
                true
            }
        };
        if changed {
            *shared.ext_ip_state.lock().unwrap() = (String::new(), String::new());
            apply_ext_ip_to_ui(ui, shared, &weak);
            refresh_ip_async(shared, weak.clone());
        } else {
            apply_ext_ip_to_ui(ui, shared, &weak);
        }
    }

    let query = shared.server_search.lock().unwrap().trim().to_lowercase();
    let vis_limit = (*shared.visible_profiles_limit.lock().unwrap()).max(40);
    let mut profs: Vec<Profile> = if query.is_empty() {
        st.config.profiles.clone()
    } else {
        st.config
            .profiles
            .iter()
            .filter(|p| {
                p.name.to_lowercase().contains(&query)
                    || extract_country_lang(&p.name, en).to_lowercase().contains(&query)
                    || describe_profile_lang(p, en).to_lowercase().contains(&query)
            })
            .cloned()
            .collect()
    };
    let filtered_total = profs.len();
    ui.set_profiles_total(filtered_total as i32);
    ui.set_profiles_has_more(filtered_total > vis_limit);
    if sort_idx == 1 {
        profs.sort_by(|a, b| {
            let ca = extract_country(&a.name);
            let cb = extract_country(&b.name);
            match (ca == "Прочее", cb == "Прочее") {
                (true, false) => std::cmp::Ordering::Greater,
                (false, true) => std::cmp::Ordering::Less,
                _ => ca.cmp(cb).then_with(|| a.name.cmp(&b.name)),
            }
        });
    } else if sort_idx == 2 {
        let rank = |p: &Profile| -> u32 {
            match pings.get(&p.id) {
                Some(Some(ms)) => *ms,
                None => 100_000,
                Some(None) => 200_000,
            }
        };
        profs.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name)));
    }
    profs.truncate(vis_limit);

    let emoji_flags_ready: HashSet<String> = {
        let mem = shared.emoji_mem.lock().unwrap();
        mem.iter()
            .filter_map(|(k, v)| v.as_ref().map(|_| k.clone()))
            .collect()
    };
    let prof_sig: String = profs
        .iter()
        .map(|p| {
            let (hex_opt, _) = extract_first_emoji_hex(&p.name);
            let flag_ready = hex_opt
                .as_deref()
                .is_some_and(|h| emoji_flags_ready.contains(h));
            let ping_s = match pings.get(&p.id) {
                Some(Some(ms)) => ms.to_string(),
                Some(None) => "x".to_string(),
                None => String::new(),
            };
            let exp = expanded_set.contains(&p.id);
            let sel_n = st.config.selected_nodes.get(&p.id).copied();
            let np = if exp && matches!(&p.kind, ProfileKind::Group(n) if n.len() > 1) {
                format!("{:?}", node_pings.get(&p.id))
            } else {
                String::new()
            };
            format!("{}:{}:{ping_s}:{flag_ready}:{exp}:{sel_n:?}:{np}", p.id, p.name)
        })
        .collect::<Vec<_>>()
        .join("|")
        + &format!(
            "#act={:?}#sort={sort_idx}#en={en}#gs={:?}:{:?}#q={query}#lim={vis_limit}#tot={filtered_total}",
            st.config.active_profile_id, gs.selected, gs.active_index
        );

    let need_profiles = {
        let mut prev = shared.last_profiles_sig.lock().unwrap();
        if *prev == prof_sig {
            false
        } else {
            *prev = prof_sig;
            true
        }
    };
    if need_profiles {
        let rows: Vec<ProfileItem> = profs
            .iter()
            .map(|p| {
                let (hex_opt, clean_title) = extract_first_emoji_hex(&p.name);
                let flag_img = hex_opt
                    .as_deref()
                    .and_then(|h| get_or_fetch_twemoji(shared, h, weak.clone()));
                let (ping_text, ping_state) = match pings.get(&p.id) {
                    Some(Some(ms)) => (format!("{ms} ms"), 1),
                    Some(None) => ("timeout".to_string(), 2),
                    None => (String::new(), 0),
                };
                let is_active_prof = st.config.active_profile_id.as_deref() == Some(p.id.as_str());
                let is_group = matches!(&p.kind, ProfileKind::Group(n) if n.len() > 1);
                let expanded = is_group && expanded_set.contains(&p.id);
                let mut node_items = Vec::new();
                if is_group && let ProfileKind::Group(nodes) = &p.kind {
                    let sel_idx = st.config.selected_nodes.get(&p.id).copied();
                    let live_idx = if is_active_prof && conn_code == 2 {
                        gs.active_index
                    } else {
                        None
                    };
                    let auto_sub = match live_idx.and_then(|i| nodes.get(i)) {
                        Some(n) if sel_idx.is_none() => format!("{} · {}:{}", describe_node_parts(n).0, n.server, n.port),
                        _ => if en { "Fastest node (urltest)".to_string() } else { "Автовыбор (urltest)".to_string() },
                    };
                    node_items.push(GroupNodeItem {
                        idx: -1,
                        title: if en { "Auto (urltest)" } else { "Авто (urltest)" }.into(),
                        subtitle: auto_sub.into(),
                        ping_text: "".into(),
                        ping_state: 0,
                        active: sel_idx.is_none(),
                    });
                    let tcp_list = node_pings.get(&p.id);
                    for (i, n) in nodes.iter().enumerate() {
                        let (proto, addr) = describe_node_parts(n);
                        let clash_ms = if is_active_prof && conn_code == 2 {
                            gs.delays.get(&format!("n{i}")).copied()
                        } else {
                            None
                        };
                        let tcp_ms = tcp_list.and_then(|v| v.get(i).copied());
                        let (n_ping_txt, n_ping_st) = match clash_ms.map(Some).or(tcp_ms) {
                            Some(Some(ms)) => (format!("{ms} ms"), 1),
                            Some(None) => ("timeout".to_string(), 2),
                            None => (String::new(), 0),
                        };
                        let is_node_act = sel_idx == Some(i) || (sel_idx.is_none() && live_idx == Some(i));
                        node_items.push(GroupNodeItem {
                            idx: i as i32,
                            title: format!("{}. {}", i + 1, proto).into(),
                            subtitle: addr.into(),
                            ping_text: n_ping_txt.into(),
                            ping_state: n_ping_st,
                            active: is_node_act,
                        });
                    }
                }
                ProfileItem {
                    id: p.id.clone().into(),
                    title: if clean_title.is_empty() {
                        p.name.clone()
                    } else {
                        clean_title
                    }
                    .into(),
                    subtitle: describe_profile_lang(p, en).into(),
                    country: extract_country_lang(&p.name, en).into(),
                    ping_text: ping_text.into(),
                    ping_state,
                    selected: is_active_prof,
                    has_flag: flag_img.is_some(),
                    flag_icon: flag_img.unwrap_or_default(),
                    is_group,
                    expanded,
                    nodes: ModelRc::new(VecModel::from(node_items)),
                }
            })
            .collect();
        // Update rows in-place when IDs/order match so Slint keeps ProfileRow instances alive for expand animations.
        let existing = ui.get_profiles();
        let can_patch = existing.row_count() == rows.len()
            && (0..rows.len()).all(|i| existing.row_data(i).is_some_and(|r| r.id == rows[i].id));
        if can_patch
            && let Some(vm) = existing.as_any().downcast_ref::<VecModel<ProfileItem>>()
        {
            for (i, mut row) in rows.into_iter().enumerate() {
                if let Some(old) = vm.row_data(i) {
                    if nodes_equal(&old.nodes, &row.nodes) {
                        row.nodes = old.nodes.clone();
                    }
                    if profile_row_equal(&old, &row) {
                        continue;
                    }
                }
                vm.set_row_data(i, row);
            }
        } else {
            ui.set_profiles(ModelRc::new(VecModel::from(rows)));
        }
    }

    let sub_sig: String = st
        .config
        .subscriptions
        .iter()
        .map(|s| {
            format!(
                "{}:{}:{}:{:?}:{:?}:{:?}",
                s.id, s.name, s.url, s.upload_bytes, s.download_bytes, s.expire_ts
            )
        })
        .collect::<Vec<_>>()
        .join("|")
        + &format!("#en={en}");
    let need_subs = {
        let mut prev = shared.last_subs_sig.lock().unwrap();
        if *prev == sub_sig {
            false
        } else {
            *prev = sub_sig;
            true
        }
    };
    if need_subs {
        let subs: Vec<SubItem> = st
            .config
            .subscriptions
            .iter()
            .map(|s| {
                let (meta, interval) = format_sub_meta(s, en);
                SubItem {
                    id: s.id.clone().into(),
                    name: s.name.clone().into(),
                    url: s.url.clone().into(),
                    meta: meta.into(),
                    interval: interval.into(),
                }
            })
            .collect();
        ui.set_subscriptions(ModelRc::new(VecModel::from(subs)));
    }

    if !*shared.dirty_routing.lock().unwrap() {
        let s = &st.config.settings;
        ui.set_direct_rules(s.direct_rules.join("\n").into());
        ui.set_proxy_rules(s.proxy_rules.join("\n").into());
        ui.set_block_rules(s.block_rules.join("\n").into());
        ui.set_direct_apps(s.direct_apps.join("\n").into());
        ui.set_proxy_apps(s.proxy_apps.join("\n").into());
        ui.set_tun_app_mode(match s.tun_app_mode {
            TunAppMode::All => 0,
            TunAppMode::Blacklist => 1,
            TunAppMode::Whitelist => 2,
        });
        ui.set_adguard_block(s.adguard_block);
        ui.set_adguard_status(
            if !s.adguard_block {
                if en { "Disabled".into() } else { "Отключён".into() }
            } else if st.adguard_count > 0 {
                if en {
                    format!("Active: {} domains", st.adguard_count)
                } else {
                    format!("Активен: {} доменов", st.adguard_count)
                }
            } else if en {
                "Not downloaded yet".into()
            } else {
                "База не загружена".into()
            }
            .into(),
        );
        ui.set_mixed_port(s.mixed_port.to_string().into());
        ui.set_local_dns(s.local_dns.clone().into());
        ui.set_dns_preset(match s.dns_preset {
            DnsPreset::Cloudflare => 0,
            DnsPreset::Google => 1,
            DnsPreset::Quad9 => 2,
            DnsPreset::Local => 3,
        });
        ui.set_allow_lan(s.allow_lan);
        ui.set_autostart(s.autostart);
        ui.set_auto_connect(s.auto_connect);
        ui.set_start_minimized(s.start_minimized);
        ui.set_hotkey_text(s.hotkey.clone().into());
        ui.set_kill_switch(s.kill_switch);
        ui.set_uri_handler(s.uri_handler);
        ui.set_sub_auto_hours(s.sub_auto_update_hours.to_string().into());
        ui.set_ui_style(s.ui_style.clone().into());
        ui.set_minimal_style(s.ui_style == "minimal");
        ui.set_ui_style_mode(if s.ui_style.starts_with("custom:") {
            2
        } else if s.ui_style == "minimal" {
            1
        } else {
            0
        });
        ui.set_rs_ru(s.geosite_rules.iter().any(|x| x == "ru"));
        ui.set_rs_ads(s.geosite_rules.iter().any(|x| x == "ads"));
        ui.set_rs_youtube(s.geosite_rules.iter().any(|x| x == "youtube"));
        ui.set_rs_discord(s.geosite_rules.iter().any(|x| x == "discord"));
        ui.set_rs_openai(s.geosite_rules.iter().any(|x| x == "openai"));
    }
}

fn collect_settings_from_ui(ui: &MainWindow, base: &Settings) -> Settings {
    let parse_lines = |s: slint::SharedString| -> Vec<String> {
        s.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };
    let mut next = base.clone();
    next.routing_mode = match ui.get_routing_mode() {
        1 => RoutingMode::Global,
        2 => RoutingMode::Whitelist,
        _ => RoutingMode::SmartSplit,
    };
    next.tun_app_mode = match ui.get_tun_app_mode() {
        1 => TunAppMode::Blacklist,
        2 => TunAppMode::Whitelist,
        _ => TunAppMode::All,
    };
    next.direct_rules = parse_lines(ui.get_direct_rules());
    next.proxy_rules = parse_lines(ui.get_proxy_rules());
    next.block_rules = parse_lines(ui.get_block_rules());
    next.direct_apps = parse_lines(ui.get_direct_apps());
    next.proxy_apps = parse_lines(ui.get_proxy_apps());
    next.adguard_block = ui.get_adguard_block();
    let hk = ui.get_hotkey_text().trim().to_string();
    if hk.is_empty() || parse_hotkey(&hk).is_some() {
        next.hotkey = hk;
    }
    next.mixed_port = ui.get_mixed_port().trim().parse::<u16>().unwrap_or(2080);
    next.dns_preset = match ui.get_dns_preset() {
        1 => DnsPreset::Google,
        2 => DnsPreset::Quad9,
        3 => DnsPreset::Local,
        _ => DnsPreset::Cloudflare,
    };
    let ld = ui.get_local_dns().trim().to_string();
    next.local_dns = if ld.is_empty() { "local".to_string() } else { ld };
    next.allow_lan = ui.get_allow_lan();
    next.autostart = ui.get_autostart();
    next.auto_connect = ui.get_auto_connect();
    next.start_minimized = ui.get_start_minimized();
    next.kill_switch = ui.get_kill_switch();
    next.uri_handler = ui.get_uri_handler();
    next.sub_auto_update_hours = ui
        .get_sub_auto_hours()
        .trim()
        .parse::<u32>()
        .unwrap_or(12);
    let style_s = ui.get_ui_style().to_string();
    if !style_s.is_empty() {
        next.ui_style = style_s;
    }
    let mut rs = Vec::new();
    if ui.get_rs_ru() {
        rs.push("ru".to_string());
    }
    if ui.get_rs_ads() {
        rs.push("ads".to_string());
    }
    if ui.get_rs_youtube() {
        rs.push("youtube".to_string());
    }
    if ui.get_rs_discord() {
        rs.push("discord".to_string());
    }
    if ui.get_rs_openai() {
        rs.push("openai".to_string());
    }
    next.geosite_rules = rs;
    next.theme = if ui.get_dark_mode() {
        "dark".to_string()
    } else {
        "light".to_string()
    };
    next.sort_mode = match ui.get_sort_mode() {
        1 => "country".to_string(),
        2 => "ping".to_string(),
        _ => "default".to_string(),
    };
    next.lang = if ui.get_en_lang() {
        "en".to_string()
    } else {
        "ru".to_string()
    };
    next
}

fn refresh_async(shared: &Arc<UiShared>, weak: slint::Weak<MainWindow>, fetch_logs: bool) {
    let sh = Arc::clone(shared);
    std::thread::spawn(move || {
        let status_res = sh
            .api_get("/api/status")
            .and_then(|s| serde_json::from_str::<ApiStatus>(&s).map_err(|e| e.to_string()));
        let logs_res = if fetch_logs {
            sh.api_get("/api/logs").ok().and_then(|s| {
                serde_json::from_str::<Value>(&s)
                    .ok()
                    .and_then(|v| {
                        v.get("lines").and_then(|a| a.as_array()).map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                    })
            })
        } else {
            None
        };

        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                if let Ok(st) = status_res {
                    *sh.last_status.lock().unwrap() = Some(st.clone());
                    apply_status_to_ui(&ui, &sh, &st);
                }
                if let Some(txt) = logs_res {
                    ui.set_logs_text(txt.into());
                }
            }
        });
    });
}

pub fn run_ui_window() -> Result<(), String> {
    let port = std::env::var("SINGLITE_PORT")
        .map_err(|_| "SINGLITE_PORT не задан".to_string())?;
    let token = std::env::var("SINGLITE_TOKEN")
        .map_err(|_| "SINGLITE_TOKEN не задан".to_string())?;

    ensure_starter_theme();
    let cfg = AppConfig::load();
    let shared = Arc::new(UiShared {
        port: port.clone(),
        token: token.clone(),
        pings: Mutex::new(HashMap::new()),
        node_pings: Mutex::new(HashMap::new()),
        expanded_groups: Mutex::new(HashSet::new()),
        ext_ip_state: Mutex::new((String::new(), String::new())),
        last_ip_key: Mutex::new(String::new()),
        last_status: Mutex::new(None),
        emoji_mem: Mutex::new(HashMap::new()),
        emoji_fetching: Mutex::new(HashSet::new()),
        dirty_routing: Mutex::new(false),
        last_lock_variant: Mutex::new(None),
        last_profiles_sig: Mutex::new(String::new()),
        last_subs_sig: Mutex::new(String::new()),
        server_search: Mutex::new(String::new()),
        visible_profiles_limit: Mutex::new(40),
    });

    let mut custom_fallback_err: Option<String> = None;
    if let Some(theme_id) = cfg.settings.ui_style.strip_prefix("custom:") {
        match run_custom_ui_window(theme_id, &shared, &cfg) {
            Ok(()) => return Ok(()),
            Err(e) => custom_fallback_err = Some(e),
        }
    }

    let ui = MainWindow::new().map_err(|e| format!("Slint init error: {e}"))?;
    ui.set_dark_mode(cfg.settings.theme == "dark");
    ui.set_minimal_style(cfg.settings.ui_style == "minimal");
    ui.set_ui_style(cfg.settings.ui_style.clone().into());
    ui.set_ui_style_mode(if cfg.settings.ui_style == "minimal" { 1 } else { 0 });
    let cthemes: Vec<CustomThemeItem> = list_custom_themes()
        .into_iter()
        .map(|t| CustomThemeItem {
            id: t.id.into(),
            name: t.name.into(),
            author: t.author.into(),
        })
        .collect();
    ui.set_custom_themes(ModelRc::new(VecModel::from(cthemes)));
    ui.set_en_lang(cfg.settings.lang == "en");
    ui.set_tab_enter(1.0);
    ui.set_app_version(env!("CARGO_PKG_VERSION").into());
    ui.set_brand_icon(padlock_image(PadlockVariant::Open));
    ui.set_lock_body_icon(rgba_to_image(128, render_padlock_body_rgba(128)));
    ui.set_lock_shackle_open_icon(rgba_to_image(128, render_padlock_shackle_rgba(128, true)));
    ui.set_lock_shackle_closed_icon(rgba_to_image(128, render_padlock_shackle_rgba(128, false)));

    // Tab switch with Telegram-style slide+fade enter animation
    {
        let weak = ui.as_weak();
        ui.on_switch_tab(move |idx| {
            if let Some(u) = weak.upgrade() {
                if u.get_active_tab() == idx {
                    return;
                }
                u.set_tab_enter(0.0);
                u.set_active_tab(idx);
                let w2 = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u2) = w2.upgrade() {
                        u2.set_tab_enter(1.0);
                    }
                });
            }
        });
    }

    // Toggle connect (optimistic connecting animation on frame 0)
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_toggle_connect(move || {
            let is_disc = sh
                .last_status
                .lock()
                .unwrap()
                .as_ref()
                .map(|s| s.status == "disconnected")
                .unwrap_or(true);
            if is_disc && let Some(u) = weak.upgrade() {
                u.set_conn_status(1);
                u.set_error_text("".into());
                *sh.last_lock_variant.lock().unwrap() = Some(PadlockVariant::Connecting);
                u.set_brand_icon(padlock_image(PadlockVariant::Connecting));
                apply_padlock_window_icon_variant("SingLite — VPN клиент", PadlockVariant::Connecting);
            }
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let path = if is_disc { "/api/connect" } else { "/api/disconnect" };
                let res = sh2.api_post(path, &json!({}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        if let Err(e) = res {
                            show_toast(&u, &e);
                        }
                        refresh_async(&sh2, w2, false);
                    }
                });
            });
        });
    }

    // Set proxy mode
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_set_proxy_mode(move |tun| {
            if let Some(u) = weak.upgrade() {
                u.set_is_tun(tun);
                u.set_error_text("".into());
                let is_adm = sh.last_status.lock().unwrap().as_ref().is_some_and(|s| s.is_admin);
                u.set_show_tun_admin(tun && !is_adm);
            }
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let mode = if tun { "tun" } else { "system_proxy" };
                let res = sh2.api_post("/api/mode", &json!({"proxy_mode": mode}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        if let Err(e) = res {
                            show_toast(&u, &e);
                        }
                        refresh_async(&sh2, w2, false);
                    }
                });
            });
        });
    }

    // Save settings helper
    {
        let sh = Arc::clone(&shared);
        ui.on_mark_routing_dirty(move || {
            *sh.dirty_routing.lock().unwrap() = true;
        });
    }
    let save_settings_impl = {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        move |silent: bool| {
            let Some(u) = weak.upgrade() else { return };
            let next = {
                let mut guard = sh.last_status.lock().unwrap();
                let base = guard
                    .as_ref()
                    .map(|s| s.config.settings.clone())
                    .unwrap_or_default();
                let next = collect_settings_from_ui(&u, &base);
                if let Some(st) = guard.as_mut() {
                    st.config.settings = next.clone();
                }
                next
            };
            *sh.dirty_routing.lock().unwrap() = false;
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let body = serde_json::to_value(&next).unwrap_or(Value::Null);
                let res = sh2.api_post("/api/config/settings", &body);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u2) = w2.upgrade() {
                        match res {
                            Ok(_) if !silent => show_toast(&u2, "Настройки сохранены"),
                            Err(e) => show_toast(&u2, &e),
                            _ => {}
                        }
                        refresh_async(&sh2, w2, false);
                    }
                });
            });
        }
    };

    {
        let f = save_settings_impl.clone();
        ui.on_save_settings(f);
    }
    {
        let f = save_settings_impl.clone();
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_set_routing_mode(move |m| {
            if let Some(u) = weak.upgrade() {
                u.set_routing_mode(m);
                u.set_error_text("".into());
                if let Some(st) = sh.last_status.lock().unwrap().as_mut() {
                    st.config.settings.routing_mode = match m {
                        1 => RoutingMode::Global,
                        2 => RoutingMode::Whitelist,
                        _ => RoutingMode::SmartSplit,
                    };
                }
            }
            f(true);
        });
    }
    {
        let f = save_settings_impl.clone();
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_set_sort_mode(move |m| {
            if let Some(u) = weak.upgrade() {
                u.set_sort_mode(m);
                let mode_str = match m {
                    1 => "country",
                    2 => "ping",
                    _ => "default",
                };
                let snapshot = {
                    let mut guard = sh.last_status.lock().unwrap();
                    if let Some(st) = guard.as_mut() {
                        st.config.settings.sort_mode = mode_str.to_string();
                    }
                    guard.clone()
                };
                if let Some(st) = snapshot {
                    apply_status_to_ui(&u, &sh, &st);
                }
            }
            f(true);
        });
    }
    {
        let f = save_settings_impl.clone();
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_set_tun_app_mode(move |m| {
            if let Some(u) = weak.upgrade() {
                u.set_tun_app_mode(m);
                if let Some(st) = sh.last_status.lock().unwrap().as_mut() {
                    st.config.settings.tun_app_mode = match m {
                        1 => TunAppMode::Blacklist,
                        2 => TunAppMode::Whitelist,
                        _ => TunAppMode::All,
                    };
                }
            }
            f(true);
        });
    }
    {
        let f = save_settings_impl.clone();
        let weak = ui.as_weak();
        ui.on_pick_app_exe(move |target_list| {
            let f2 = f.clone();
            pick_file_async(open_exe_file_dialog, weak.clone(), move |u, path| {
                let updated = if target_list == 1 {
                    append_unique_exe(&u.get_direct_apps(), &path)
                } else {
                    append_unique_exe(&u.get_proxy_apps(), &path)
                };
                let Some(updated) = updated else {
                    return;
                };
                if target_list == 1 {
                    u.set_direct_apps(updated.into());
                } else {
                    u.set_proxy_apps(updated.into());
                }
                f2(true);
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_sync_adguard(move || {
            if let Some(u) = weak.upgrade() {
                let en = u.get_en_lang();
                show_toast(&u, if en { "Updating AdGuard DNS filter…" } else { "Обновление AdGuard DNS…" });
            }
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/adguard/sync", &json!({}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        let en = u.get_en_lang();
                        match res {
                            Ok(v) => {
                                let cnt = v.get("count").and_then(|x| x.as_u64()).unwrap_or(0);
                                show_toast(
                                    &u,
                                    &if en {
                                        format!("AdGuard DNS updated: {cnt} domains")
                                    } else {
                                        format!("AdGuard DNS обновлён: {cnt} доменов")
                                    },
                                );
                                refresh_async(&sh2, w2, false);
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        });
    }
    {
        let f = save_settings_impl.clone();
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_apply_hotkey(move || {
            let Some(u) = weak.upgrade() else { return };
            let en = u.get_en_lang();
            let hk = u.get_hotkey_text().trim().to_string();
            if !hk.is_empty() && parse_hotkey(&hk).is_none() {
                show_toast(
                    &u,
                    if en {
                        "Invalid format. Example: Ctrl+Alt+V"
                    } else {
                        "Неверный формат. Пример: Ctrl+Alt+V"
                    },
                );
                return;
            }
            if let Some(st) = sh.last_status.lock().unwrap().as_mut() {
                st.config.settings.hotkey = hk.clone();
            }
            f(true);
            show_toast(
                &u,
                &if hk.is_empty() {
                    if en { "Global hotkey disabled".into() } else { "Глобальный хоткей выключен".into() }
                } else if en {
                    format!("Hotkey set: {hk}")
                } else {
                    format!("Хоткей установлен: {hk}")
                },
            );
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_refresh_ip(move || {
            if let Some(u) = weak.upgrade() {
                *sh.ext_ip_state.lock().unwrap() = (String::new(), String::new());
                apply_ext_ip_to_ui(&u, &sh, &weak);
                refresh_ip_async(&sh, weak.clone());
            }
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_toggle_expand_group(move |id| {
            let id_s = id.to_string();
            let newly_expanded = {
                let mut set = sh.expanded_groups.lock().unwrap();
                if set.contains(&id_s) {
                    set.remove(&id_s);
                    false
                } else {
                    set.insert(id_s.clone());
                    true
                }
            };
            if let Some(u) = weak.upgrade()
                && let Some(st) = sh.last_status.lock().unwrap().clone()
            {
                apply_status_to_ui(&u, &sh, &st);
            }
            if newly_expanded {
                let sh2 = Arc::clone(&sh);
                let w2 = weak.clone();
                std::thread::spawn(move || {
                    if let Ok(val) = sh2.api_post("/api/profiles/ping-nodes", &json!({"id": id_s}))
                        && let Some(arr) = val.get("results").and_then(|x| x.as_array())
                    {
                        let list: Vec<Option<u32>> = arr.iter().map(|v| v.as_u64().map(|n| n as u32)).collect();
                        sh2.node_pings.lock().unwrap().insert(id_s, list);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(u) = w2.upgrade()
                                && let Some(st) = sh2.last_status.lock().unwrap().clone()
                            {
                                apply_status_to_ui(&u, &sh2, &st);
                            }
                        });
                    }
                });
            }
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_select_group_node(move |pid, node_idx| {
            let pid_s = pid.to_string();
            let node_opt = if node_idx >= 0 { Some(node_idx as usize) } else { None };
            if let Some(u) = weak.upgrade() {
                let snap = {
                    let mut guard = sh.last_status.lock().unwrap();
                    if let Some(st) = guard.as_mut() {
                        if let Some(n) = node_opt {
                            st.config.selected_nodes.insert(pid_s.clone(), n);
                        } else {
                            st.config.selected_nodes.remove(&pid_s);
                        }
                    }
                    guard.clone()
                };
                if let Some(st) = snap {
                    apply_status_to_ui(&u, &sh, &st);
                }
            }
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post(
                    "/api/profiles/select-node",
                    &json!({"profile_id": pid_s, "node_index": node_idx}),
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        if let Err(e) = res {
                            show_toast(&u, &e);
                        }
                        refresh_async(&sh2, w2, false);
                    }
                });
            });
        });
    }
    {
        let f = save_settings_impl.clone();
        let sh = Arc::clone(&shared);
        ui.on_set_theme(move |dark| {
            if let Some(st) = sh.last_status.lock().unwrap().as_mut() {
                st.config.settings.theme = if dark { "dark" } else { "light" }.to_string();
            }
            f(true);
        });
    }
    {
        let f = save_settings_impl.clone();
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_set_lang(move |en| {
            if let Some(u) = weak.upgrade() {
                u.set_en_lang(en);
                let snapshot = {
                    let mut guard = sh.last_status.lock().unwrap();
                    if let Some(st) = guard.as_mut() {
                        st.config.settings.lang = if en { "en" } else { "ru" }.to_string();
                    }
                    guard.clone()
                };
                if let Some(st) = snapshot {
                    apply_status_to_ui(&u, &sh, &st);
                }
            }
            f(true);
        });
    }

    // Autostart toggle
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_toggle_autostart(move |enabled| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/autostart", &json!({"autostart": enabled}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(_) => show_toast(
                                &u,
                                if enabled {
                                    "Запуск с системой включён"
                                } else {
                                    "Запуск с системой выключен"
                                },
                            ),
                            Err(e) => show_toast(&u, &e),
                        }
                        refresh_async(&sh2, w2, false);
                    }
                });
            });
        });
    }

    // Profile select / delete / ping
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_select_profile(move |id| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            let id_s = id.to_string();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/profiles/select", &json!({"id": id_s}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        if let Err(e) = res {
                            show_toast(&u, &e);
                        }
                        refresh_async(&sh2, w2, false);
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_delete_profile(move |id| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            let id_s = id.to_string();
            std::thread::spawn(move || {
                let _ = sh2.api_post("/api/profiles/delete", &json!({"id": id_s}));
                let _ = slint::invoke_from_event_loop(move || {
                    refresh_async(&sh2, w2, false);
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_ping_profile(move |id| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            let id_s = id.to_string();
            std::thread::spawn(move || {
                if let Ok(val) = sh2.api_post("/api/profiles/ping", &json!({"id": id_s}))
                    && let Some(obj) = val.get("results").and_then(|x| x.as_object())
                {
                    let mut pings = sh2.pings.lock().unwrap();
                    for (k, v) in obj {
                        pings.insert(k.clone(), v.as_u64().map(|n| n as u32));
                    }
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade()
                        && let Some(st) = sh2.last_status.lock().unwrap().clone()
                    {
                        apply_status_to_ui(&u, &sh2, &st);
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_ping_all(move || {
            if let Some(u) = weak.upgrade() {
                show_toast(&u, "Проверка пинга…");
            }
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                if let Ok(val) = sh2.api_post("/api/profiles/ping", &json!({}))
                    && let Some(obj) = val.get("results").and_then(|x| x.as_object())
                {
                    let mut pings = sh2.pings.lock().unwrap();
                    for (k, v) in obj {
                        pings.insert(k.clone(), v.as_u64().map(|n| n as u32));
                    }
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade()
                        && let Some(st) = sh2.last_status.lock().unwrap().clone()
                    {
                        apply_status_to_ui(&u, &sh2, &st);
                    }
                });
            });
        });
    }

    // Import profiles (text + file)
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_import_profiles(move |txt| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            let text = txt.to_string();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/profiles/import", &json!({"text": text}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(val) => {
                                u.set_import_text("".into());
                                let added = val.get("added").and_then(|x| x.as_u64()).unwrap_or(0);
                                let skip = val.get("skipped").and_then(|x| x.as_u64()).unwrap_or(0);
                                let msg = if skip > 0 {
                                    format!("Импортировано: {added} (пропущено {skip} с xhttp)")
                                } else {
                                    format!("Импортировано профилей: {added}")
                                };
                                show_toast(&u, &msg);
                                refresh_async(&sh2, w2, false);
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_import_from_file(move || {
            let sh2 = Arc::clone(&sh);
            let w_cb = weak.clone();
            pick_file_async(open_config_file_dialog, weak.clone(), move |u, path| {
                let Ok(text) = fs::read_to_string(&path) else {
                    show_toast(&u, "Не удалось прочитать файл");
                    return;
                };
                let sh3 = Arc::clone(&sh2);
                let w2 = w_cb.clone();
                std::thread::spawn(move || {
                    let res = sh3.api_post("/api/profiles/import", &json!({"text": text}));
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(u) = w2.upgrade() {
                            match res {
                                Ok(val) => {
                                    let added =
                                        val.get("added").and_then(|x| x.as_u64()).unwrap_or(0);
                                    let skip =
                                        val.get("skipped").and_then(|x| x.as_u64()).unwrap_or(0);
                                    let msg = if skip > 0 {
                                        format!("Из файла: {added} (пропущено {skip} с xhttp)")
                                    } else {
                                        format!("Импортировано из файла: {added}")
                                    };
                                    show_toast(&u, &msg);
                                    refresh_async(&sh3, w2, false);
                                }
                                Err(e) => show_toast(&u, &e),
                            }
                        }
                    });
                });
            });
        });
    }

    // Subscriptions
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_add_subscription(move |name, url| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            let (n, u_str) = (name.to_string(), url.to_string());
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/subscriptions/add", &json!({"name": n, "url": u_str}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(val) => {
                                u.set_sub_name("".into());
                                u.set_sub_url("".into());
                                let added = val.get("added").and_then(|x| x.as_u64()).unwrap_or(0);
                                show_toast(&u, &format!("Подписка добавлена ({added})"));
                                refresh_async(&sh2, w2, false);
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_update_subscription(move |id| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            let id_s = id.to_string();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/subscriptions/update", &json!({"id": id_s}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(val) => {
                                let cnt = val.get("count").and_then(|x| x.as_u64()).unwrap_or(0);
                                show_toast(&u, &format!("Обновлено серверов: {cnt}"));
                                refresh_async(&sh2, w2, false);
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_delete_subscription(move |id| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            let id_s = id.to_string();
            std::thread::spawn(move || {
                let _ = sh2.api_post("/api/subscriptions/delete", &json!({"id": id_s}));
                let _ = slint::invoke_from_event_loop(move || refresh_async(&sh2, w2, false));
            });
        });
    }

    // Core install / elevate / JSON preview
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_search_changed(move |q| {
            *sh.server_search.lock().unwrap() = q.to_string();
            *sh.visible_profiles_limit.lock().unwrap() = 40;
            if let (Some(u), Some(st)) = (weak.upgrade(), sh.last_status.lock().unwrap().clone()) {
                apply_status_to_ui(&u, &sh, &st);
            }
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_load_more_profiles(move || {
            {
                let mut lim = sh.visible_profiles_limit.lock().unwrap();
                *lim = (*lim).saturating_add(40);
            }
            if let (Some(u), Some(st)) = (weak.upgrade(), sh.last_status.lock().unwrap().clone()) {
                apply_status_to_ui(&u, &sh, &st);
            }
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_install_core(move || {
            if let Some(u) = weak.upgrade() {
                if u.get_core_updating() {
                    return;
                }
                u.set_core_updating(true);
                show_toast(&u, "Загрузка sing-box с GitHub…");
            }
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/core/install", &json!({}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        u.set_core_updating(false);
                        match res {
                            Ok(v) => {
                                let ver = v.get("version").and_then(|x| x.as_str()).unwrap_or("ok");
                                show_toast(&u, &format!("Ядро sing-box {ver} установлено"));
                                refresh_async(&sh2, w2, false);
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_check_app_update(move || {
            check_app_update_async(&sh, weak.clone(), true);
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_update_app(move || {
            if let Some(u) = weak.upgrade() {
                let en = u.get_en_lang();
                u.set_app_update_state(3);
                u.set_app_update_label(if en { "Updating…" } else { "Обновление…" }.into());
                show_toast(
                    &u,
                    if en {
                        "Checking and downloading SingLite update…"
                    } else {
                        "Проверка и загрузка обновления SingLite…"
                    },
                );
            }
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/app/update", &json!({}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        let en = u.get_en_lang();
                        match res {
                            Ok(v) if v.get("updated").and_then(|x| x.as_bool()).unwrap_or(false) => {
                                let ver = v.get("version").and_then(|x| x.as_str()).unwrap_or("");
                                u.set_app_update_label(format!("v{ver}").into());
                                show_toast(
                                    &u,
                                    &if en {
                                        format!("Updated to v{ver}, restarting…")
                                    } else {
                                        format!("Обновлено до v{ver}, перезапуск…")
                                    },
                                );
                                std::thread::spawn(|| {
                                    std::thread::sleep(Duration::from_millis(250));
                                    std::process::exit(0);
                                });
                            }
                            Ok(v) => {
                                let cur = v.get("current").and_then(|x| x.as_str()).unwrap_or(env!("CARGO_PKG_VERSION"));
                                u.set_app_update_state(0);
                                u.set_app_update_label(
                                    if en {
                                        format!("Up to date v{cur}")
                                    } else {
                                        format!("Актуально v{cur}")
                                    }
                                    .into(),
                                );
                                show_toast(
                                    &u,
                                    &if en {
                                        format!("Already on latest version v{cur}")
                                    } else {
                                        format!("Установлена последняя версия v{cur}")
                                    },
                                );
                            }
                            Err(e) => {
                                u.set_app_update_state(4);
                                u.set_app_update_label(if en { "Update error" } else { "Ошибка обновления" }.into());
                                show_toast(&u, &e);
                            }
                        }
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_elevate_app(move || {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                if let Err(e) = sh2.api_post("/api/elevate", &json!({})) {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(u) = w2.upgrade() {
                            show_toast(&u, &e);
                        }
                    });
                } else {
                    std::process::exit(0);
                }
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_preview_runtime_json(move || {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/core/preview", &json!({}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(v) => {
                                let txt = v.get("json").and_then(|x| x.as_str()).unwrap_or("");
                                u.set_preview_json(txt.into());
                                u.set_show_json_modal(true);
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        });
    }

    // Edit profile modal
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_open_edit_modal(move |id| {
            let Some(u) = weak.upgrade() else { return };
            let id_s = id.to_string();
            let prof = if id_s.is_empty() {
                None
            } else {
                sh.last_status
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|st| st.config.profiles.iter().find(|p| p.id == id_s).cloned())
            };

            if let Some(p) = prof {
                u.set_edit_id(p.id.into());
                u.set_edit_name(p.name.into());
                match p.kind {
                    ProfileKind::RawJson(raw) => {
                        u.set_edit_kind(1);
                        u.set_edit_raw_json(raw.into());
                    }
                    ProfileKind::Group(nodes) => {
                        u.set_edit_kind(2);
                        u.set_edit_raw_json(
                            serde_json::to_string_pretty(&nodes).unwrap_or_default().into(),
                        );
                    }
                    ProfileKind::Structured(n) => {
                        u.set_edit_kind(0);
                        u.set_edit_proto(match n.protocol {
                            Protocol::Vless => 0,
                            Protocol::Vmess => 1,
                            Protocol::Trojan => 2,
                            Protocol::Shadowsocks => 3,
                            Protocol::Hysteria2 => 4,
                            Protocol::Tuic => 5,
                            Protocol::Socks => 6,
                            Protocol::Wireguard => 7,
                        });
                        u.set_edit_server(n.server.into());
                        u.set_edit_port(n.port.to_string().into());
                        u.set_edit_uuid(n.uuid.into());
                        u.set_edit_password(n.password.into());
                        u.set_edit_flow_or_method(
                            if n.protocol == Protocol::Shadowsocks {
                                n.method
                            } else {
                                n.flow
                            }
                            .into(),
                        );
                        u.set_edit_transport(match n.transport {
                            Transport::Tcp => 0,
                            Transport::Ws => 1,
                            Transport::Grpc => 2,
                            Transport::HttpUpgrade => 3,
                        });
                        u.set_edit_tls(match n.tls {
                            TlsMode::None => 0,
                            TlsMode::Tls => 1,
                            TlsMode::Reality => 2,
                        });
                        u.set_edit_sni(n.sni.into());
                        u.set_edit_path(n.path.into());
                        u.set_edit_fp(n.fingerprint.into());
                        u.set_edit_pbk(n.reality_public_key.into());
                        u.set_edit_sid(n.reality_short_id.into());
                        u.set_edit_insecure(n.insecure);
                    }
                }
            } else {
                u.set_edit_id("".into());
                u.set_edit_name("".into());
                u.set_edit_kind(0);
                u.set_edit_proto(0);
                u.set_edit_server("".into());
                u.set_edit_port("443".into());
                u.set_edit_uuid("".into());
                u.set_edit_password("".into());
                u.set_edit_flow_or_method("".into());
                u.set_edit_transport(0);
                u.set_edit_tls(1);
                u.set_edit_sni("".into());
                u.set_edit_path("".into());
                u.set_edit_fp("chrome".into());
                u.set_edit_pbk("".into());
                u.set_edit_sid("".into());
                u.set_edit_insecure(false);
                u.set_edit_raw_json("".into());
            }
            u.set_show_edit_modal(true);
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_save_edit_modal(move || {
            let Some(u) = weak.upgrade() else { return };
            let id = u.get_edit_id().to_string();
            let name_raw = u.get_edit_name().trim().to_string();
            let name = if name_raw.is_empty() {
                "Новый сервер".to_string()
            } else {
                name_raw
            };
            let kind = match u.get_edit_kind() {
                1 => ProfileKind::RawJson(u.get_edit_raw_json().to_string()),
                2 => match serde_json::from_str::<Vec<NodeConfig>>(u.get_edit_raw_json().as_str()) {
                    Ok(nodes) => ProfileKind::Group(nodes),
                    Err(e) => {
                        show_toast(&u, &format!("Ошибка JSON узлов: {e}"));
                        return;
                    }
                },
                _ => {
                    let proto = match u.get_edit_proto() {
                        1 => Protocol::Vmess,
                        2 => Protocol::Trojan,
                        3 => Protocol::Shadowsocks,
                        4 => Protocol::Hysteria2,
                        5 => Protocol::Tuic,
                        6 => Protocol::Socks,
                        7 => Protocol::Wireguard,
                        _ => Protocol::Vless,
                    };
                    let fm = u.get_edit_flow_or_method().trim().to_string();
                    let node = NodeConfig {
                        protocol: proto.clone(),
                        server: u.get_edit_server().trim().to_string(),
                        port: u.get_edit_port().trim().parse::<u16>().unwrap_or(443),
                        uuid: u.get_edit_uuid().trim().to_string(),
                        password: u.get_edit_password().trim().to_string(),
                        method: if proto == Protocol::Shadowsocks { fm.clone() } else { String::new() },
                        flow: if proto == Protocol::Vless { fm } else { String::new() },
                        transport: match u.get_edit_transport() {
                            1 => Transport::Ws,
                            2 => Transport::Grpc,
                            3 => Transport::HttpUpgrade,
                            _ => Transport::Tcp,
                        },
                        path: u.get_edit_path().trim().to_string(),
                        tls: match u.get_edit_tls() {
                            0 => TlsMode::None,
                            2 => TlsMode::Reality,
                            _ => TlsMode::Tls,
                        },
                        sni: u.get_edit_sni().trim().to_string(),
                        fingerprint: u.get_edit_fp().trim().to_string(),
                        reality_public_key: u.get_edit_pbk().trim().to_string(),
                        reality_short_id: u.get_edit_sid().trim().to_string(),
                        insecure: u.get_edit_insecure(),
                        ..Default::default()
                    };
                    ProfileKind::Structured(Box::new(node))
                }
            };
            let prof = Profile {
                id,
                name,
                subscription_id: None,
                raw_link: None,
                kind,
            };
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/profiles/save", &serde_json::to_value(prof).unwrap());
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u2) = w2.upgrade() {
                        match res {
                            Ok(_) => {
                                u2.set_show_edit_modal(false);
                                show_toast(&u2, "Профиль сохранён");
                                refresh_async(&sh2, w2, false);
                            }
                            Err(e) => show_toast(&u2, &e),
                        }
                    }
                });
            });
        });
    }

    // Logs, hide, quit
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_clear_logs(move || {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let _ = sh2.api_post("/api/logs/clear", &json!({}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        u.set_logs_text("".into());
                    }
                });
            });
        });
    }
    let flush_dirty_sync = |u: &MainWindow, sh: &Arc<UiShared>| {
        if *sh.dirty_routing.lock().unwrap() {
            let base = sh
                .last_status
                .lock()
                .unwrap()
                .as_ref()
                .map(|s| s.config.settings.clone())
                .unwrap_or_default();
            let next = collect_settings_from_ui(u, &base);
            *sh.dirty_routing.lock().unwrap() = false;
            let body = serde_json::to_value(&next).unwrap_or(Value::Null);
            let _ = sh.api_post("/api/config/settings", &body);
        }
    };
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_hide_to_tray(move || {
            if let Some(u) = weak.upgrade() {
                flush_dirty_sync(&u, &sh);
                let _ = u.hide();
            }
            let _ = slint::quit_event_loop();
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_quit_app(move || {
            if let Some(u) = weak.upgrade() {
                flush_dirty_sync(&u, &sh);
                let _ = u.hide();
            }
            let _ = sh.api_post("/api/quit", &json!({}));
            let _ = slint::quit_event_loop();
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.window().on_close_requested(move || {
            if let Some(u) = weak.upgrade() {
                flush_dirty_sync(&u, &sh);
            }
            let _ = slint::quit_event_loop();
            slint::CloseRequestResponse::HideWindow
        });
    }

    // Periodic refresh timer
    let poll_timer = Timer::default();
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        poll_timer.start(TimerMode::Repeated, Duration::from_millis(1200), move || {
            if let Some(u) = weak.upgrade() {
                let want_logs = u.get_active_tab() == 4;
                refresh_async(&sh, weak.clone(), want_logs);
            }
        });
    }

    {
        let weak = ui.as_weak();
        ui.on_drag_delta(move |dx, dy| {
            if let Some(u) = weak.upgrade()
                && !u.get_is_maximized()
            {
                let scale = u.window().scale_factor();
                let pos = u.window().position();
                u.window().set_position(slint::PhysicalPosition::new(
                    pos.x + (dx * scale).round() as i32,
                    pos.y + (dy * scale).round() as i32,
                ));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_resize_edge(move |edge, dx, dy| {
            if let Some(u) = weak.upgrade()
                && !u.get_is_maximized()
            {
                let w = u.window();
                let scale = w.scale_factor();
                let dpx = (dx * scale).round() as i32;
                let dpy = (dy * scale).round() as i32;
                if dpx == 0 && dpy == 0 {
                    return;
                }
                let pos = w.position();
                let size = w.size();
                let min_w = (760.0 * scale).round() as i32;
                let min_h = (520.0 * scale).round() as i32;
                let mut x = pos.x;
                let mut y = pos.y;
                let mut width = size.width as i32;
                let mut height = size.height as i32;
                match edge {
                    0 | 4 | 6 => {
                        let new_w = (width - dpx).max(min_w);
                        x += width - new_w;
                        width = new_w;
                    }
                    1 | 5 | 7 => width = (width + dpx).max(min_w),
                    _ => {}
                }
                match edge {
                    2 | 4 | 5 => {
                        let new_h = (height - dpy).max(min_h);
                        y += height - new_h;
                        height = new_h;
                    }
                    3 | 6 | 7 => height = (height + dpy).max(min_h),
                    _ => {}
                }
                w.set_position(slint::PhysicalPosition::new(x, y));
                w.set_size(slint::PhysicalSize::new(width as u32, height as u32));
            }
        });
    }
    ui.on_minimize_window(move || {
        minimize_window("SingLite — VPN клиент");
    });
    {
        let weak = ui.as_weak();
        ui.on_toggle_maximize(move || {
            let max = toggle_window_maximize("SingLite — VPN клиент");
            if let Some(u) = weak.upgrade() {
                u.set_is_maximized(max);
            }
        });
    }

    {
        let f = save_settings_impl.clone();
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_set_ui_style(move |style| {
            let st_s = style.to_string();
            let need_reload = st_s.starts_with("custom:");
            if let Some(u) = weak.upgrade() {
                u.set_ui_style(st_s.clone().into());
                u.set_minimal_style(st_s == "minimal");
                u.set_ui_style_mode(if st_s.starts_with("custom:") {
                    2
                } else if st_s == "minimal" {
                    1
                } else {
                    0
                });
            }
            if need_reload {
                let sh2 = Arc::clone(&sh);
                let w2 = weak.clone();
                let body_opt = sh.last_status.lock().unwrap().as_ref().map(|s| {
                    let mut next = s.config.settings.clone();
                    next.ui_style = st_s.clone();
                    next
                });
                if let Some(next) = body_opt {
                    std::thread::spawn(move || {
                        let _ = sh2.api_post(
                            "/api/config/settings",
                            &serde_json::to_value(&next).unwrap_or(Value::Null),
                        );
                        let _ = slint::invoke_from_event_loop(move || {
                            if w2.upgrade().is_some() {
                                reload_ui_process(&sh2.port, &sh2.token);
                            }
                        });
                    });
                }
            } else {
                f(true);
            }
        });
    }
    ui.on_open_themes_dir(move || {
        open_folder_in_explorer(&themes_dir());
    });
    {
        let sh = Arc::clone(&shared);
        ui.on_reload_ui(move || {
            reload_ui_process(&sh.port, &sh.token);
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        let import_from_qr_or_text = move |txt: String| {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/deeplink", &json!({"uri": txt}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(val) => {
                                let msg = val
                                    .get("message")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("Импортировано");
                                show_toast(&u, msg);
                                refresh_async(&sh2, w2, false);
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        };
        let fn_clip = import_from_qr_or_text.clone();
        let w_clip = ui.as_weak();
        ui.on_import_clipboard(move || {
            if let Some(txt) = read_clipboard_text_or_qr() {
                fn_clip(txt);
            } else if let Some(u) = w_clip.upgrade() {
                show_toast(&u, "В буфере обмена нет ссылки или QR-кода");
            }
        });
        let fn_scr = import_from_qr_or_text;
        let w_scr = ui.as_weak();
        ui.on_import_screen_qr(move || {
            if let Some(u) = w_scr.upgrade() {
                let _ = u.hide();
            }
            let w_back = w_scr.clone();
            let fn_done = fn_scr.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(160));
                let decoded = capture_screen_qr();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w_back.upgrade() {
                        let _ = u.show();
                        if let Some(txt) = decoded {
                            fn_done(txt);
                        } else {
                            show_toast(&u, "QR-код на экране не распознан");
                        }
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_share_profile_qr(move |id| {
            let Some(u) = weak.upgrade() else { return };
            let prof_opt = sh
                .last_status
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|st| st.config.profiles.iter().find(|p| p.id == id.as_str()).cloned());
            let Some(prof) = prof_opt else { return };
            match export_profile_uri(&prof).and_then(|uri| {
                render_qr_rgba(&uri, 224).map(|(dim, rgba)| (uri, dim, rgba))
            }) {
                Ok((uri, dim, rgba)) => {
                    u.set_qr_title(prof.name.into());
                    u.set_qr_uri(uri.into());
                    u.set_qr_image(rgba_to_image(dim, rgba));
                    u.set_show_qr_modal(true);
                }
                Err(e) => show_toast(&u, &e),
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_copy_text(move |txt| {
            if let Some(u) = weak.upgrade() {
                if copy_to_clipboard(&txt) {
                    show_toast(&u, "Скопировано в буфер обмена");
                } else {
                    show_toast(&u, "Не удалось скопировать");
                }
            }
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_sync_rulesets(move || {
            if let Some(u) = weak.upgrade() {
                show_toast(&u, "Обновление баз .srs…");
            }
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/rulesets/sync", &json!({}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(v) => {
                                let cnt = v.get("count").and_then(|x| x.as_u64()).unwrap_or(0);
                                show_toast(&u, &format!("Загружено баз .srs: {cnt}"));
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_run_diagnostics(move || {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/diagnostics", &json!({}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(v) => {
                                let text = v
                                    .get("checks")
                                    .and_then(|c| c.as_array())
                                    .map(|arr| {
                                        arr.iter()
                                            .map(|item| {
                                                let ok = if item["ok"].as_bool().unwrap_or(false) {
                                                    "[OK]"
                                                } else {
                                                    "[FAIL]"
                                                };
                                                format!(
                                                    "{ok} {} — {}",
                                                    item["name"].as_str().unwrap_or(""),
                                                    item["detail"].as_str().unwrap_or("")
                                                )
                                            })
                                            .collect::<Vec<_>>()
                                            .join("\n")
                                    })
                                    .unwrap_or_default();
                                u.set_diag_text(text.into());
                            }
                            Err(e) => show_toast(&u, &e),
                        }
                    }
                });
            });
        });
    }
    {
        let sh = Arc::clone(&shared);
        let weak = ui.as_weak();
        ui.on_refresh_connections(move || {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2
                    .api_get("/api/connections")
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok());
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        let items: Vec<ConnItem> = res
                            .as_ref()
                            .and_then(|v| v.get("connections"))
                            .and_then(|c| c.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .map(|c| {
                                        let up = c["upload"].as_u64().unwrap_or(0);
                                        let dn = c["download"].as_u64().unwrap_or(0);
                                        ConnItem {
                                            process: c["process"].as_str().unwrap_or("-").into(),
                                            host: c["host"].as_str().unwrap_or("").into(),
                                            chain: c["chain"].as_str().unwrap_or("direct").into(),
                                            traffic: format!(
                                                "{} / {}",
                                                fmt_bytes(dn),
                                                fmt_bytes(up)
                                            )
                                            .into(),
                                        }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        u.set_connections(ModelRc::new(VecModel::from(items)));
                    }
                });
            });
        });
    }

    if let Some(err) = custom_fallback_err {
        show_toast(&ui, &err);
    }

    refresh_async(&shared, ui.as_weak(), false);
    check_app_update_async(&shared, ui.as_weak(), false);
    ui.show().map_err(|e| format!("Slint show error: {e}"))?;
    let _init_icon_timer = apply_initial_window_chrome(&shared, "SingLite — VPN клиент");
    slint::run_event_loop().map_err(|e| format!("Slint event loop error: {e}"))?;
    Ok(())
}

fn nodes_equal(a: &ModelRc<GroupNodeItem>, b: &ModelRc<GroupNodeItem>) -> bool {
    a.row_count() == b.row_count()
        && (0..a.row_count()).all(|i| match (a.row_data(i), b.row_data(i)) {
            (Some(x), Some(y)) => {
                x.idx == y.idx
                    && x.title == y.title
                    && x.subtitle == y.subtitle
                    && x.ping_text == y.ping_text
                    && x.ping_state == y.ping_state
                    && x.active == y.active
            }
            _ => false,
        })
}

fn profile_row_equal(a: &ProfileItem, b: &ProfileItem) -> bool {
    a.id == b.id
        && a.title == b.title
        && a.subtitle == b.subtitle
        && a.country == b.country
        && a.ping_text == b.ping_text
        && a.ping_state == b.ping_state
        && a.selected == b.selected
        && a.has_flag == b.has_flag
        && a.is_group == b.is_group
        && a.expanded == b.expanded
        && nodes_equal(&a.nodes, &b.nodes)
}

fn append_unique_exe(existing: &str, path: &Path) -> Option<String> {
    let exe_name = path.file_name()?.to_str()?.trim();
    if exe_name.is_empty() {
        return None;
    }
    let mut lines: Vec<&str> = existing
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if !lines.iter().any(|l| l.eq_ignore_ascii_case(exe_name)) {
        lines.push(exe_name);
    }
    Some(lines.join("\n"))
}

fn pick_file_async<F>(open_fn: fn() -> Option<PathBuf>, weak: slint::Weak<MainWindow>, on_picked: F)
where
    F: FnOnce(MainWindow, PathBuf) + Send + 'static,
{
    static FILE_DIALOG_OPEN: AtomicBool = AtomicBool::new(false);
    if FILE_DIALOG_OPEN
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    std::thread::spawn(move || {
        struct DialogReset;
        impl Drop for DialogReset {
            fn drop(&mut self) {
                FILE_DIALOG_OPEN.store(false, Ordering::SeqCst);
            }
        }
        let _reset = DialogReset;
        let Some(path) = open_fn() else {
            return;
        };
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(u) = weak.upgrade() {
                on_picked(u, path);
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::{
        PadlockVariant, Subscription, append_unique_exe, extract_country, extract_country_lang,
        extract_first_emoji_hex, format_sub_meta, status_lock_variant,
    };
    use std::path::Path;

    #[test]
    fn appends_exe_case_insensitively_once() {
        assert_eq!(
            append_unique_exe("steam.exe", Path::new(r"C:\Games\Discord.exe")).as_deref(),
            Some("steam.exe\nDiscord.exe")
        );
        assert_eq!(
            append_unique_exe("steam.exe\nDiscord.exe", Path::new(r"C:\X\discord.exe")).as_deref(),
            Some("steam.exe\nDiscord.exe")
        );
        assert_eq!(append_unique_exe("", Path::new("")), None);
    }

    #[test]
    fn formats_subscription_metadata_and_expiry() {
        let sub = Subscription {
            id: "s1".into(),
            name: "Sub".into(),
            url: "https://example.com".into(),
            updated_at: Some(1_700_000_000),
            upload_bytes: Some(1024 * 1024 * 1024),
            download_bytes: Some(2 * 1024 * 1024 * 1024),
            total_bytes: Some(10 * 1024 * 1024 * 1024),
            expire_ts: Some(1_798_761_600), // 2027-01-01
            update_interval_hours: Some(6),
            web_page_url: None,
        };
        let (meta, iv) = format_sub_meta(&sub, false);
        assert!(meta.contains("3.00 GB / 10.00 GB"));
        assert!(meta.contains("2027-01-01"));
        assert_eq!(iv, "6ч");
    }

    #[test]
    fn extracts_twemoji_flag_hex_and_cleans_name() {
        let (hex, clean) = extract_first_emoji_hex("🇩🇪 Germany Fast 1");
        assert_eq!(hex.as_deref(), Some("1f1e9-1f1ea"));
        assert_eq!(clean, "Germany Fast 1");
    }

    #[test]
    fn extracts_country_from_flag_or_text() {
        assert_eq!(extract_country("🇳🇱 Amsterdam #2"), "Нидерланды");
        assert_eq!(extract_country("Germany Fast 1"), "Германия");
        assert_eq!(extract_country("Custom Node"), "Прочее");
        assert_eq!(extract_country_lang("🇳🇱 Amsterdam #2", true), "Netherlands");
    }

    #[test]
    fn maps_status_to_lock_variant() {
        assert_eq!(status_lock_variant(0, false), PadlockVariant::Open);
        assert_eq!(status_lock_variant(0, true), PadlockVariant::Failed);
        assert_eq!(status_lock_variant(1, false), PadlockVariant::Connecting);
        assert_eq!(status_lock_variant(2, false), PadlockVariant::Closed);
        assert_eq!(status_lock_variant(2, true), PadlockVariant::Closed);
    }
}
