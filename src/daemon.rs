use crate::config::{
    AppConfig, Profile, ProxyMode, RoutingMode, Subscription, TunAppMode, adguard_rules_path,
    daemon_info_path, data_dir, has_active_rules, new_id, now_unix, parse_hotkey,
    runtime_core_config_path,
};
use crate::parser::{
    DeepLinkAction, ImportOutcome, SubHeaderMeta, import_text, parse_deep_link,
    parse_subscription_headers,
};
use crate::singbox::{
    build_runtime_config, core_version, count_cached_adguard_domains, find_core_binary,
    install_latest_core, pick_free_port, preset_tags_for_key, query_clash_connections,
    ruleset_path, run_network_diagnostics, sync_adguard_blocklist, sync_selected_rulesets,
    tcp_ping, tcp_ping_nodes,
};
use crate::win::{
    TrayHandler, TrayNotifier, TrayStatus, disable_system_proxy, enable_system_proxy,
    focus_ui_window, is_elevated, process_memory_mb, relaunch_as_admin,
    restore_stale_proxy_if_needed, set_autostart, set_tun_kill_switch_block, set_uri_handler,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_LOG_LINES: usize = 250;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub port: u16,
    pub token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    Disconnected,
    Connecting,
    Connected,
}

impl ConnState {
    fn as_str(self) -> &'static str {
        match self {
            ConnState::Disconnected => "disconnected",
            ConnState::Connecting => "connecting",
            ConnState::Connected => "connected",
        }
    }
}

struct RuntimeState {
    state: ConnState,
    error: Option<String>,
    child: Option<Child>,
    child_pid: Option<u32>,
    clash_port: u16,
    clash_secret: String,
    connected_since: Option<u64>,
    logs: VecDeque<String>,
    ui_child: Option<Child>,
    prev_up_total: u64,
    prev_down_total: u64,
    prev_sample_ms: u128,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            state: ConnState::Disconnected,
            error: None,
            child: None,
            child_pid: None,
            clash_port: 0,
            clash_secret: String::new(),
            connected_since: None,
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
            ui_child: None,
            prev_up_total: 0,
            prev_down_total: 0,
            prev_sample_ms: 0,
        }
    }
}

pub struct Daemon {
    config: Mutex<AppConfig>,
    runtime: Mutex<RuntimeState>,
    tray: Mutex<Option<TrayNotifier>>,
    pub api_port: u16,
    pub api_token: String,
    core_cache: Mutex<Option<(PathBuf, Option<String>)>>,
    adguard_count: Mutex<usize>,
}

impl Daemon {
    pub fn new(api_port: u16, api_token: String) -> Arc<Self> {
        restore_stale_proxy_if_needed();
        set_tun_kill_switch_block(false);
        let config = AppConfig::load();
        let auto_sync_ag = config.settings.adguard_block;
        let auto_sync_rs = config.settings.geosite_rules.clone();
        if config.settings.autostart {
            let _ = set_autostart(true);
        }
        let core_info = find_core_binary().map(|p| {
            let v = core_version(&p);
            (p, v)
        });
        let ag_cnt = count_cached_adguard_domains();
        let d = Arc::new(Self {
            config: Mutex::new(config),
            runtime: Mutex::new(RuntimeState::default()),
            tray: Mutex::new(None),
            api_port,
            api_token,
            core_cache: Mutex::new(core_info),
            adguard_count: Mutex::new(ag_cnt),
        });
        if auto_sync_ag {
            let need_sync = match fs::metadata(adguard_rules_path()).and_then(|m| m.modified()) {
                Ok(t) => t.elapsed().map(|e| e.as_secs() > 86400).unwrap_or(true),
                Err(_) => true,
            };
            if need_sync {
                let d2 = Arc::clone(&d);
                std::thread::spawn(move || {
                    if let Ok(cnt) = sync_adguard_blocklist() {
                        *d2.adguard_count.lock().unwrap() = cnt;
                        d2.push_log(format!("[SingLite] AdGuard DNS: загружено {cnt} доменов"));
                    }
                });
            }
        }
        if !auto_sync_rs.is_empty() {
            let missing: Vec<String> = auto_sync_rs
                .into_iter()
                .filter(|k| {
                    preset_tags_for_key(k)
                        .iter()
                        .any(|(tag, _)| !ruleset_path(tag).is_file())
                })
                .collect();
            if !missing.is_empty() {
                std::thread::spawn(move || {
                    let _ = sync_selected_rulesets(&missing);
                });
            }
        }
        // Background subscription auto-updater
        let d_sub = Arc::clone(&d);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(900));
                let due: Vec<(String, String)> = {
                    let cfg = d_sub.config.lock().unwrap();
                    let default_h = cfg.settings.sub_auto_update_hours;
                    let now = now_unix();
                    cfg.subscriptions
                        .iter()
                        .filter_map(|s| {
                            let hours = s.update_interval_hours.unwrap_or(default_h);
                            if hours == 0 {
                                return None;
                            }
                            let age_s = now.saturating_sub(s.updated_at.unwrap_or(0));
                            if age_s >= (hours as u64) * 3600 {
                                Some((s.id.clone(), s.url.clone()))
                            } else {
                                None
                            }
                        })
                        .collect()
                };
                for (sub_id, url) in due {
                    if let Ok((out, meta)) = fetch_subscription_profiles(&url, &sub_id) {
                        let mut cfg = d_sub.config.lock().unwrap();
                        apply_subscription_update(&mut cfg, &sub_id, out, meta);
                        let _ = cfg.save();
                        d_sub.push_log(format!("[SingLite] Подписка {sub_id} обновлена автоматически"));
                    }
                }
            }
        });
        d
    }

    pub fn set_tray(&self, notifier: TrayNotifier) {
        if let Ok(mut g) = self.tray.lock() {
            *g = Some(notifier);
        }
    }

    fn refresh_tray(&self) {
        if let Ok(g) = self.tray.lock()
            && let Some(n) = g.as_ref()
        {
            n.refresh();
        }
    }

    fn refresh_hotkey(&self, spec: &str) {
        if let Ok(g) = self.tray.lock()
            && let Some(n) = g.as_ref()
        {
            match parse_hotkey(spec) {
                Some((mods, vk)) => n.set_hotkey(mods, vk),
                None => n.set_hotkey(0, 0),
            }
        }
    }

    fn push_log(&self, line: String) {
        if let Ok(mut rt) = self.runtime.lock() {
            if rt.logs.len() >= MAX_LOG_LINES {
                rt.logs.pop_front();
            }
            rt.logs.push_back(line);
        }
    }

    pub fn write_daemon_info(&self) {
        let _ = fs::create_dir_all(data_dir());
        let info = DaemonInfo {
            port: self.api_port,
            token: self.api_token.clone(),
        };
        if let Ok(s) = serde_json::to_string(&info) {
            let _ = fs::write(daemon_info_path(), s);
        }
    }

    pub fn remove_daemon_info(&self) {
        let _ = fs::remove_file(daemon_info_path());
    }

    pub fn spawn_ui(&self) {
        let existing_alive = {
            let mut rt = match self.runtime.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            if let Some(child) = rt.ui_child.as_mut() {
                if matches!(child.try_wait(), Ok(None)) {
                    true
                } else {
                    rt.ui_child = None;
                    false
                }
            } else {
                false
            }
        };

        // Never hold runtime lock across cross-process Win32 ShowWindow/SetForegroundWindow.
        if focus_ui_window() {
            return;
        }

        if existing_alive {
            let stale = self.runtime.lock().ok().and_then(|mut rt| rt.ui_child.take());
            if let Some(mut child) = stale {
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        if let Ok(exe) = std::env::current_exe() {
            let mut cmd = Command::new(exe);
            cmd.arg("--ui")
                .env("SINGLITE_PORT", self.api_port.to_string())
                .env("SINGLITE_TOKEN", &self.api_token);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000);
            }
            if let Ok(child) = cmd.spawn()
                && let Ok(mut rt) = self.runtime.lock()
            {
                rt.ui_child = Some(child);
            }
        }
    }

    fn fail_connect(&self, msg: String) -> Result<(), String> {
        if let Ok(mut rt) = self.runtime.lock() {
            rt.state = ConnState::Disconnected;
            rt.error = Some(msg.clone());
        }
        self.refresh_tray();
        Err(msg)
    }

    pub fn connect(self: &Arc<Self>, profile_id: Option<String>) -> Result<(), String> {
        self.disconnect();

        let core_path = {
            let mut cache = self.core_cache.lock().unwrap();
            if cache.is_none() {
                *cache = find_core_binary().map(|p| {
                    let v = core_version(&p);
                    (p, v)
                });
            }
            cache.as_ref().map(|(p, _)| p.clone())
        };
        let Some(core_path) = core_path else {
            return self.fail_connect(
                "Ядро sing-box.exe не найдено. Нажмите «Установить ядро».".to_string(),
            );
        };

        let (cfg_snapshot, profile) = {
            let mut cfg = self.config.lock().unwrap();
            if let Some(id) = profile_id {
                cfg.active_profile_id = Some(id);
                let _ = cfg.save();
            }
            let prof = cfg.active_profile().cloned();
            (cfg.clone(), prof)
        };
        let Some(profile) = profile else {
            return self.fail_connect("Не выбран активный профиль".to_string());
        };

        if cfg_snapshot.settings.routing_mode == RoutingMode::Whitelist
            && !(cfg_snapshot.settings.proxy_mode == ProxyMode::Tun
                && cfg_snapshot.settings.tun_app_mode == TunAppMode::Whitelist)
            && !has_active_rules(&cfg_snapshot.settings.proxy_rules)
        {
            return self.fail_connect(
                "Режим «Список»: список доменов «Через VPN» пуст — добавьте адреса или выберите «Умный» / «Весь»."
                    .to_string(),
            );
        }

        if cfg_snapshot.settings.proxy_mode == ProxyMode::Tun {
            if cfg_snapshot.settings.tun_app_mode == TunAppMode::Whitelist
                && !has_active_rules(&cfg_snapshot.settings.proxy_apps)
            {
                return self.fail_connect(
                    "Режим TUN (Белый список): добавьте хотя бы один .exe в «Приложения через VPN»."
                        .to_string(),
                );
            }
            if !is_elevated() {
                return self.fail_connect("Для режима TUN требуются права администратора".to_string());
            }
        }

        let missing_rs: Vec<String> = cfg_snapshot
            .settings
            .geosite_rules
            .iter()
            .filter(|k| {
                preset_tags_for_key(k)
                    .iter()
                    .any(|(tag, _)| !ruleset_path(tag).is_file())
            })
            .cloned()
            .collect();
        if !missing_rs.is_empty() {
            let _ = sync_selected_rulesets(&missing_rs);
        }

        let clash_port = pick_free_port();
        let clash_secret = new_id("cs");
        let runtime_json = match build_runtime_config(&cfg_snapshot, &profile, clash_port, &clash_secret) {
            Ok(v) => v,
            Err(e) => return self.fail_connect(e),
        };
        let json_str = match serde_json::to_string_pretty(&runtime_json) {
            Ok(s) => s,
            Err(e) => return self.fail_connect(format!("JSON serialize error: {e}")),
        };

        let cfg_file = runtime_core_config_path();
        if let Err(e) = fs::create_dir_all(data_dir()) {
            return self.fail_connect(format!("data dir error: {e}"));
        }
        if let Err(e) = fs::write(&cfg_file, &json_str) {
            return self.fail_connect(format!("write core config error: {e}"));
        }

        {
            let mut rt = self.runtime.lock().unwrap();
            rt.state = ConnState::Connecting;
            rt.error = None;
            rt.clash_port = clash_port;
            rt.clash_secret = clash_secret;
            rt.prev_up_total = 0;
            rt.prev_down_total = 0;
            rt.prev_sample_ms = 0;
        }
        self.refresh_tray();
        self.push_log(format!("[SingLite] Запуск профиля «{}»...", profile.name));

        let mut cmd = Command::new(&core_path);
        cmd.arg("run")
            .arg("-c")
            .arg(&cfg_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return self.fail_connect(format!("Ошибка запуска sing-box: {e}")),
        };
        let pid = child.id();

        if let Some(stdout) = child.stdout.take() {
            let d = Arc::clone(self);
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    d.push_log(line);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let d = Arc::clone(self);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    d.push_log(line);
                }
            });
        }

        {
            let mut rt = self.runtime.lock().unwrap();
            rt.child = Some(child);
            rt.child_pid = Some(pid);
        }

        // Wait until sing-box either binds local mixed listener (+ WinTun settle in TUN mode) or exits on error
        let is_tun = cfg_snapshot.settings.proxy_mode == ProxyMode::Tun;
        let proxy_addr = std::net::SocketAddr::from(([127, 0, 0, 1], cfg_snapshot.settings.mixed_port));
        let deadline = std::time::Instant::now() + Duration::from_millis(if is_tun { 6000 } else { 2000 });
        let mut crashed: Option<String> = None;
        loop {
            {
                let mut rt = self.runtime.lock().unwrap();
                if let Some(ch) = rt.child.as_mut()
                    && let Ok(Some(status)) = ch.try_wait()
                {
                    rt.child = None;
                    rt.child_pid = None;
                    rt.state = ConnState::Disconnected;
                    let last = rt.logs.back().cloned().unwrap_or_default();
                    let err = format!("sing-box завершился ({status}): {last}");
                    rt.error = Some(err.clone());
                    crashed = Some(err);
                    break;
                }
            }
            if TcpStream::connect_timeout(&proxy_addr, Duration::from_millis(60)).is_ok() {
                // Brief settle so urltest/TUN interface finishes initialization before flipping state to Connected
                std::thread::sleep(Duration::from_millis(if is_tun { 700 } else { 250 }));
                let mut rt = self.runtime.lock().unwrap();
                if let Some(ch) = rt.child.as_mut()
                    && let Ok(Some(status)) = ch.try_wait()
                {
                    rt.child = None;
                    rt.child_pid = None;
                    rt.state = ConnState::Disconnected;
                    let last = rt.logs.back().cloned().unwrap_or_default();
                    let err = format!("sing-box завершился ({status}): {last}");
                    rt.error = Some(err.clone());
                    crashed = Some(err);
                }
                break;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        if let Some(err) = crashed {
            self.refresh_tray();
            return Err(err);
        }

        if cfg_snapshot.settings.proxy_mode == ProxyMode::SystemProxy {
            if let Err(e) = enable_system_proxy(cfg_snapshot.settings.mixed_port) {
                self.disconnect();
                return self.fail_connect(e);
            }
            self.push_log(format!(
                "[SingLite] Системный прокси включён: 127.0.0.1:{}",
                cfg_snapshot.settings.mixed_port
            ));
        } else {
            self.push_log("[SingLite] TUN-интерфейс активен".to_string());
        }

        {
            let mut rt = self.runtime.lock().unwrap();
            rt.state = ConnState::Connected;
            rt.connected_since = Some(now_unix());
        }
        self.refresh_tray();

        // Background watcher for unexpected process exit
        let watcher = Arc::clone(self);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(800));
                let exited = {
                    let mut rt = watcher.runtime.lock().unwrap();
                    if rt.child_pid != Some(pid) {
                        break;
                    }
                    if let Some(ch) = rt.child.as_mut() {
                        match ch.try_wait() {
                            Ok(Some(st)) => {
                                rt.child = None;
                                rt.child_pid = None;
                                rt.state = ConnState::Disconnected;
                                rt.connected_since = None;
                                if !st.success() {
                                    let last = rt.logs.back().cloned().unwrap_or_default();
                                    rt.error = Some(format!("Ядро остановлено ({st}): {last}"));
                                }
                                true
                            }
                            _ => false,
                        }
                    } else {
                        break;
                    }
                };
                if exited {
                    disable_system_proxy();
                    let ks_err = {
                        let cfg = watcher.config.lock().unwrap();
                        cfg.settings.proxy_mode == ProxyMode::Tun && cfg.settings.kill_switch
                    };
                    if ks_err {
                        set_tun_kill_switch_block(true);
                        let mut rt = watcher.runtime.lock().unwrap();
                        rt.error = Some(
                            "Kill Switch: ядро остановилось, трафик заблокирован (нажмите Отключить)"
                                .to_string(),
                        );
                    }
                    watcher.refresh_tray();
                    break;
                }
            }
        });

        Ok(())
    }

    pub fn disconnect(&self) {
        set_tun_kill_switch_block(false);
        let child_to_kill = {
            let mut rt = self.runtime.lock().unwrap();
            let ch = rt.child.take();
            rt.child_pid = None;
            rt.state = ConnState::Disconnected;
            rt.error = None;
            rt.connected_since = None;
            rt.prev_up_total = 0;
            rt.prev_down_total = 0;
            rt.prev_sample_ms = 0;
            ch
        };
        if let Some(mut ch) = child_to_kill {
            let _ = ch.kill();
            let _ = ch.wait();
            // Let Windows release WinTun adapter and local listener cleanly before a rapid reconnect.
            std::thread::sleep(Duration::from_millis(250));
            self.push_log("[SingLite] Подключение остановлено".to_string());
        }
        disable_system_proxy();
        self.refresh_tray();
    }

    fn clash_get(&self, path: &str) -> Option<Value> {
        let (state, port, secret) = {
            let rt = self.runtime.lock().unwrap();
            (rt.state, rt.clash_port, rt.clash_secret.clone())
        };
        if state != ConnState::Connected || port == 0 {
            return None;
        }
        let url = format!("http://127.0.0.1:{port}{path}");
        let agent = ureq::Agent::new_with_config(
            ureq::config::Config::builder()
                .timeout_global(Some(Duration::from_millis(600)))
                .build(),
        );
        let mut r = agent
            .get(&url)
            .header("Authorization", &format!("Bearer {secret}"))
            .call()
            .ok()?;
        let txt = r.body_mut().read_to_string().ok()?;
        serde_json::from_str::<Value>(&txt).ok()
    }

    fn query_clash_traffic(&self) -> Value {
        if let Some(v) = self.clash_get("/connections") {
            let up_total = v.get("uploadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
            let down_total = v.get("downloadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
            let conns = v
                .get("connections")
                .and_then(|x| x.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);

            let (up_bps, down_bps) = {
                let mut rt = self.runtime.lock().unwrap();
                let mut ub = 0u64;
                let mut db = 0u64;
                if rt.prev_sample_ms > 0 && now_ms > rt.prev_sample_ms {
                    let dt_ms = (now_ms - rt.prev_sample_ms) as u64;
                    if dt_ms >= 200 {
                        ub = up_total.saturating_sub(rt.prev_up_total) * 1000 / dt_ms;
                        db = down_total.saturating_sub(rt.prev_down_total) * 1000 / dt_ms;
                    }
                }
                rt.prev_up_total = up_total;
                rt.prev_down_total = down_total;
                rt.prev_sample_ms = now_ms;
                (ub, db)
            };

            return json!({
                "up_bps": up_bps,
                "down_bps": down_bps,
                "up_total": up_total,
                "down_total": down_total,
                "connections": conns
            });
        }

        json!({
            "up_bps": 0,
            "down_bps": 0,
            "up_total": 0,
            "down_total": 0,
            "connections": 0
        })
    }

    fn query_clash_group(&self) -> Value {
        let Some(v) = self.clash_get("/proxies") else {
            return Value::Null;
        };
        let Some(proxies) = v.get("proxies").and_then(|x| x.as_object()) else {
            return Value::Null;
        };
        let sel_now = proxies
            .get("proxy")
            .and_then(|p| p.get("now"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let resolved_tag = if sel_now == "auto" {
            proxies
                .get("auto")
                .and_then(|p| p.get("now"))
                .and_then(|x| x.as_str())
                .unwrap_or("auto")
        } else {
            sel_now
        };
        let active_index = resolved_tag
            .strip_prefix('n')
            .and_then(|s| s.parse::<usize>().ok());
        let mut delays = serde_json::Map::new();
        for (tag, obj) in proxies {
            if tag.starts_with('n')
                && let Some(d) = obj
                    .get("history")
                    .and_then(|h| h.as_array())
                    .and_then(|arr| arr.last())
                    .and_then(|e| e.get("delay"))
                    .and_then(|x| x.as_u64())
                && d > 0
            {
                delays.insert(tag.clone(), json!(d));
            }
        }
        json!({
            "selected": sel_now,
            "active_tag": resolved_tag,
            "active_index": active_index,
            "delays": delays
        })
    }

    fn switch_clash_node(&self, target_tag: &str) -> bool {
        let (state, port, secret) = {
            let rt = self.runtime.lock().unwrap();
            (rt.state, rt.clash_port, rt.clash_secret.clone())
        };
        if state != ConnState::Connected || port == 0 {
            return false;
        }
        let url = format!("http://127.0.0.1:{port}/proxies/proxy");
        let agent = ureq::Agent::new_with_config(
            ureq::config::Config::builder()
                .timeout_global(Some(Duration::from_millis(800)))
                .build(),
        );
        agent
            .put(&url)
            .header("Authorization", &format!("Bearer {secret}"))
            .header("Content-Type", "application/json")
            .send(&json!({"name": target_tag}).to_string())
            .is_ok()
    }

    pub fn shutdown(&self) {
        self.disconnect();
        if let Ok(mut rt) = self.runtime.lock()
            && let Some(mut ui) = rt.ui_child.take()
        {
            let _ = ui.kill();
            let _ = ui.wait();
        }
        self.remove_daemon_info();
    }
}

impl TrayHandler for Daemon {
    fn status(&self) -> (TrayStatus, bool, bool, String) {
        let rt = self.runtime.lock().unwrap();
        let st = match rt.state {
            ConnState::Disconnected => {
                if rt.error.is_some() {
                    TrayStatus::Failed
                } else {
                    TrayStatus::Disconnected
                }
            }
            ConnState::Connecting => TrayStatus::Connecting,
            ConnState::Connected => TrayStatus::Connected,
        };
        drop(rt);
        let cfg = self.config.lock().unwrap();
        let is_tun = cfg.settings.proxy_mode == ProxyMode::Tun;
        let autostart = cfg.settings.autostart;
        let label = cfg
            .active_profile()
            .map(|p| p.name.clone())
            .unwrap_or_default();
        (st, is_tun, autostart, label)
    }

    fn on_open_ui(&self) {
        self.spawn_ui();
    }

    fn on_toggle_connect(&self) {
        let is_disc = self.runtime.lock().unwrap().state == ConnState::Disconnected;
        let port = self.api_port;
        let token = self.api_token.clone();
        std::thread::spawn(move || {
            let path = if is_disc {
                "/api/connect"
            } else {
                "/api/disconnect"
            };
            let _ = post_local_api(port, &token, path, "{}");
        });
    }

    fn on_set_tun(&self, tun: bool) {
        let port = self.api_port;
        let token = self.api_token.clone();
        std::thread::spawn(move || {
            let mode = if tun { "tun" } else { "system_proxy" };
            let _ = post_local_api(
                port,
                &token,
                "/api/mode",
                &format!(r#"{{"proxy_mode":"{mode}"}}"#),
            );
        });
    }

    fn on_toggle_autostart(&self) {
        let next = !self.config.lock().unwrap().settings.autostart;
        let port = self.api_port;
        let token = self.api_token.clone();
        std::thread::spawn(move || {
            let _ = post_local_api(
                port,
                &token,
                "/api/autostart",
                &format!(r#"{{"autostart":{next}}}"#),
            );
        });
    }

    fn on_quit(&self) {
        self.shutdown();
    }
}

pub fn post_local_api(port: u16, token: &str, path: &str, body: &str) -> Result<String, String> {
    let url = format!("http://127.0.0.1:{port}{path}");
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(5)))
            .build(),
    );
    let mut resp = agent
        .post(&url)
        .header("X-SingLite-Token", token)
        .header("Content-Type", "application/json")
        .send(body)
        .map_err(|e| format!("Local API error: {e}"))?;
    resp.body_mut()
        .read_to_string()
        .map_err(|e| format!("Local API read error: {e}"))
}

pub fn notify_existing_instance_to_show_ui() -> bool {
    let Ok(raw) = fs::read_to_string(daemon_info_path()) else {
        return false;
    };
    let Ok(info) = serde_json::from_str::<DaemonInfo>(&raw) else {
        return false;
    };
    post_local_api(info.port, &info.token, "/api/show-ui", "{}").is_ok()
}

pub fn notify_existing_instance_deeplink(uri: &str) -> bool {
    let Ok(raw) = fs::read_to_string(daemon_info_path()) else {
        return false;
    };
    let Ok(info) = serde_json::from_str::<DaemonInfo>(&raw) else {
        return false;
    };
    let ok = post_local_api(
        info.port,
        &info.token,
        "/api/deeplink",
        &json!({ "uri": uri }).to_string(),
    )
    .is_ok();
    let _ = post_local_api(info.port, &info.token, "/api/show-ui", "{}");
    ok
}

pub fn apply_deeplink_on_daemon(daemon: &Arc<Daemon>, uri: &str) -> Result<String, String> {
    let p = std::path::Path::new(uri);
    if p.is_file() {
        let txt = fs::read_to_string(p).map_err(|e| format!("Ошибка чтения файла: {e}"))?;
        let out = import_text(&txt, None)?;
        let count = out.profiles.len();
        let mut cfg = daemon.config.lock().unwrap();
        let first_id = out.profiles.first().map(|pr| pr.id.clone());
        cfg.profiles.extend(out.profiles);
        if cfg.active_profile_id.is_none() {
            cfg.active_profile_id = first_id;
        }
        let _ = cfg.save();
        return Ok(format!("Импортировано из файла: {count}"));
    }
    match parse_deep_link(uri)? {
        DeepLinkAction::ImportSubscription { url, name } => {
            let sub_id = new_id("sub");
            let (out, meta) = fetch_subscription_profiles(&url, &sub_id)?;
            let count = out.profiles.len();
            let sub_name = pick_sub_name(&name, meta.title.as_deref(), &url);
            let mut cfg = daemon.config.lock().unwrap();
            let first_id = out.profiles.first().map(|pr| pr.id.clone());
            cfg.subscriptions.push(Subscription {
                id: sub_id,
                name: sub_name.clone(),
                url,
                updated_at: Some(now_unix()),
                upload_bytes: meta.upload_bytes,
                download_bytes: meta.download_bytes,
                total_bytes: meta.total_bytes,
                expire_ts: meta.expire_ts,
                update_interval_hours: meta.update_interval_hours,
                web_page_url: meta.web_page_url,
            });
            cfg.profiles.extend(out.profiles);
            if cfg.active_profile_id.is_none() {
                cfg.active_profile_id = first_id;
            }
            let _ = cfg.save();
            Ok(format!("Подписка «{sub_name}»: {count}"))
        }
        DeepLinkAction::ImportText(text) => {
            let out = import_text(&text, None)?;
            let count = out.profiles.len();
            let mut cfg = daemon.config.lock().unwrap();
            let first_id = out.profiles.first().map(|pr| pr.id.clone());
            cfg.profiles.extend(out.profiles);
            if cfg.active_profile_id.is_none() {
                cfg.active_profile_id = first_id;
            }
            let _ = cfg.save();
            Ok(format!("Импортировано профилей: {count}"))
        }
    }
}

pub fn start_http_server(daemon: Arc<Daemon>, listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let d = Arc::clone(&daemon);
            std::thread::spawn(move || {
                handle_http_client(d, stream);
            });
        }
    });
}

fn handle_http_client(daemon: Arc<Daemon>, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(&stream);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_path = parts[1];
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let mut content_length: usize = 0;
    let mut token_header = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse().unwrap_or(0);
            } else if kl == "x-singlite-token" {
                token_header = val.to_string();
            }
        }
    }

    if content_length > 8 * 1024 * 1024 {
        send_http(&mut stream, 413, "application/json", r#"{"error":"Payload too large"}"#);
        return;
    }

    let mut body_buf = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body_buf).is_err() {
        return;
    }
    let body = String::from_utf8_lossy(&body_buf).into_owned();

    if path.starts_with("/api/") && token_header != daemon.api_token {
        send_http(&mut stream, 401, "application/json", r#"{"error":"Unauthorized"}"#);
        return;
    }

    let (status, resp_json) = route_api(&daemon, method, path, &body);
    send_http(&mut stream, status, "application/json; charset=utf-8", &resp_json);
}

fn send_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn route_api(daemon: &Arc<Daemon>, method: &str, path: &str, body: &str) -> (u16, String) {
    match (method, path) {
        ("GET", "/api/status") => {
            let cfg = daemon.config.lock().unwrap().clone();
            let (state_str, error, core_pid, connected_since) = {
                let rt = daemon.runtime.lock().unwrap();
                (
                    rt.state.as_str(),
                    rt.error.clone(),
                    rt.child_pid,
                    rt.connected_since,
                )
            };
            let core_info = daemon.core_cache.lock().unwrap().clone();
            let traffic = daemon.query_clash_traffic();
            let group_state = daemon.query_clash_group();
            let adguard_count = *daemon.adguard_count.lock().unwrap();
            let daemon_ram_mb = process_memory_mb(std::process::id()).unwrap_or(0.0);
            let core_ram_mb = core_pid.and_then(process_memory_mb);

            (
                200,
                json!({
                    "status": state_str,
                    "error": error,
                    "is_admin": is_elevated(),
                    "core_installed": core_info.is_some(),
                    "core_path": core_info.as_ref().map(|(p, _)| p.to_string_lossy().into_owned()),
                    "core_version": core_info.and_then(|(_, v)| v),
                    "daemon_ram_mb": (daemon_ram_mb * 10.0).round() / 10.0,
                    "core_ram_mb": core_ram_mb.map(|m| (m * 10.0).round() / 10.0),
                    "connected_since": connected_since,
                    "traffic": traffic,
                    "group_state": group_state,
                    "adguard_count": adguard_count,
                    "config": cfg
                })
                .to_string(),
            )
        }
        ("GET", "/api/ip") => match query_external_ip(daemon) {
            Ok(v) => (200, v.to_string()),
            Err(e) => (400, json!({"error": e}).to_string()),
        },
        ("POST", "/api/connect") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let pid = v
                .get("profile_id")
                .and_then(|x| x.as_str())
                .map(str::to_string);
            match daemon.connect(pid) {
                Ok(()) => (200, r#"{"ok":true}"#.to_string()),
                Err(e) => (400, json!({"error": e}).to_string()),
            }
        }
        ("POST", "/api/disconnect") => {
            daemon.disconnect();
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/mode") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let mode = match v.get("proxy_mode").and_then(|x| x.as_str()) {
                Some("tun") => ProxyMode::Tun,
                _ => ProxyMode::SystemProxy,
            };
            let was_connected = {
                let mut rt = daemon.runtime.lock().unwrap();
                rt.error = None;
                rt.state != ConnState::Disconnected
            };
            {
                let mut cfg = daemon.config.lock().unwrap();
                cfg.settings.proxy_mode = mode;
                if let Err(e) = cfg.save() {
                    return (500, json!({"error": e}).to_string());
                }
            }
            daemon.refresh_tray();
            if was_connected && let Err(e) = daemon.connect(None) {
                return (400, json!({"error": e}).to_string());
            }
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/autostart") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let enabled = v.get("autostart").and_then(|x| x.as_bool()).unwrap_or(false);
            if let Err(e) = set_autostart(enabled) {
                return (400, json!({"error": e}).to_string());
            }
            {
                let mut cfg = daemon.config.lock().unwrap();
                cfg.settings.autostart = enabled;
                if let Err(e) = cfg.save() {
                    return (500, json!({"error": e}).to_string());
                }
            }
            daemon.refresh_tray();
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/config/settings") => {
            let Ok(new_settings) = serde_json::from_str::<crate::config::Settings>(body) else {
                return (400, json!({"error": "Некорректные настройки"}).to_string());
            };
            let autostart_res = set_autostart(new_settings.autostart);
            let uri_handler_res = set_uri_handler(new_settings.uri_handler);
            let new_hotkey = new_settings.hotkey.clone();
            let new_geosite = new_settings.geosite_rules.clone();
            let was_connected =
                daemon.runtime.lock().unwrap().state != ConnState::Disconnected;
            let core_changed = {
                let mut cfg = daemon.config.lock().unwrap();
                let old = &cfg.settings;
                let changed = old.proxy_mode != new_settings.proxy_mode
                    || old.routing_mode != new_settings.routing_mode
                    || old.tun_app_mode != new_settings.tun_app_mode
                    || old.mixed_port != new_settings.mixed_port
                    || old.allow_lan != new_settings.allow_lan
                    || old.dns_preset != new_settings.dns_preset
                    || old.local_dns != new_settings.local_dns
                    || old.direct_rules != new_settings.direct_rules
                    || old.proxy_rules != new_settings.proxy_rules
                    || old.block_rules != new_settings.block_rules
                    || old.direct_apps != new_settings.direct_apps
                    || old.proxy_apps != new_settings.proxy_apps
                    || old.adguard_block != new_settings.adguard_block
                    || old.geosite_rules != new_settings.geosite_rules
                    || old.kill_switch != new_settings.kill_switch;
                cfg.settings = new_settings;
                if let Err(e) = cfg.save() {
                    return (500, json!({"error": e}).to_string());
                }
                changed
            };
            if core_changed {
                daemon.runtime.lock().unwrap().error = None;
            }
            if !new_geosite.is_empty() {
                let missing: Vec<String> = new_geosite
                    .into_iter()
                    .filter(|k| {
                        preset_tags_for_key(k)
                            .iter()
                            .any(|(tag, _)| !ruleset_path(tag).is_file())
                    })
                    .collect();
                if !missing.is_empty() {
                    std::thread::spawn(move || {
                        let _ = sync_selected_rulesets(&missing);
                    });
                }
            }
            daemon.refresh_hotkey(&new_hotkey);
            daemon.refresh_tray();
            if let Err(e) = autostart_res.and(uri_handler_res) {
                return (400, json!({"error": e}).to_string());
            }
            if was_connected && core_changed && let Err(e) = daemon.connect(None) {
                return (400, json!({"error": e}).to_string());
            }
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/profiles/import") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let text = v.get("text").and_then(|x| x.as_str()).unwrap_or("");
            match import_text(text, None) {
                Ok(out) => {
                    let count = out.profiles.len();
                    let mut cfg = daemon.config.lock().unwrap();
                    let first_id = out.profiles.first().map(|p| p.id.clone());
                    cfg.profiles.extend(out.profiles);
                    if cfg.active_profile_id.is_none() {
                        cfg.active_profile_id = first_id;
                    }
                    if let Err(e) = cfg.save() {
                        return (500, json!({"error": e}).to_string());
                    }
                    (200, json!({"ok": true, "added": count, "skipped": out.skipped}).to_string())
                }
                Err(e) => (400, json!({"error": e}).to_string()),
            }
        }
        ("POST", "/api/profiles/save") => {
            let Ok(mut profile) = serde_json::from_str::<Profile>(body) else {
                return (400, json!({"error": "Некорректный формат профиля"}).to_string());
            };
            if profile.id.trim().is_empty() {
                profile.id = new_id("prof");
            }
            let pid = profile.id.clone();
            let was_connected_this = {
                let cfg = daemon.config.lock().unwrap();
                cfg.active_profile_id.as_deref() == Some(pid.as_str())
            } && daemon.runtime.lock().unwrap().state != ConnState::Disconnected;
            {
                let mut cfg = daemon.config.lock().unwrap();
                if let Some(existing) = cfg.profiles.iter_mut().find(|p| p.id == pid) {
                    *existing = profile;
                } else {
                    cfg.profiles.push(profile);
                    if cfg.active_profile_id.is_none() {
                        cfg.active_profile_id = Some(pid.clone());
                    }
                }
                if let Err(e) = cfg.save() {
                    return (500, json!({"error": e}).to_string());
                }
            }
            if was_connected_this && let Err(e) = daemon.connect(None) {
                return (400, json!({"error": e}).to_string());
            }
            (200, json!({"ok": true, "id": pid}).to_string())
        }
        ("POST", "/api/profiles/select") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let Some(id) = v.get("id").and_then(|x| x.as_str()).map(str::to_string) else {
                return (400, json!({"error": "Missing id"}).to_string());
            };
            let was_connected =
                daemon.runtime.lock().unwrap().state != ConnState::Disconnected;
            {
                let mut cfg = daemon.config.lock().unwrap();
                if !cfg.profiles.iter().any(|p| p.id == id) {
                    return (404, json!({"error": "Профиль не найден"}).to_string());
                }
                cfg.active_profile_id = Some(id.clone());
                let _ = cfg.save();
            }
            daemon.refresh_tray();
            if was_connected && let Err(e) = daemon.connect(Some(id)) {
                return (400, json!({"error": e}).to_string());
            }
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/profiles/select-node") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let Some(pid) = v.get("profile_id").and_then(|x| x.as_str()).map(str::to_string) else {
                return (400, json!({"error": "Missing profile_id"}).to_string());
            };
            let node_idx = v.get("node_index").and_then(|x| x.as_i64()).filter(|&n| n >= 0).map(|n| n as usize);
            let (is_active, was_connected) = {
                let mut cfg = daemon.config.lock().unwrap();
                if let Some(idx) = node_idx {
                    cfg.selected_nodes.insert(pid.clone(), idx);
                } else {
                    cfg.selected_nodes.remove(&pid);
                }
                let act = cfg.active_profile_id.as_deref() == Some(pid.as_str());
                let _ = cfg.save();
                let conn = daemon.runtime.lock().unwrap().state == ConnState::Connected;
                (act, conn)
            };
            if is_active && was_connected {
                let target_tag = node_idx.map(|i| format!("n{i}")).unwrap_or_else(|| "auto".to_string());
                if !daemon.switch_clash_node(&target_tag) && let Err(e) = daemon.connect(Some(pid)) {
                    return (400, json!({"error": e}).to_string());
                }
            }
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/profiles/ping-nodes") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let Some(pid) = v.get("id").and_then(|x| x.as_str()) else {
                return (400, json!({"error": "Missing id"}).to_string());
            };
            let nodes_opt = {
                let cfg = daemon.config.lock().unwrap();
                cfg.profiles.iter().find(|p| p.id == pid).and_then(|p| match &p.kind {
                    crate::config::ProfileKind::Group(n) => Some(n.clone()),
                    _ => None,
                })
            };
            let Some(nodes) = nodes_opt else {
                return (200, json!({"results": []}).to_string());
            };
            let results = tcp_ping_nodes(&nodes);
            (200, json!({"results": results}).to_string())
        }
        ("POST", "/api/profiles/delete") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let Some(id) = v.get("id").and_then(|x| x.as_str()) else {
                return (400, json!({"error": "Missing id"}).to_string());
            };
            let mut should_disconnect = false;
            {
                let mut cfg = daemon.config.lock().unwrap();
                cfg.profiles.retain(|p| p.id != id);
                cfg.selected_nodes.remove(id);
                if cfg.active_profile_id.as_deref() == Some(id) {
                    cfg.active_profile_id = cfg.profiles.first().map(|p| p.id.clone());
                    should_disconnect = true;
                }
                let _ = cfg.save();
            }
            if should_disconnect {
                daemon.disconnect();
            }
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/profiles/ping") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let target_id = v.get("id").and_then(|x| x.as_str()).map(str::to_string);
            let profiles: Vec<Profile> = {
                let cfg = daemon.config.lock().unwrap();
                if let Some(tid) = target_id {
                    cfg.profiles.iter().filter(|p| p.id == tid).cloned().collect()
                } else {
                    cfg.profiles.clone()
                }
            };
            let results: HashMap<String, Option<u32>> = std::thread::scope(|s| {
                let handles: Vec<_> = profiles
                    .iter()
                    .map(|p| {
                        let id = p.id.clone();
                        s.spawn(move || (id, tcp_ping(p)))
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            (200, json!({"results": results}).to_string())
        }
        ("POST", "/api/subscriptions/add") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let url = v.get("url").and_then(|x| x.as_str()).unwrap_or("").trim();
            let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").trim();
            if url.is_empty() {
                return (400, json!({"error": "Укажите URL подписки"}).to_string());
            }
            let sub_id = new_id("sub");
            match fetch_subscription_profiles(url, &sub_id) {
                Ok((out, meta)) => {
                    let count = out.profiles.len();
                    let sub_name = pick_sub_name(name, meta.title.as_deref(), url);
                    let mut cfg = daemon.config.lock().unwrap();
                    let first_id = out.profiles.first().map(|p| p.id.clone());
                    cfg.subscriptions.push(Subscription {
                        id: sub_id,
                        name: sub_name,
                        url: url.to_string(),
                        updated_at: Some(now_unix()),
                        upload_bytes: meta.upload_bytes,
                        download_bytes: meta.download_bytes,
                        total_bytes: meta.total_bytes,
                        expire_ts: meta.expire_ts,
                        update_interval_hours: meta.update_interval_hours,
                        web_page_url: meta.web_page_url,
                    });
                    cfg.profiles.extend(out.profiles);
                    if cfg.active_profile_id.is_none() {
                        cfg.active_profile_id = first_id;
                    }
                    let _ = cfg.save();
                    (200, json!({"ok": true, "added": count, "skipped": out.skipped}).to_string())
                }
                Err(e) => (400, json!({"error": e}).to_string()),
            }
        }
        ("POST", "/api/subscriptions/update") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let Some(sub_id) = v.get("id").and_then(|x| x.as_str()).map(str::to_string) else {
                return (400, json!({"error": "Missing id"}).to_string());
            };
            let url = {
                let cfg = daemon.config.lock().unwrap();
                cfg.subscriptions
                    .iter()
                    .find(|s| s.id == sub_id)
                    .map(|s| s.url.clone())
            };
            let Some(url) = url else {
                return (404, json!({"error": "Подписка не найдена"}).to_string());
            };
            match fetch_subscription_profiles(&url, &sub_id) {
                Ok((out, meta)) => {
                    let count = out.profiles.len();
                    let skipped = out.skipped;
                    let mut cfg = daemon.config.lock().unwrap();
                    apply_subscription_update(&mut cfg, &sub_id, out, meta);
                    let _ = cfg.save();
                    (200, json!({"ok": true, "count": count, "skipped": skipped}).to_string())
                }
                Err(e) => (400, json!({"error": e}).to_string()),
            }
        }
        ("POST", "/api/subscriptions/delete") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let Some(sub_id) = v.get("id").and_then(|x| x.as_str()) else {
                return (400, json!({"error": "Missing id"}).to_string());
            };
            let mut should_disconnect = false;
            {
                let mut cfg = daemon.config.lock().unwrap();
                cfg.subscriptions.retain(|s| s.id != sub_id);
                cfg.profiles
                    .retain(|p| p.subscription_id.as_deref() != Some(sub_id));
                if cfg.active_profile_id.as_ref().is_some_and(|aid| {
                    !cfg.profiles.iter().any(|p| &p.id == aid)
                }) {
                    cfg.active_profile_id = cfg.profiles.first().map(|p| p.id.clone());
                    should_disconnect = true;
                }
                let _ = cfg.save();
            }
            if should_disconnect {
                daemon.disconnect();
            }
            (200, r#"{"ok":true}"#.to_string())
        }
        ("GET", "/api/logs") => {
            let lines: Vec<String> = daemon
                .runtime
                .lock()
                .unwrap()
                .logs
                .iter()
                .cloned()
                .collect();
            (200, json!({"lines": lines}).to_string())
        }
        ("POST", "/api/logs/clear") => {
            daemon.runtime.lock().unwrap().logs.clear();
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/core/install") => match install_latest_core() {
            Ok((path, ver)) => {
                *daemon.core_cache.lock().unwrap() = Some((path.clone(), Some(ver.clone())));
                daemon.push_log(format!("[SingLite] Ядро sing-box {ver} установлено"));
                (
                    200,
                    json!({"ok": true, "version": ver, "path": path.to_string_lossy()})
                        .to_string(),
                )
            }
            Err(e) => (400, json!({"error": e}).to_string()),
        },
        ("POST", "/api/core/preview") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let pid = v.get("profile_id").and_then(|x| x.as_str());
            let cfg = daemon.config.lock().unwrap().clone();
            let profile = pid
                .and_then(|id| cfg.profiles.iter().find(|p| p.id == id))
                .or_else(|| cfg.active_profile())
                .cloned();
            let Some(prof) = profile else {
                return (400, json!({"error": "Профиль не выбран"}).to_string());
            };
            match build_runtime_config(&cfg, &prof, 9090, "preview") {
                Ok(val) => (
                    200,
                    json!({"json": serde_json::to_string_pretty(&val).unwrap_or_default()})
                        .to_string(),
                ),
                Err(e) => (400, json!({"error": e}).to_string()),
            }
        }
        ("POST", "/api/elevate") => match relaunch_as_admin() {
            Ok(()) => {
                daemon.disconnect();
                daemon.remove_daemon_info();
                let d = Arc::clone(daemon);
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(80));
                    d.shutdown();
                    if let Ok(g) = d.tray.lock()
                        && let Some(n) = g.as_ref()
                    {
                        n.quit();
                    }
                    std::process::exit(0);
                });
                (200, r#"{"ok":true}"#.to_string())
            }
            Err(e) => (400, json!({"error": e}).to_string()),
        },
        ("POST", "/api/adguard/sync") => match sync_adguard_blocklist() {
            Ok(cnt) => {
                *daemon.adguard_count.lock().unwrap() = cnt;
                daemon.push_log(format!("[SingLite] AdGuard DNS: загружено {cnt} доменов"));
                let should_reload = {
                    let st = daemon.runtime.lock().unwrap().state != ConnState::Disconnected;
                    let ag = daemon.config.lock().unwrap().settings.adguard_block;
                    st && ag
                };
                if should_reload {
                    let _ = daemon.connect(None);
                }
                (200, json!({"ok": true, "count": cnt}).to_string())
            }
            Err(e) => (400, json!({"error": e}).to_string()),
        },
        ("POST", "/api/show-ui") => {
            daemon.spawn_ui();
            (200, r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/app/check-update") => match check_app_update() {
            Ok(v) => (200, v.to_string()),
            Err(e) => (400, json!({"error": e}).to_string()),
        },
        ("POST", "/api/app/update") => match perform_app_update(daemon) {
            Ok(v) => (200, v.to_string()),
            Err(e) => (400, json!({"error": e}).to_string()),
        },
        ("GET", "/api/connections") => {
            let (port, secret) = {
                let rt = daemon.runtime.lock().unwrap();
                (rt.clash_port, rt.clash_secret.clone())
            };
            if port == 0 {
                (200, json!({"connections": []}).to_string())
            } else {
                match query_clash_connections(port, &secret) {
                    Ok(v) => (200, v.to_string()),
                    Err(_) => (200, json!({"connections": []}).to_string()),
                }
            }
        }
        ("POST", "/api/diagnostics") => {
            let (active_profile, core_path, core_ver) = {
                let cfg = daemon.config.lock().unwrap();
                let core = daemon.core_cache.lock().unwrap();
                let (cp, cv) = match core.as_ref() {
                    Some((p, v)) => (Some(p.clone()), v.clone()),
                    None => (None, None),
                };
                (cfg.active_profile().cloned(), cp, cv)
            };
            let v = run_network_diagnostics(
                active_profile.as_ref(),
                is_elevated(),
                core_path.as_deref(),
                core_ver.as_deref(),
            );
            (200, v.to_string())
        }
        ("POST", "/api/rulesets/sync") => {
            let keys = {
                let cfg = daemon.config.lock().unwrap();
                cfg.settings.geosite_rules.clone()
            };
            match sync_selected_rulesets(&keys) {
                Ok(cnt) => (200, json!({"ok": true, "count": cnt}).to_string()),
                Err(e) => (400, json!({"error": e}).to_string()),
            }
        }
        ("POST", "/api/deeplink") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let uri = v.get("uri").and_then(|x| x.as_str()).unwrap_or("");
            match apply_deeplink_on_daemon(daemon, uri) {
                Ok(msg) => (200, json!({"ok": true, "message": msg}).to_string()),
                Err(e) => (400, json!({"error": e}).to_string()),
            }
        }
        ("POST", "/api/quit") => {
            daemon.disconnect();
            daemon.remove_daemon_info();
            let d = Arc::clone(daemon);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(80));
                d.shutdown();
                if let Ok(g) = d.tray.lock()
                    && let Some(n) = g.as_ref()
                {
                    n.quit();
                }
                std::process::exit(0);
            });
            (200, r#"{"ok":true}"#.to_string())
        }
        _ => (404, json!({"error": "Not found"}).to_string()),
    }
}

fn pick_sub_name(explicit: &str, header_title: Option<&str>, url: &str) -> String {
    if !explicit.trim().is_empty() {
        return explicit.trim().to_string();
    }
    if let Some(t) = header_title.map(str::trim).filter(|s| !s.is_empty()) {
        return t.to_string();
    }
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "Подписка".to_string())
}

fn apply_subscription_update(
    cfg: &mut AppConfig,
    sub_id: &str,
    out: ImportOutcome,
    meta: SubHeaderMeta,
) {
    cfg.profiles
        .retain(|p| p.subscription_id.as_deref() != Some(sub_id));
    let first_id = out.profiles.first().map(|p| p.id.clone());
    cfg.profiles.extend(out.profiles);
    if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
        sub.updated_at = Some(now_unix());
        if let Some(t) = meta.title {
            sub.name = t;
        }
        if meta.upload_bytes.is_some() {
            sub.upload_bytes = meta.upload_bytes;
        }
        if meta.download_bytes.is_some() {
            sub.download_bytes = meta.download_bytes;
        }
        if meta.total_bytes.is_some() {
            sub.total_bytes = meta.total_bytes;
        }
        if meta.expire_ts.is_some() {
            sub.expire_ts = meta.expire_ts;
        }
        if meta.update_interval_hours.is_some() {
            sub.update_interval_hours = meta.update_interval_hours;
        }
        if meta.web_page_url.is_some() {
            sub.web_page_url = meta.web_page_url;
        }
    }
    if cfg
        .active_profile_id
        .as_ref()
        .is_some_and(|aid| !cfg.profiles.iter().any(|p| &p.id == aid))
    {
        cfg.active_profile_id = first_id;
    }
}

fn fetch_subscription_profiles(url: &str, sub_id: &str) -> Result<(ImportOutcome, SubHeaderMeta), String> {
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .build(),
    );
    let mut resp = agent
        .get(url)
        .header("User-Agent", "sing-box")
        .call()
        .map_err(|e| format!("Ошибка загрузки подписки: {e}"))?;

    let hdr = |name: &str| -> Option<String> {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let meta = parse_subscription_headers(
        hdr("subscription-userinfo").as_deref(),
        hdr("profile-title").as_deref(),
        hdr("profile-update-interval").as_deref(),
        hdr("profile-web-page-url")
            .or_else(|| hdr("support-url"))
            .as_deref(),
    );

    let body = resp
        .body_mut()
        .with_config()
        .limit(8 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| format!("Ошибка чтения подписки: {e}"))?;

    let outcome = import_text(&body, Some(sub_id))?;
    Ok((outcome, meta))
}

fn query_external_ip(daemon: &Arc<Daemon>) -> Result<Value, String> {
    let (use_proxy, port) = {
        let rt = daemon.runtime.lock().unwrap();
        let cfg = daemon.config.lock().unwrap();
        (
            rt.state == ConnState::Connected && cfg.settings.proxy_mode == ProxyMode::SystemProxy,
            cfg.settings.mixed_port,
        )
    };
    let mut cfg_b = ureq::config::Config::builder().timeout_global(Some(Duration::from_secs(5)));
    if use_proxy
        && let Ok(proxy) = ureq::Proxy::new(&format!("http://127.0.0.1:{port}"))
    {
        cfg_b = cfg_b.proxy(Some(proxy));
    }
    let agent = ureq::Agent::new_with_config(cfg_b.build());
    let attempts = if use_proxy { 3 } else { 1 };
    let mut last_err = String::new();

    for i in 0..attempts {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
        if let Ok(mut resp) = agent
            .get("https://api.country.is/")
            .header("User-Agent", &format!("SingLite/{APP_VERSION}"))
            .call()
            && let Ok(txt) = resp.body_mut().read_to_string()
            && let Ok(v) = serde_json::from_str::<Value>(&txt)
            && let Some(ip) = v.get("ip").and_then(|x| x.as_str())
        {
            let country = v.get("country").and_then(|x| x.as_str()).unwrap_or("").to_string();
            return Ok(json!({ "ip": ip, "country": country }));
        }

        match agent
            .get("https://api.ipify.org/")
            .header("User-Agent", &format!("SingLite/{APP_VERSION}"))
            .call()
        {
            Ok(mut resp) => {
                if let Ok(ip_txt) = resp.body_mut().read_to_string() {
                    return Ok(json!({ "ip": ip_txt.trim(), "country": "" }));
                }
            }
            Err(e) => last_err = format!("IP lookup error: {e}"),
        }
    }
    Err(if last_err.is_empty() {
        "IP lookup failed".to_string()
    } else {
        last_err
    })
}

const GITHUB_APP_REPO: &str = "z7x8c9/SingLite";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

fn parse_semver(s: &str) -> (u64, u64, u64) {
    let clean = s.trim().trim_start_matches(['v', 'V']);
    let core = clean.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    parse_semver(candidate) > parse_semver(current)
}

pub fn cleanup_stale_update_files() {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let _ = fs::remove_file(dir.join("singlite.exe.old"));
        let _ = fs::remove_file(dir.join("singlite.exe.new"));
    }
    let _ = fs::remove_file(data_dir().join("bin").join("sing-box.exe.tmp"));
}

fn check_app_update() -> Result<Value, String> {
    let url = format!("https://api.github.com/repos/{GITHUB_APP_REPO}/releases/latest");
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .http_status_as_error(false)
            .build(),
    );
    let mut resp = agent
        .get(&url)
        .header("User-Agent", &format!("SingLite/{APP_VERSION}"))
        .call()
        .map_err(|e| format!("Не удалось проверить обновления: {e}"))?;

    if resp.status().as_u16() == 404 {
        return Ok(json!({
            "current": APP_VERSION,
            "latest": APP_VERSION,
            "update_available": false,
            "download_url": ""
        }));
    }
    if !resp.status().is_success() {
        return Err(format!("GitHub API вернул HTTP {}", resp.status().as_u16()));
    }

    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("Ошибка чтения ответа GitHub: {e}"))?;
    let v: Value = serde_json::from_str(&body)
        .map_err(|e| format!("Ошибка разбора ответа GitHub: {e}"))?;
    let tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim_start_matches(['v', 'V'])
        .to_string();
    let download_url = v
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|asset| {
                let name = asset.get("name")?.as_str()?.to_ascii_lowercase();
                if name.ends_with(".exe") {
                    asset.get("browser_download_url")?.as_str().map(str::to_string)
                } else {
                    None
                }
            })
        })
        .unwrap_or_default();

    let update_available = !tag.is_empty() && !download_url.is_empty() && is_newer_version(APP_VERSION, &tag);
    Ok(json!({
        "current": APP_VERSION,
        "latest": if tag.is_empty() { APP_VERSION } else { &tag },
        "update_available": update_available,
        "download_url": download_url
    }))
}

fn perform_app_update(daemon: &Arc<Daemon>) -> Result<Value, String> {
    let info = check_app_update()?;
    let avail = info
        .get("update_available")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let latest = info
        .get("latest")
        .and_then(|x| x.as_str())
        .unwrap_or(APP_VERSION)
        .to_string();
    if !avail {
        return Ok(json!({
            "ok": true,
            "updated": false,
            "current": APP_VERSION,
            "latest": latest
        }));
    }
    let dl_url = info
        .get("download_url")
        .and_then(|x| x.as_str())
        .unwrap_or("");

    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(90)))
            .build(),
    );
    let bytes = agent
        .get(dl_url)
        .header("User-Agent", &format!("SingLite/{APP_VERSION}"))
        .call()
        .map_err(|e| format!("Ошибка загрузки обновления: {e}"))?
        .body_mut()
        .with_config()
        .limit(100 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| format!("Ошибка чтения файла обновления: {e}"))?;

    if !bytes.starts_with(b"MZ") {
        return Err("Скачанный файл не является исполняемым образом Windows".to_string());
    }

    let cur_exe = std::env::current_exe().map_err(|e| format!("exe path error: {e}"))?;
    let exe_dir = cur_exe.parent().ok_or("Не определена папка приложения")?;
    let new_path = exe_dir.join("singlite.exe.new");
    let old_path = exe_dir.join("singlite.exe.old");
    fs::write(&new_path, &bytes).map_err(|e| format!("Ошибка записи новой версии: {e}"))?;

    daemon.disconnect();
    daemon.remove_daemon_info();

    let _ = fs::remove_file(&old_path);
    if let Err(e) = fs::rename(&cur_exe, &old_path) {
        let _ = fs::remove_file(&new_path);
        return Err(format!("Не удалось подготовить замену singlite.exe: {e}"));
    }
    if let Err(e) = fs::rename(&new_path, &cur_exe) {
        let _ = fs::rename(&old_path, &cur_exe);
        return Err(format!("Не удалось установить новую версию: {e}"));
    }

    let mut cmd = Command::new(&cur_exe);
    cmd.arg("--updated");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0008); // DETACHED_PROCESS
    }
    if let Err(e) = cmd.spawn() {
        let _ = fs::remove_file(&cur_exe);
        let _ = fs::rename(&old_path, &cur_exe);
        return Err(format!("Не удалось запустить обновлённый SingLite: {e}"));
    }

    let d = Arc::clone(daemon);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(120));
        d.shutdown();
        if let Ok(g) = d.tray.lock()
            && let Some(n) = g.as_ref()
        {
            n.quit();
        }
        std::process::exit(0);
    });

    Ok(json!({
        "ok": true,
        "updated": true,
        "version": latest
    }))
}

#[cfg(test)]
mod tests {
    use super::is_newer_version;

    #[test]
    fn compares_app_semver_cleanly() {
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.1.9", "0.2.0"));
        assert!(!is_newer_version("0.1.0", "v0.1.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
    }
}
