use crate::config::{AppConfig, ProfileKind, ProxyMode, RoutingMode, themes_dir};
use crate::ui::{
    ApiStatus, UiShared, apply_initial_window_chrome, describe_node_parts,
    describe_profile_lang, extract_country_lang, extract_first_emoji_hex, fmt_bytes, fmt_rate,
    format_sub_meta, reload_ui_process, status_lock_variant,
};
use crate::win::{
    apply_padlock_window_icon_variant, capture_screen_qr, copy_to_clipboard, minimize_window,
    open_folder_in_explorer, read_clipboard_text_or_qr, toggle_window_maximize,
};
use serde::Deserialize;
use serde_json::{Value, json};
use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel};
use slint_interpreter::{
    Compiler, ComponentInstance, DiagnosticLevel, SharedString, Struct, Value as IValue,
};
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread;

#[derive(Debug, Clone)]
pub struct CustomThemeMeta {
    pub id: String,
    pub name: String,
    pub author: String,
}

#[derive(Deserialize, Default)]
struct ThemeManifest {
    name: Option<String>,
    author: Option<String>,
}

struct ThreadWaker(thread::Thread);
impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = pin!(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => thread::park(),
        }
    }
}

pub fn list_custom_themes() -> Vec<CustomThemeMeta> {
    let dir = themes_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || !path.join("ui.slint").is_file() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().to_string();
        let manifest: ThemeManifest = fs::read_to_string(path.join("theme.json"))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        out.push(CustomThemeMeta {
            name: manifest.name.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| id.clone()),
            author: manifest.author.unwrap_or_else(|| "Custom".to_string()),
            id,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn ensure_starter_theme() {
    let dir = themes_dir().join("starter");
    let ui_file = dir.join("ui.slint");
    if ui_file.is_file() {
        return;
    }
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let manifest = r#"{
  "name": "Starter Terminal",
  "author": "SingLite"
}
"#;
    let _ = fs::write(dir.join("theme.json"), manifest);
    let _ = fs::write(ui_file, STARTER_THEME_SLINT);
}

pub fn compile_custom_window_from_path(ui_path: &Path) -> Result<ComponentInstance, String> {
    if !ui_path.is_file() {
        return Err(format!("Файл темы не найден: {}", ui_path.display()));
    }
    let mut compiler = Compiler::default();
    if let Some(parent) = ui_path.parent() {
        compiler.set_include_paths(vec![parent.to_path_buf()]);
    }
    let result = block_on(compiler.build_from_path(ui_path));
    if result.has_errors() {
        let errs: Vec<String> = result
            .diagnostics()
            .filter(|d| d.level() == DiagnosticLevel::Error)
            .take(6)
            .map(|d| d.to_string())
            .collect();
        return Err(format!("Ошибка темы: {}", errs.join(" | ")));
    }
    let def = result
        .component("MainWindow")
        .or_else(|| result.components().next())
        .ok_or_else(|| "В ui.slint не найден export component MainWindow".to_string())?;
    def.create().map_err(|e| format!("Ошибка создания окна темы: {e}"))
}

pub fn compile_custom_window(theme_id: &str) -> Result<ComponentInstance, String> {
    let clean = theme_id.trim();
    if clean.is_empty() || clean.contains(['/', '\\', '.']) {
        return Err("Некорректный ID темы".to_string());
    }
    let ui_path = themes_dir().join(clean).join("ui.slint");
    compile_custom_window_from_path(&ui_path)
}

pub fn set_prop_str(inst: &ComponentInstance, name: &str, val: &str) {
    let _ = inst.set_property(name, IValue::String(SharedString::from(val)));
}

pub fn set_prop_bool(inst: &ComponentInstance, name: &str, val: bool) {
    let _ = inst.set_property(name, IValue::Bool(val));
}

pub fn set_prop_i32(inst: &ComponentInstance, name: &str, val: i32) {
    let _ = inst.set_property(name, IValue::Number(val as f64));
}

fn str_val(s: &str) -> IValue {
    IValue::String(SharedString::from(s))
}

fn push_status_to_custom(inst: &ComponentInstance, shared: &Arc<UiShared>, st: &ApiStatus) {
    let en = st.config.settings.lang == "en";
    let conn_code = match st.status.as_str() {
        "connected" => 2,
        "connecting" => 1,
        _ => 0,
    };
    let lock_variant = status_lock_variant(conn_code, st.error.is_some());
    {
        let mut last_v = shared.last_lock_variant.lock().unwrap();
        if *last_v != Some(lock_variant) {
            *last_v = Some(lock_variant);
            apply_padlock_window_icon_variant("SingLite — Custom", lock_variant);
        }
    }
    set_prop_i32(inst, "conn_status", conn_code);
    let st_title = match (conn_code, en) {
        (2, true) => "Connected",
        (2, false) => "Подключён",
        (1, true) => "Connecting…",
        (1, false) => "Подключение…",
        (_, true) => "Disconnected",
        _ => "Отключён",
    };
    set_prop_str(inst, "status_title", st_title);
    set_prop_bool(inst, "en_lang", en);
    set_prop_bool(inst, "dark_mode", st.config.settings.theme == "dark");
    set_prop_bool(inst, "is_tun", st.config.settings.proxy_mode == ProxyMode::Tun);
    set_prop_i32(
        inst,
        "routing_mode",
        match st.config.settings.routing_mode {
            RoutingMode::SmartSplit => 0,
            RoutingMode::Global => 1,
            RoutingMode::Whitelist => 2,
        },
    );
    set_prop_str(inst, "error_text", st.error.as_deref().unwrap_or(""));
    set_prop_str(inst, "speed_down", &fmt_rate(st.traffic.down_bps));
    set_prop_str(inst, "stat_down", &fmt_rate(st.traffic.down_bps));
    set_prop_str(inst, "speed_up", &fmt_rate(st.traffic.up_bps));
    set_prop_str(inst, "stat_up", &fmt_rate(st.traffic.up_bps));
    let total = format!(
        "{} / {}",
        fmt_bytes(st.traffic.down_total),
        fmt_bytes(st.traffic.up_total)
    );
    set_prop_str(inst, "traffic_text", &total);
    set_prop_str(inst, "stat_total", &total);
    set_prop_str(inst, "connections_count", &st.traffic.connections.to_string());
    set_prop_str(inst, "ui_style", &st.config.settings.ui_style);

    if let Some(active) = st.config.active_profile() {
        let (_, clean) = extract_first_emoji_hex(&active.name);
        let t = if clean.is_empty() { active.name.as_str() } else { clean.as_str() };
        set_prop_str(inst, "profile_title", t);
        set_prop_str(inst, "active_profile_name", t);
        let desc = describe_profile_lang(active, en);
        set_prop_str(inst, "profile_sub", &desc);
        set_prop_str(inst, "active_profile_desc", &desc);
    } else {
        set_prop_str(inst, "profile_title", if en { "No profile" } else { "Профиль не выбран" });
    }

    let (ip, cc) = shared.ext_ip_state.lock().unwrap().clone();
    if !ip.is_empty() {
        let label = if cc.is_empty() { ip } else { format!("{ip} · {cc}") };
        set_prop_str(inst, "ext_ip_text", &label);
    }

    let pings = shared.pings.lock().unwrap().clone();
    let expanded = shared.expanded_groups.lock().unwrap().clone();
    let prof_vals: Vec<IValue> = st
        .config
        .profiles
        .iter()
        .map(|p| {
            let (_, clean) = extract_first_emoji_hex(&p.name);
            let title = if clean.is_empty() { p.name.clone() } else { clean };
            let (ping_txt, ping_st) = match pings.get(&p.id) {
                Some(Some(ms)) => (format!("{ms} ms"), 1),
                Some(None) => ("timeout".to_string(), 2),
                None => (String::new(), 0),
            };
            let is_group = matches!(&p.kind, ProfileKind::Group(n) if n.len() > 1);
            let is_exp = is_group && expanded.contains(&p.id);
            let nodes_val: Vec<IValue> = if let ProfileKind::Group(nodes) = &p.kind {
                let sel_idx = st.config.selected_nodes.get(&p.id).copied();
                nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| {
                        let (pr, addr) = describe_node_parts(n);
                        let mut ns = Struct::default();
                        ns.set_field("idx".into(), IValue::Number(i as f64));
                        ns.set_field("title".into(), str_val(&format!("{}. {}", i + 1, pr)));
                        ns.set_field("subtitle".into(), str_val(&addr));
                        ns.set_field("ping_text".into(), str_val(""));
                        ns.set_field("ping_state".into(), IValue::Number(0.0));
                        ns.set_field("active".into(), IValue::Bool(sel_idx == Some(i)));
                        IValue::Struct(ns)
                    })
                    .collect()
            } else {
                Vec::new()
            };

            let mut s = Struct::default();
            s.set_field("id".into(), str_val(&p.id));
            s.set_field("title".into(), str_val(&title));
            s.set_field("subtitle".into(), str_val(&describe_profile_lang(p, en)));
            s.set_field("country".into(), str_val(extract_country_lang(&p.name, en)));
            s.set_field("ping_text".into(), str_val(&ping_txt));
            s.set_field("ping_state".into(), IValue::Number(ping_st as f64));
            s.set_field(
                "selected".into(),
                IValue::Bool(st.config.active_profile_id.as_deref() == Some(p.id.as_str())),
            );
            s.set_field("has_flag".into(), IValue::Bool(false));
            s.set_field("is_group".into(), IValue::Bool(is_group));
            s.set_field("expanded".into(), IValue::Bool(is_exp));
            s.set_field(
                "nodes".into(),
                IValue::Model(ModelRc::new(VecModel::from(nodes_val))),
            );
            IValue::Struct(s)
        })
        .collect();
    let _ = inst.set_property("profiles", IValue::Model(ModelRc::new(VecModel::from(prof_vals))));

    let sub_vals: Vec<IValue> = st
        .config
        .subscriptions
        .iter()
        .map(|sub| {
            let (meta, iv) = format_sub_meta(sub, en);
            let mut s = Struct::default();
            s.set_field("id".into(), str_val(&sub.id));
            s.set_field("name".into(), str_val(&sub.name));
            s.set_field("url".into(), str_val(&sub.url));
            s.set_field("meta".into(), str_val(&meta));
            s.set_field("interval".into(), str_val(&iv));
            IValue::Struct(s)
        })
        .collect();
    let _ = inst.set_property(
        "subscriptions",
        IValue::Model(ModelRc::new(VecModel::from(sub_vals))),
    );
}

fn custom_toast(inst: &ComponentInstance, msg: &str) {
    set_prop_str(inst, "toast_text", msg);
    set_prop_bool(inst, "toast_visible", true);
    let weak = inst.as_weak();
    let t = Timer::default();
    t.start(
        TimerMode::SingleShot,
        std::time::Duration::from_millis(2600),
        move || {
            if let Some(u) = weak.upgrade() {
                set_prop_bool(&u, "toast_visible", false);
            }
        },
    );
    std::mem::forget(t);
}

fn refresh_custom_async(shared: &Arc<UiShared>, weak: slint::Weak<ComponentInstance>) {
    let sh = Arc::clone(shared);
    std::thread::spawn(move || {
        let st_res = sh
            .api_get("/api/status")
            .and_then(|s| serde_json::from_str::<ApiStatus>(&s).map_err(|e| e.to_string()));
        let ip_res = sh.api_get("/api/ip").ok().and_then(|s| serde_json::from_str::<Value>(&s).ok());
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(inst) = weak.upgrade() {
                if let Some(v) = ip_res
                    && let Some(ip) = v.get("ip").and_then(|x| x.as_str())
                    && !ip.is_empty()
                {
                    let cc = v.get("country").and_then(|x| x.as_str()).unwrap_or("");
                    *sh.ext_ip_state.lock().unwrap() = (ip.to_string(), cc.to_string());
                }
                if let Ok(st) = st_res {
                    *sh.last_status.lock().unwrap() = Some(st.clone());
                    push_status_to_custom(&inst, &sh, &st);
                }
            }
        });
    });
}

pub(crate) fn run_custom_ui_window(
    theme_id: &str,
    shared: &Arc<UiShared>,
    cfg: &AppConfig,
) -> Result<(), String> {
    let inst = compile_custom_window(theme_id)?;
    set_prop_str(&inst, "ui_style", &cfg.settings.ui_style);
    set_prop_bool(&inst, "dark_mode", cfg.settings.theme == "dark");
    set_prop_bool(&inst, "en_lang", cfg.settings.lang == "en");

    let theme_vals: Vec<IValue> = list_custom_themes()
        .into_iter()
        .map(|t| {
            let mut s = Struct::default();
            s.set_field("id".into(), str_val(&t.id));
            s.set_field("name".into(), str_val(&t.name));
            s.set_field("author".into(), str_val(&t.author));
            IValue::Struct(s)
        })
        .collect();
    let _ = inst.set_property(
        "custom_themes",
        IValue::Model(ModelRc::new(VecModel::from(theme_vals))),
    );

    let weak = inst.as_weak();
    let sh = Arc::clone(shared);
    let _ = inst.set_callback("toggle-connect", move |_| {
        let is_disc = sh
            .last_status
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.status == "disconnected")
            .unwrap_or(true);
        let sh2 = Arc::clone(&sh);
        let w2 = weak.clone();
        std::thread::spawn(move || {
            let path = if is_disc { "/api/connect" } else { "/api/disconnect" };
            let res = sh2.api_post(path, &json!({}));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = w2.upgrade() {
                    if let Err(e) = res {
                        custom_toast(&u, &e);
                    }
                    refresh_custom_async(&sh2, w2);
                }
            });
        });
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("set-proxy-mode", move |args| {
        let tun = matches!(args.first(), Some(IValue::Bool(true)));
        let sh2 = Arc::clone(&sh);
        let w2 = weak.clone();
        std::thread::spawn(move || {
            let mode = if tun { "tun" } else { "system_proxy" };
            let _ = sh2.api_post("/api/mode", &json!({"proxy_mode": mode}));
            let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
        });
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("select-profile", move |args| {
        let Some(IValue::String(id)) = args.first() else {
            return IValue::Void;
        };
        let pid = id.to_string();
        let sh2 = Arc::clone(&sh);
        let w2 = weak.clone();
        std::thread::spawn(move || {
            let _ = sh2.api_post("/api/profiles/select", &json!({"id": pid}));
            let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
        });
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("set-ui-style", move |args| {
        let Some(IValue::String(style)) = args.first() else {
            return IValue::Void;
        };
        let st_s = style.to_string();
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
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("set-routing-mode", move |args| {
        if let Some(IValue::Number(m)) = args.first() {
            let mode = match *m as i32 {
                1 => RoutingMode::Global,
                2 => RoutingMode::Whitelist,
                _ => RoutingMode::SmartSplit,
            };
            let body_opt = sh.last_status.lock().unwrap().as_ref().map(|s| {
                let mut next = s.config.settings.clone();
                next.routing_mode = mode;
                next
            });
            if let Some(next) = body_opt {
                let sh2 = Arc::clone(&sh);
                let w2 = weak.clone();
                std::thread::spawn(move || {
                    let _ = sh2.api_post(
                        "/api/config/settings",
                        &serde_json::to_value(&next).unwrap_or(Value::Null),
                    );
                    let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
                });
            }
        }
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("set-theme", move |args| {
        let dark = matches!(args.first(), Some(IValue::Bool(true)));
        if let Some(body) = sh.last_status.lock().unwrap().as_ref().map(|s| {
            let mut next = s.config.settings.clone();
            next.theme = if dark { "dark".into() } else { "light".into() };
            next
        }) {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let _ = sh2.api_post(
                    "/api/config/settings",
                    &serde_json::to_value(&body).unwrap_or(Value::Null),
                );
                let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
            });
        }
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("set-lang", move |args| {
        let en = matches!(args.first(), Some(IValue::Bool(true)));
        if let Some(body) = sh.last_status.lock().unwrap().as_ref().map(|s| {
            let mut next = s.config.settings.clone();
            next.lang = if en { "en".into() } else { "ru".into() };
            next
        }) {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let _ = sh2.api_post(
                    "/api/config/settings",
                    &serde_json::to_value(&body).unwrap_or(Value::Null),
                );
                let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
            });
        }
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("toggle-expand-group", move |args| {
        if let Some(IValue::String(id)) = args.first() {
            let mut set = sh.expanded_groups.lock().unwrap();
            let id_s = id.to_string();
            if !set.remove(&id_s) {
                set.insert(id_s);
            }
            drop(set);
            if let (Some(u), Some(st)) = (weak.upgrade(), sh.last_status.lock().unwrap().clone()) {
                push_status_to_custom(&u, &sh, &st);
            }
        }
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("select-group-node", move |args| {
        if let (Some(IValue::String(pid)), Some(IValue::Number(idx))) =
            (args.first(), args.get(1))
        {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            let pid_s = pid.to_string();
            let idx_i = *idx as i32;
            std::thread::spawn(move || {
                let _ = sh2.api_post(
                    "/api/profiles/select-node",
                    &json!({"profile_id": pid_s, "node_index": idx_i}),
                );
                let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
            });
        }
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("ping-all", move |_| {
        let sh2 = Arc::clone(&sh);
        let w2 = weak.clone();
        std::thread::spawn(move || {
            if let Ok(v) = sh2.api_post("/api/profiles/ping", &json!({}))
                && let Some(map) = v.get("results").and_then(|x| x.as_object())
            {
                let mut g = sh2.pings.lock().unwrap();
                for (k, val) in map {
                    g.insert(k.clone(), val.as_u64().map(|n| n as u32));
                }
            }
            let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
        });
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("import-profiles", move |args| {
        if let Some(IValue::String(txt)) = args.first() {
            let s = txt.to_string();
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/profiles/import", &json!({"text": s}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(_) => custom_toast(&u, "Импортировано"),
                            Err(e) => custom_toast(&u, &e),
                        }
                        refresh_custom_async(&sh2, w2);
                    }
                });
            });
        }
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("add-subscription", move |args| {
        if let (Some(IValue::String(name)), Some(IValue::String(url))) =
            (args.first(), args.get(1))
        {
            let (n, u_s) = (name.to_string(), url.to_string());
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let _ = sh2.api_post("/api/subscriptions/add", &json!({"name": n, "url": u_s}));
                let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
            });
        }
        IValue::Void
    });

    let _ = inst.set_callback("open-themes-dir", |_| {
        open_folder_in_explorer(&themes_dir());
        IValue::Void
    });
    let sh = Arc::clone(shared);
    let _ = inst.set_callback("reload-ui", move |_| {
        reload_ui_process(&sh.port, &sh.token);
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("import-clipboard", move |_| {
        if let Some(txt) = read_clipboard_text_or_qr() {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let res = sh2.api_post("/api/deeplink", &json!({"uri": txt}));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = w2.upgrade() {
                        match res {
                            Ok(v) => custom_toast(&u, v["message"].as_str().unwrap_or("OK")),
                            Err(e) => custom_toast(&u, &e),
                        }
                        refresh_custom_async(&sh2, w2);
                    }
                });
            });
        }
        IValue::Void
    });

    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("import-screen-qr", move |_| {
        if let Some(txt) = capture_screen_qr() {
            let sh2 = Arc::clone(&sh);
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let _ = sh2.api_post("/api/deeplink", &json!({"uri": txt}));
                let _ = slint::invoke_from_event_loop(move || refresh_custom_async(&sh2, w2));
            });
        }
        IValue::Void
    });

    let _ = inst.set_callback("copy-text", |args| {
        if let Some(IValue::String(s)) = args.first() {
            copy_to_clipboard(s.as_str());
        }
        IValue::Void
    });

    let _ = inst.set_callback("minimize-window", |_| {
        minimize_window("SingLite — Custom");
        IValue::Void
    });
    let _ = inst.set_callback("toggle-maximize", |_| {
        toggle_window_maximize("SingLite — Custom");
        IValue::Void
    });
    let weak = inst.as_weak();
    let _ = inst.set_callback("drag-delta", move |args| {
        if let (Some(IValue::Number(dx)), Some(IValue::Number(dy)), Some(u)) =
            (args.first(), args.get(1), weak.upgrade())
        {
            let scale = u.window().scale_factor();
            let pos = u.window().position();
            u.window().set_position(slint::PhysicalPosition::new(
                pos.x + (*dx as f32 * scale).round() as i32,
                pos.y + (*dy as f32 * scale).round() as i32,
            ));
        }
        IValue::Void
    });

    let weak = inst.as_weak();
    let _ = inst.set_callback("hide-to-tray", move |_| {
        if let Some(u) = weak.upgrade() {
            let _ = u.hide();
        }
        let _ = slint::quit_event_loop();
        IValue::Void
    });
    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    let _ = inst.set_callback("quit-app", move |_| {
        if let Some(u) = weak.upgrade() {
            let _ = u.hide();
        }
        let _ = sh.api_post("/api/quit", &json!({}));
        let _ = slint::quit_event_loop();
        IValue::Void
    });
    inst.window().on_close_requested(|| {
        let _ = slint::quit_event_loop();
        slint::CloseRequestResponse::HideWindow
    });

    let poll_timer = Timer::default();
    let sh = Arc::clone(shared);
    let weak = inst.as_weak();
    poll_timer.start(
        TimerMode::Repeated,
        std::time::Duration::from_millis(1200),
        move || refresh_custom_async(&sh, weak.clone()),
    );

    refresh_custom_async(shared, inst.as_weak());
    inst.show().map_err(|e| format!("Custom UI show error: {e}"))?;
    let _init_icon_timer = apply_initial_window_chrome(shared, "SingLite — Custom");
    slint::run_event_loop().map_err(|e| format!("Custom UI loop error: {e}"))?;
    Ok(())
}

const STARTER_THEME_SLINT: &str = r#"export struct GroupNodeItem {
    idx: int,
    title: string,
    subtitle: string,
    ping_text: string,
    ping_state: int,
    active: bool,
}

export struct ProfileItem {
    id: string,
    title: string,
    subtitle: string,
    country: string,
    ping_text: string,
    ping_state: int,
    selected: bool,
    has_flag: bool,
    flag_icon: image,
    is_group: bool,
    expanded: bool,
    nodes: [GroupNodeItem],
}

export struct SubItem {
    id: string,
    name: string,
    url: string,
    meta: string,
    interval: string,
}

export struct ConnItem {
    process: string,
    host: string,
    chain: string,
    traffic: string,
}

export struct CustomThemeItem {
    id: string,
    name: string,
    author: string,
}

component TermBtn inherits Rectangle {
    in property <string> label;
    in property <bool> accent: false;
    callback clicked();
    height: 30px;
    border-radius: 6px;
    border-width: 1px;
    border-color: accent ? #58a6ff : #30363d;
    background: ta.has-hover ? #21262d : (accent ? #1f6feb33 : #161b22);
    HorizontalLayout {
        padding-left: 10px;
        padding-right: 10px;
        Text { text: label; color: #f0f6fc; font-size: 12px; vertical-alignment: center; }
    }
    ta := TouchArea { mouse-cursor: pointer; clicked => { root.clicked(); } }
}

export component MainWindow inherits Window {
    title: "SingLite — Custom Starter";
    preferred-width: 780px;
    preferred-height: 560px;
    background: #0d1117;

    in-out property <int> conn_status: 0;
    in-out property <string> status_title: "Отключён";
    in-out property <string> profile_title: "Профиль не выбран";
    in-out property <string> profile_sub: "";
    in-out property <string> speed_down: "0 KB/s";
    in-out property <string> speed_up: "0 KB/s";
    in-out property <string> traffic_text: "0 MB / 0 MB";
    in-out property <string> connections_count: "0";
    in-out property <string> ext_ip_text: "";
    in-out property <bool> is_tun: false;
    in-out property <int> routing_mode: 0;
    in-out property <[ProfileItem]> profiles: [];
    in-out property <[SubItem]> subscriptions: [];
    in-out property <[ConnItem]> connections: [];
    in-out property <[CustomThemeItem]> custom_themes: [];
    in-out property <string> ui_style: "custom:starter";
    in-out property <string> toast_text: "";
    in-out property <string> logs_text: "";
    in-out property <int> active_tab: 0;

    callback toggle-connect();
    callback set-proxy-mode(bool);
    callback select-profile(string);
    callback set-ui-style(string);
    callback open-themes-dir();
    callback reload-ui();
    callback hide-to-tray();
    callback quit-app();

    VerticalLayout {
        padding: 20px;
        spacing: 14px;

        HorizontalLayout {
            alignment: space-between;
            Text { text: "SINGLITE // TERMINAL SKIN"; color: #58a6ff; font-size: 16px; font-weight: 700; vertical-alignment: center; }
            HorizontalLayout {
                spacing: 8px;
                TermBtn { label: "iOS тема"; clicked => { root.set-ui-style("ios"); } }
                TermBtn { label: "Минимализм"; clicked => { root.set-ui-style("minimal"); } }
                TermBtn { label: "Папка тем"; clicked => { root.open-themes-dir(); } }
                TermBtn { label: "Выйти"; clicked => { root.quit-app(); } }
            }
        }

        Rectangle {
            border-radius: 6px;
            border-width: 1px;
            border-color: conn_status == 2 ? #3fb950 : #30363d;
            background: #161b22;
            HorizontalLayout {
                padding: 14px;
                alignment: space-between;
                VerticalLayout {
                    spacing: 4px;
                    Text { text: root.status_title; color: #f0f6fc; font-size: 18px; font-weight: 700; }
                    Text { text: root.profile_title + " · " + root.speed_down + " / " + root.speed_up; color: #8b949e; font-size: 12px; }
                    if root.ext_ip_text != "" : Text { text: "IP: " + root.ext_ip_text; color: #58a6ff; font-size: 12px; }
                }
                HorizontalLayout {
                    spacing: 8px;
                    VerticalLayout { alignment: center; TermBtn { label: root.is_tun ? "TUN" : "System Proxy"; clicked => { root.set-proxy-mode(!root.is_tun); } } }
                    VerticalLayout {
                        alignment: center;
                        TermBtn {
                            label: root.conn_status == 0 ? "Подключить" : "Отключить";
                            accent: true;
                            clicked => { root.toggle-connect(); }
                        }
                    }
                }
            }
        }

        Text { text: "Профили (" + root.profiles.length + ")"; color: #8b949e; font-size: 12px; }
        Flickable {
            vertical-stretch: 1;
            VerticalLayout {
                alignment: start;
                spacing: 6px;
                for p in root.profiles : Rectangle {
                    height: 44px;
                    border-radius: 6px;
                    background: p.selected ? #1f6feb33 : #161b22;
                    border-width: 1px;
                    border-color: p.selected ? #58a6ff : #30363d;
                    TouchArea { clicked => { root.select-profile(p.id); } }
                    HorizontalLayout {
                        padding-left: 12px;
                        padding-right: 12px;
                        alignment: space-between;
                        Text { text: p.title + " (" + p.subtitle + ")"; color: #f0f6fc; vertical-alignment: center; }
                        Text { text: p.ping_text; color: #3fb950; vertical-alignment: center; }
                    }
                }
            }
        }

        if root.toast_text != "" : Text { text: "> " + root.toast_text; color: #d29922; font-size: 12px; }
    }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn compiles_starter_custom_theme_with_slint_interpreter() {
        let dir = std::env::temp_dir().join(format!(
            "singlite_theme_test_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ui.slint");
        fs::write(&path, STARTER_THEME_SLINT).unwrap();

        let mut compiler = Compiler::default();
        compiler.set_include_paths(vec![dir.clone()]);
        let res = block_on(compiler.build_from_path(&path));
        assert!(!res.has_errors(), "{:?}", res.diagnostics().collect::<Vec<_>>());
        assert!(res.component("MainWindow").is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
