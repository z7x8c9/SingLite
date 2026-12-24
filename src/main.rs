#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod custom_ui;
mod daemon;
mod icon;
mod parser;
mod singbox;
mod ui;
mod win;

use crate::config::{crash_log_path, data_dir, new_id};
use crate::daemon::{
    Daemon, apply_deeplink_on_daemon, notify_existing_instance_deeplink,
    notify_existing_instance_to_show_ui, start_http_server,
};
use crate::win::{acquire_single_instance, run_tray_loop};
use std::fs;
use std::net::TcpListener;
use std::sync::Arc;

fn install_crash_hook() {
    std::panic::set_hook(Box::new(|info| {
        let _ = fs::create_dir_all(data_dir());
        let ts = config::now_unix();
        let line = format!("[{ts}] PANIC: {info}\n");
        let _ = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(crash_log_path())
            .and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
    }));
}

fn find_arg_payload(args: &[String]) -> Option<String> {
    args.iter().skip(1).find_map(|a| {
        let t = a.trim();
        if t.is_empty() || t.starts_with("--") {
            return None;
        }
        Some(t.to_string())
    })
}

fn main() {
    install_crash_hook();
    daemon::cleanup_stale_update_files();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--ui") {
        if let Err(e) = ui::run_ui_window() {
            eprintln!("UI error: {e}");
        }
        return;
    }

    let payload_arg = find_arg_payload(&args);
    let updated_launch = args.iter().any(|a| a == "--updated");
    let force_show_ui = args.iter().any(|a| a == "--show-ui");
    let mut guard = acquire_single_instance();
    if guard.is_none() && (updated_launch || force_show_ui) {
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            guard = acquire_single_instance();
            if guard.is_some() {
                break;
            }
        }
    }
    let Some(_guard) = guard else {
        if let Some(uri) = payload_arg.as_deref()
            && notify_existing_instance_deeplink(uri)
        {
            return;
        }
        let _ = notify_existing_instance_to_show_ui();
        return;
    };
    daemon::cleanup_stale_update_files();

    config::migrate_legacy_data_if_needed();

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind local API: {e}");
            return;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let token = new_id("tok");

    let daemon = Daemon::new(port, token);
    daemon.write_daemon_info();
    start_http_server(Arc::clone(&daemon), listener);

    if let Some(uri) = payload_arg {
        let _ = apply_deeplink_on_daemon(&daemon, &uri);
    }

    let start_minimized = args.iter().any(|a| a == "--minimized");
    let (auto_connect, cfg_minimized, autostart, hotkey_spec) = {
        let cfg = config::AppConfig::load();
        (
            cfg.settings.auto_connect,
            cfg.settings.start_minimized,
            cfg.settings.autostart,
            cfg.settings.hotkey.clone(),
        )
    };

    if auto_connect {
        let d = Arc::clone(&daemon);
        std::thread::spawn(move || {
            let _ = d.connect(None);
        });
    }

    // Autostart with Windows always launches into the system tray unless explicitly relaunched to show UI (e.g. UAC elevation).
    if force_show_ui || (!start_minimized && !cfg_minimized && !(autostart && updated_launch)) {
        daemon.spawn_ui();
    }

    let d_for_tray = Arc::clone(&daemon);
    run_tray_loop(d_for_tray, |notifier| {
        if let Some((mods, vk)) = config::parse_hotkey(&hotkey_spec) {
            notifier.set_hotkey(mods, vk);
        }
        daemon.set_tray(notifier);
    });

    daemon.shutdown();
}
