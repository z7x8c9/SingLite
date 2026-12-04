#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod daemon;
mod icon;
mod parser;
mod singbox;
mod ui;
mod win;

use crate::config::new_id;
use crate::daemon::{
    Daemon, notify_existing_instance_to_show_ui, start_http_server,
};
use crate::win::{acquire_single_instance, run_tray_loop};
use std::net::TcpListener;
use std::sync::Arc;

fn main() {
    daemon::cleanup_stale_update_files();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--ui") {
        if let Err(e) = ui::run_ui_window() {
            eprintln!("UI error: {e}");
        }
        return;
    }

    let updated_launch = args.iter().any(|a| a == "--updated");
    let mut guard = acquire_single_instance();
    if guard.is_none() && updated_launch {
        for _ in 0..30 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            guard = acquire_single_instance();
            if guard.is_some() {
                break;
            }
        }
    }
    let Some(_guard) = guard else {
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

    let start_minimized = args.iter().any(|a| a == "--minimized");
    let (auto_connect, cfg_minimized, hotkey_spec) = {
        let cfg = config::AppConfig::load();
        (
            cfg.settings.auto_connect,
            cfg.settings.start_minimized,
            cfg.settings.hotkey.clone(),
        )
    };

    if auto_connect {
        let d = Arc::clone(&daemon);
        std::thread::spawn(move || {
            let _ = d.connect(None);
        });
    }

    if !start_minimized && !cfg_minimized {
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
