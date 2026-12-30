pub mod commands;
pub mod error;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod ipc_server;
pub mod state;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::{Emitter, Manager};

use crate::state::VaultRuntime;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn restore_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut builder = tauri::Builder::default();

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        builder = builder
            .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
                restore_main_window(app);
            }))
            .plugin(tauri_plugin_autostart::init(
                tauri_plugin_autostart::MacosLauncher::LaunchAgent,
                None,
            ))
            .on_window_event(|window, event| {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    if window.label() == "main" {
                        let _ = window.hide();
                        api.prevent_close();
                    }
                }
            });
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        builder = builder.plugin(tauri_plugin_clipboard_manager::init());
    }

    builder
        .setup(move |app| {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            let runtime = VaultRuntime::new().expect("failed to initialize VaultRuntime");
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let runtime = {
                let data_dir = app
                    .path()
                    .app_data_dir()
                    .expect("failed to resolve mobile app data directory");
                VaultRuntime::for_vault_path(data_dir.join("vault.lvault"))
            };

            let shared_state = Arc::new(Mutex::new(runtime));
            app.manage(Arc::clone(&shared_state));

            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                use std::sync::atomic::Ordering;
                use native_host::ipc::send_ipc_request;
                use native_host::protocol::{IpcCommand, IpcRequest, IPC_PROTOCOL_VERSION};
                use tauri::menu::{Menu, MenuItem};
                use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
                use crate::ipc_server::spawn_ipc_server;

                let open_item = MenuItem::with_id(app, "open", "Open Vault", true, None::<&str>)?;
                let lock_item =
                    MenuItem::with_id(app, "lock", "Lock Vault Now", true, None::<&str>)?;
                let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&open_item, &lock_item, &quit_item])?;

                // Spawn background cross-OS IpcListener for browser extension Native Messaging
                let ipc_shutdown =
                    spawn_ipc_server(Arc::clone(&shared_state), Some(app.handle().clone()))?;
                let quit_endpoint = shared_state
                    .lock()
                    .map(|g| g.socket_endpoint.clone())
                    .ok();

                let tray_state = Arc::clone(&shared_state);
                let quit_shutdown = Arc::clone(&ipc_shutdown);
                let mut tray_builder = TrayIconBuilder::new()
                    .tooltip("Airgap")
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(move |app, event| match event.id.as_ref() {
                        "open" => restore_main_window(app),
                        "lock" => {
                            if let Ok(mut guard) = tray_state.lock() {
                                if guard.lock() {
                                    let status = guard.status();
                                    drop(guard);
                                    let _ = app.emit("vault-state-changed", status);
                                }
                            }
                        }
                        "quit" => {
                            if let Ok(mut guard) = tray_state.lock() {
                                guard.lock();
                            }
                            quit_shutdown.store(true, Ordering::Release);
                            if let Some(ref endpoint) = quit_endpoint {
                                let _ = send_ipc_request(
                                    endpoint,
                                    &IpcRequest {
                                        version: IPC_PROTOCOL_VERSION,
                                        id: None,
                                        command: IpcCommand::Ping,
                                    },
                                );
                            }
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            restore_main_window(tray.app_handle());
                        }
                    });

                if let Some(icon) = app.default_window_icon() {
                    tray_builder = tray_builder.icon(icon.clone());
                }
                let _tray = tray_builder.build(app)?;
            }

            // Spawn 5-second auto-lock watchdog (both desktop and mobile)
            let watchdog_state = Arc::clone(&shared_state);
            let watchdog_app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let locked_status = {
                        let Ok(mut guard) = watchdog_state.lock() else {
                            continue;
                        };
                        if guard.check_auto_lock() {
                            Some(guard.status())
                        } else {
                            None
                        }
                    };
                    if let Some(status) = locked_status {
                        let _ = watchdog_app.emit("vault-state-changed", status);
                    }
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_vault_status,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::list_entries,
            commands::get_entry_details,
            commands::reveal_password,
            commands::copy_password,
            commands::upsert_entry,
            commands::delete_entry,
            commands::rotate_master_password,
            commands::export_encrypted_backup,
            commands::import_encrypted_backup,
            commands::update_auto_lock,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            commands::install_native_hosts,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Airgap application");
}
