pub use sealbox_core::{
    certificate, crypto, db, http_guard, identity, passphrase_words, redact, sync, totp, vault,
};
pub mod auto_mail;
pub mod auto_sync;
pub mod backup;
pub mod clipboard;
pub mod commands;
pub mod confirm;
pub mod csv_import;
pub mod credential_mcp;
pub mod extension_install;
pub mod fill;
pub mod git_workspace;
pub mod github_api;
pub mod github_mcp;
pub mod http_profiles;
pub mod profile_http;
pub mod lock;
pub mod mcp;
pub mod projects;
pub mod session;
pub mod secure_store;
pub mod transfer;
pub mod zoomkey;
pub mod vpn_desk;
#[cfg(windows)]
mod vpn_native;

use commands::AppState;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Emitter, Manager};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(lock::emergency_lock));
        default_hook(info);
    }));
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        // Only size/position/maximized: the quick and confirm windows are
        // transient overlays that must keep their tauri.conf geometry, so they
        // are excluded explicitly rather than relying on the flag filter.
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_denylist(&["quick", "confirm"])
                .with_state_flags(
                    tauri_plugin_window_state::StateFlags::SIZE
                        | tauri_plugin_window_state::StateFlags::POSITION
                        | tauri_plugin_window_state::StateFlags::MAXIMIZED,
                )
                .build(),
        )
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::home_overview,
            commands::setup_vault,
            commands::unlock_vault,
            commands::list_entries,
            commands::list_counts,
            commands::find_website_duplicates,
            commands::create_entry,
            commands::update_entry,
            commands::delete_entries,
            commands::restore_entries,
            commands::empty_trash,
            commands::pin_entry,
            commands::list_folders,
            commands::create_folder,
            commands::rename_folder,
            commands::delete_folder,
            commands::merge_folders,
            commands::list_tags,
            commands::rename_tag,
            commands::delete_tag,
            commands::merge_tags,
            commands::list_audit,
            commands::copy_secret,
            commands::reveal_secret,
            commands::client_cert_info,
            commands::copy_client_cert,
            commands::update_client_cert_metadata,
            commands::import_client_cert,
            commands::get_notes,
            commands::entry_profile,
            commands::credential_profile_get,
            commands::credential_profile_set,
            commands::credential_profile_reset,
            commands::tick_idle,
            commands::gen_password,
            commands::export_backup,
            commands::import_backup,
            commands::import_csv_preview,
            commands::import_csv_commit,
            commands::backup_inspect,
            commands::backup_restore,
            commands::backup_restore_new,
            commands::backup_export,
            commands::csv_preview,
            commands::csv_commit,
            commands::csv_export,
            commands::settings_get,
            commands::settings_set,
            commands::sync_status,
            commands::sync_save,
            commands::sync_clear,
            commands::sync_now,
            commands::sync_preview,
            commands::sync_commit,
            commands::sync_verify_conditional,
            commands::change_master,
            commands::mcp_status,
            commands::mcp_listen_get,
            commands::mcp_listen_set,
            commands::mcp_start,
            commands::mcp_stop,
            commands::mcp_rotate_token,
            commands::fill_rotate_token,
            commands::reveal_mcp_token,
            commands::reveal_fill_token,
            commands::copy_mcp_token,
            commands::copy_fill_token,
            commands::copy_mcp_snippet,
            commands::fill_open_pairing,
            commands::fill_pairing_status,
            commands::copy_pairing_code,
            commands::copy_extension_path,
            commands::mcp_tools,
            commands::zoomkey_policy_get,
            commands::zoomkey_policy_set,
            commands::zoomkey_candidates,
            commands::zoomkey_test_connection,
            commands::extension_install_status,
            commands::extension_install,
            commands::extension_open_folder,
            commands::extension_open_browser,
            commands::mail_accounts,
            commands::mail_folders,
            commands::mail_list,
            commands::mail_body,
            commands::mail_set_seen,
            commands::mail_delete,
            commands::mail_attachments,
            commands::mail_save_attachment,
            commands::mail_discover,
            commands::mail_test,
            commands::mail_sync,
            commands::mail_unread_count,
            commands::mail_prefetch,
            commands::mail_unread_by_role,
            commands::mail_search,
            projects::project_sources_list,
            projects::project_search_remote,
            projects::project_adopt,
            projects::project_create_local,
            projects::project_list,
            projects::project_list_local,
            projects::project_get,
            projects::project_set_short_name,
            projects::project_bind_customer,
            projects::project_unbind_customer,
            projects::project_add_jira_range,
            projects::project_remove_jira_range,
            projects::project_add_jira_issue,
            projects::project_unbind_jira_issue,
            commands::window_control,
            commands::confirm_payload,
            commands::confirm_respond,
            vpn_desk::vpn_workbench_get,
            vpn_desk::vpn_workbench_save,
            vpn_desk::vpn_connect,
            vpn_desk::vpn_runtime_status,
            vpn_desk::vpn_disconnect,
            vpn_desk::vpn_close_client,
            vpn_desk::vpn_cancel,
            vpn_desk::vpn_finish_open,
            vpn_desk::vpn_plan,
        ])
        .setup(|app| {
            let show_app = app.handle().clone();
            let hide_app = app.handle().clone();
            crate::confirm::set_hooks(
                move |payload| {
                    let payload = payload.clone();
                    let show_app = show_app.clone();
                    let shown = show_app.clone();
                    let _ = show_app.run_on_main_thread(move || {
                        let _ = shown.emit_to("confirm", "confirm-open", payload);
                        if let Some(win) = shown.get_webview_window("confirm") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_always_on_top(true);
                            let _ = win.set_focus();
                        }
                    });
                },
                move || {
                    let hide_app = hide_app.clone();
                    let hidden = hide_app.clone();
                    let _ = hide_app.run_on_main_thread(move || {
                        if let Some(win) = hidden.get_webview_window("confirm") {
                            let _ = win.hide();
                        }
                    });
                },
            );
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                let Some(state) = handle.try_state::<AppState>() else {
                    continue;
                };
                let _ = commands::tick_security(&state);
                crate::auto_sync::tick(&handle, &state);
                crate::auto_mail::tick(&handle, &state);
            });
            let show = MenuItem::with_id(app, "show", "打开", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            // The configured bundle icon is not guaranteed to be available in every
            // `tauri dev` environment (for example when the generated context has no
            // embedded default icon). Do not panic while creating the tray icon: a
            // missing tray icon must not terminate the whole desktop process.
            let mut tray = TrayIconBuilder::new().menu(&menu);
            if let Some(icon) = app.default_window_icon().cloned() {
                tray = tray.icon(icon);
            }
            let _tray = tray
                .show_menu_on_left_click(true)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            let mut startup_hotkey = commands::Settings::default().hotkey;
            if let Some(state) = app.try_state::<AppState>() {
                if let Ok(path) = commands::vault_path_for(app.handle()) {
                    crate::mcp::load_persisted_config(&state.mcp, &path);
                    if let Some(hotkey) = commands::persisted_hotkey(&path) {
                        startup_hotkey = hotkey;
                    }
                }
                let _ = mcp::start(&state.mcp, state.session.clone());
                crate::auto_sync::refresh_from_disk(app.handle(), &state);
                if let Ok(path) = commands::vault_path_for(app.handle()) {
                    if let Ok(vault) = crate::vault::Vault::open(path.to_str().unwrap_or_default()) {
                        crate::auto_mail::refresh_from_vault(&state, &vault);
                    }
                }
            }
            let _ = commands::register_hotkey(app.handle(), &startup_hotkey);
            // The confirmation window inherits this at prompt time; start from
            // whatever the main window state is right now.
            if let Some(main) = app.get_webview_window("main") {
                crate::confirm::set_main_window_hidden(
                    !main.is_visible().unwrap_or(true) || !main.is_focused().unwrap_or(true),
                );
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Track the main window's usability for the confirmation prompt.
            // Hidden to the tray or not focused means the user is elsewhere,
            // so a prompt must wait longer than the 10-minute default.
            if window.label() == "main" {
                match event {
                    tauri::WindowEvent::CloseRequested { .. }
                    | tauri::WindowEvent::Focused(_) => {
                        let hidden = !window.is_visible().unwrap_or(true)
                            || !window.is_focused().unwrap_or(true);
                        crate::confirm::set_main_window_hidden(hidden);
                    }
                    tauri::WindowEvent::Destroyed => {
                        crate::confirm::set_main_window_hidden(true)
                    }
                    _ => {}
                }
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                if window.label() == "confirm" {
                    crate::confirm::on_window_closed();
                }
                let _ = window.hide();
            }
            if window.label() == "quick" {
                if let tauri::WindowEvent::Focused(false) = event {
                    let win = window.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(160));
                        if !win.is_focused().unwrap_or(true) {
                            let _ = win.hide();
                        }
                    });
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
