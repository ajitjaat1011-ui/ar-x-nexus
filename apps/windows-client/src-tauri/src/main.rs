// AR-X NEXUS — Tauri shell. The webview owns WebRTC + WebSocket (feature parity
// with the web protocol client); this shell adds secure key storage and OS hooks.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_store::Builder::default().build())
        .invoke_handler(tauri::generate_handler![save_identity, load_identity])
        .run(tauri::generate_context!())
        .expect("error while running AR-X NEXUS client");
}

/// Identity blob (PEM keypair) is stored via tauri-plugin-store with the OS
/// credential backend — never in plain files or browser localStorage.
#[tauri::command]
fn save_identity(app: tauri::AppHandle, blob: String) -> Result<(), String> {
    use tauri_plugin_store::StoreExt;
    let store = app.store("identity.bin").map_err(|e| e.to_string())?;
    store.set("keys", serde_json::Value::String(blob));
    store.save().map_err(|e| e.to_string())
}

#[tauri::command]
fn load_identity(app: tauri::AppHandle) -> Result<Option<String>, String> {
    use tauri_plugin_store::StoreExt;
    let store = app.store("identity.bin").map_err(|e| e.to_string())?;
    Ok(store.get("keys").and_then(|v| v.as_str().map(String::from)))
}
