use crate::commands::{map_err, AppState};
use crate::lock::lock_session;
use crate::vault::{EntryKind, ListFilter};
use sealbox_core::vpn::{
    migrate_portals_onto_connections, normalize_connection, normalize_program_path, probe_clients,
    session_may_open, ConnectSession, KnownAccount, VpnConnection, VpnWorkbench,
};
use serde::Serialize;
use std::sync::Mutex;
use tauri::State;

const SETTING_KEY: &str = "vpn_workbench";
#[cfg(not(windows))]
const UNSUPPORTED_PLATFORM: &str = "当前平台只保存 VPN 条目，不启动客户端。";
static CONNECT_SESSION: Mutex<ConnectSession> = Mutex::new(ConnectSession {
    id: 0,
    cancelled: true,
});

#[derive(Serialize)]
pub struct VpnAccountRef {
    pub id: String,
    pub title: String,
    pub account: Option<String>,
    pub url: Option<String>,
    pub alive: bool,
}

#[derive(Serialize)]
pub struct VpnDeskView {
    pub workbench: VpnWorkbench,
    pub accounts: Vec<VpnAccountRef>,
    pub clients: Vec<sealbox_core::vpn::ClientStatus>,
    pub windows: bool,
    pub fill_mode: &'static str,
    pub fill_note: &'static str,
}

fn windows() -> bool {
    cfg!(windows)
}

fn load_workbench(vault: &crate::vault::Vault) -> VpnWorkbench {
    let loaded = vault
        .get_setting(SETTING_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    migrate_portals_onto_connections(loaded)
}

#[tauri::command]
pub fn vpn_workbench_get(state: State<AppState>) -> Result<VpnDeskView, String> {
    let mut session = lock_session(&state.session);
    session.require_unlocked().map_err(map_err)?;
    let vault = session.vault().map_err(map_err)?;
    let workbench = load_workbench(vault);
    let entries = vault
        .list_entries(&ListFilter {
            kind: Some(EntryKind::Vpn),
            ..Default::default()
        })
        .map_err(map_err)?;
    let accounts = entries
        .into_iter()
        .map(|entry| VpnAccountRef {
            id: entry.id,
            title: entry.title,
            account: entry.account,
            url: entry.url,
            alive: true,
        })
        .collect();
    let clients = if windows() {
        probe_clients(|path| std::path::Path::new(path).is_file())
    } else {
        probe_clients(|_| false)
    };
    Ok(VpnDeskView {
        workbench,
        accounts,
        clients,
        windows: windows(),
        fill_mode: "manual",
        fill_note: "现有浏览器扩展不能把一次性授权限定到所选账号、精确标签页和 HTTPS origin，因此不自动填充或提交。请在官方登录页手动登录。",
    })
}

#[tauri::command]
pub fn vpn_workbench_save(
    state: State<AppState>,
    workbench: VpnWorkbench,
) -> Result<VpnWorkbench, String> {
    let raw = serde_json::to_string(&workbench).map_err(|e| e.to_string())?;
    if raw.to_ascii_lowercase().contains("password") || raw.contains("cookie") {
        return Err("VPN 设置不能包含密码或 Cookie".into());
    }
    // 访问入口已退役：保存前先迁移旧绑定，再只保留连接。
    let migrated = migrate_portals_onto_connections(workbench);
    let mut cleaned = VpnWorkbench {
        connections: Vec::new(),
        portals: Vec::new(),
    };
    for connection in migrated.connections {
        let mut connection = normalize_connection(connection).map_err(|err| format!("{err:?}"))?;
        connection.program = normalize_program_path(&connection.program)?;
        if windows()
            && !connection.program.is_empty()
            && !std::path::Path::new(&connection.program).is_file()
        {
            return Err(format!("客户端程序不存在：{}", connection.program));
        }
        cleaned.connections.push(connection);
    }
    let stored = serde_json::to_string(&cleaned).map_err(|e| e.to_string())?;
    let mut session = lock_session(&state.session);
    session.require_unlocked().map_err(map_err)?;
    session
        .vault()
        .map_err(map_err)?
        .set_setting(SETTING_KEY, &stored)
        .map_err(map_err)?;
    Ok(cleaned)
}

#[derive(Serialize)]
pub struct VpnConnectResult {
    pub session_id: u64,
    pub started: bool,
    pub message: String,
}

#[derive(Clone, Copy, Serialize)]
#[cfg_attr(not(windows), allow(dead_code))]
#[serde(rename_all = "snake_case")]
enum VpnRuntimeState {
    Disconnected,
    Connecting,
    Connected,
    ClientRunning,
    Unknown,
    Unavailable,
}

#[derive(Serialize)]
pub struct VpnRuntimeStatus {
    connection_id: String,
    state: VpnRuntimeState,
    message: String,
    can_disconnect: bool,
    can_close: bool,
}

impl VpnRuntimeStatus {
    fn new(connection_id: String, state: VpnRuntimeState, message: impl Into<String>) -> Self {
        Self {
            connection_id,
            state,
            message: message.into(),
            can_disconnect: false,
            can_close: false,
        }
    }
}

fn saved_connections(state: &AppState) -> Result<Vec<VpnConnection>, String> {
    let mut session = lock_session(&state.session);
    session.require_unlocked().map_err(map_err)?;
    Ok(load_workbench(session.vault().map_err(map_err)?).connections)
}

fn saved_connection(state: &AppState, id: &str) -> Result<VpnConnection, String> {
    saved_connections(state)?
        .into_iter()
        .find(|item| item.id == id)
        .ok_or_else(|| "找不到 VPN 连接".into())
}

#[cfg(windows)]
async fn vpn_worker<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|_| "VPN 任务执行失败".into())
}

#[tauri::command]
pub async fn vpn_runtime_status(
    state: State<'_, AppState>,
) -> Result<Vec<VpnRuntimeStatus>, String> {
    let connections = saved_connections(&state)?;
    #[cfg(windows)]
    return vpn_worker(move || runtime::statuses(connections)).await;
    #[cfg(not(windows))]
    Ok(connections
        .into_iter()
        .map(|item| {
            VpnRuntimeStatus::new(item.id, VpnRuntimeState::Unavailable, UNSUPPORTED_PLATFORM)
        })
        .collect())
}

#[tauri::command]
pub async fn vpn_connect(
    state: State<'_, AppState>,
    connection_id: String,
    account_id: Option<String>,
) -> Result<VpnConnectResult, String> {
    let connection = saved_connection(&state, &connection_id)?;
    let credentials = match account_id.as_deref().map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => Some(load_vpn_credentials(&state, id)?),
        None => None,
    };
    let session_id = {
        let mut current = CONNECT_SESSION.lock().map_err(|_| "VPN 会话不可用")?;
        current.id += 1;
        current.cancelled = false;
        current.id
    };
    #[cfg(windows)]
    let result = vpn_worker(move || runtime::connect(&connection, credentials)).await?;
    #[cfg(not(windows))]
    let result = {
        let _ = (connection, credentials);
        Err(UNSUPPORTED_PLATFORM.to_string())
    };
    let (started, message) = match result {
        Ok(message) => (true, message),
        Err(message) => (false, message),
    };
    Ok(VpnConnectResult {
        session_id,
        started,
        message,
    })
}

#[derive(Clone)]
struct VpnCredentials {
    username: String,
    password: zeroize::Zeroizing<String>,
}

fn load_vpn_credentials(state: &AppState, account_id: &str) -> Result<VpnCredentials, String> {
    let mut session = lock_session(&state.session);
    session.require_unlocked().map_err(map_err)?;
    let dek = *session.dek().map_err(map_err)?;
    let vault = session.vault().map_err(map_err)?;
    let entry_account = vault
        .list_entries(&ListFilter {
            kind: Some(EntryKind::Vpn),
            ..Default::default()
        })
        .map_err(map_err)?
        .into_iter()
        .find(|entry| entry.id == account_id)
        .and_then(|entry| entry.account)
        .unwrap_or_default();
    let payload = vault.get_active_secret(&dek, account_id).map_err(map_err)?;
    match payload {
        crate::vault::SecretPayload::Vpn {
            username,
            password,
            ..
        } => {
            let username = username
                .filter(|value| !value.trim().is_empty())
                .unwrap_or(entry_account)
                .trim()
                .to_string();
            if username.is_empty() {
                return Err("VPN 账号缺少用户名，请在密码库条目里填写账号".into());
            }
            Ok(VpnCredentials {
                username,
                password: zeroize::Zeroizing::new(password),
            })
        }
        _ => Err("所选条目不是 VPN 账号".into()),
    }
}

#[tauri::command]
pub async fn vpn_disconnect(
    state: State<'_, AppState>,
    connection_id: String,
) -> Result<(), String> {
    let connection = saved_connection(&state, &connection_id)?;
    #[cfg(windows)]
    return vpn_worker(move || runtime::disconnect(&connection)).await?;
    #[cfg(not(windows))]
    {
        let _ = connection;
        Err(UNSUPPORTED_PLATFORM.into())
    }
}

#[tauri::command]
pub async fn vpn_close_client(
    state: State<'_, AppState>,
    connection_id: String,
) -> Result<(), String> {
    let connection = saved_connection(&state, &connection_id)?;
    #[cfg(windows)]
    return vpn_worker(move || runtime::close_client(&connection)).await?;
    #[cfg(not(windows))]
    {
        let _ = connection;
        Err(UNSUPPORTED_PLATFORM.into())
    }
}

#[tauri::command]
pub fn vpn_cancel(session_id: u64) -> Result<(), String> {
    let mut current = CONNECT_SESSION.lock().map_err(|_| "VPN 会话不可用")?;
    if current.id == session_id {
        current.cancelled = true;
    }
    Ok(())
}

#[tauri::command]
pub fn vpn_finish_open(session_id: u64) -> Result<(), String> {
    let current = CONNECT_SESSION.lock().map_err(|_| "VPN 会话不可用")?;
    session_may_open(session_id, &current, false).map_err(|err| err.to_string())
}

#[cfg(windows)]
mod runtime {
    use super::{VpnConnection, VpnRuntimeState as Status, VpnRuntimeStatus};
    use sealbox_core::vpn::{candidate_paths, normalize_program_path, VpnClient};
    use serde::Deserialize;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::io::{self, Read};
    use std::os::windows::{io::AsRawHandle, process::CommandExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
    use std::sync::{LazyLock, Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    const TAILSCALE_CLI: &str = r"C:\Program Files\Tailscale\tailscale.exe";
    const OPENVPN_EXE: &str = r"C:\Program Files\OpenVPN Connect\OpenVPNConnect.exe";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const POLL: Duration = Duration::from_millis(25);
    const QUERY_TIMEOUT: Duration = Duration::from_secs(4);
    const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
    const NO_OWNED_GUI: &str = "没有可关闭的 Sealbox 自有客户端进程；请在客户端中操作。";
    const SHARED_TAILSCALE: &str = "所有 Tailscale 卡片共用本机当前隧道，不会切换账号。";

    static CLIENTS: LazyLock<Mutex<HashMap<PathBuf, Child>>> = LazyLock::new(Mutex::default);
    static TAILSCALE_ACTION: Mutex<()> = Mutex::new(());
    static OPENVPN_ACTION: Mutex<()> = Mutex::new(());

    enum Adapter {
        Tailscale { cli: PathBuf, gui: Option<PathBuf> },
        OpenVpn { program: PathBuf },
        Manual { program: PathBuf },
    }

    impl Adapter {
        fn gui(&self) -> Option<&Path> {
            match self {
                Self::Tailscale { gui, .. } => gui.as_deref(),
                Self::OpenVpn { program } | Self::Manual { program } => Some(program),
            }
        }
    }

    fn existing_exe(path: &Path) -> Option<PathBuf> {
        // Canonical paths let cards that point to the same installation share a Child.
        let path = path.canonicalize().ok()?;
        path.is_file().then_some(path)
    }

    fn resolve(connection: &VpnConnection) -> Result<Adapter, String> {
        let configured = normalize_program_path(&connection.program)?;
        let custom = (!configured.is_empty()).then(|| Path::new(&configured));
        if connection.client == VpnClient::Tailscale {
            let cli_path = match custom {
                Some(path) => {
                    if !path.is_file() {
                        return Err("配置的 Tailscale 客户端程序不存在。".into());
                    }
                    path.with_file_name("tailscale.exe")
                }
                None => TAILSCALE_CLI.into(),
            };
            let cli = existing_exe(&cli_path).ok_or(
                "未找到 Tailscale 官方 tailscale.exe。请安装 Tailscale 或选择安装目录中的程序。",
            )?;
            let gui = existing_exe(&cli_path.with_file_name("tailscale-ipn.exe"));
            return Ok(Adapter::Tailscale { cli, gui });
        }

        let program = match custom {
            Some(path) => existing_exe(path).ok_or("配置的客户端程序不存在或不可访问。")?,
            None => candidate_paths(&connection.client)
                .iter()
                .find_map(|path| existing_exe(Path::new(path)))
                .ok_or_else(|| {
                    format!(
                        "未找到已安装的 {}。可在连接设置中指定客户端程序。",
                        connection.client.label()
                    )
                })?,
        };
        // Never forward shortcut switches to a legacy connector or another configured EXE.
        if connection.client == VpnClient::OpenVpnConnect
            && !connection.gateway.trim().is_empty()
            && existing_exe(Path::new(OPENVPN_EXE)).as_ref() == Some(&program)
        {
            Ok(Adapter::OpenVpn { program })
        } else {
            Ok(Adapter::Manual { program })
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum GuiState {
        NotTracked,
        Running,
        Unknown,
    }

    fn gui_state(clients: &mut HashMap<PathBuf, Child>, program: &Path) -> GuiState {
        match clients.get_mut(program).map(Child::try_wait) {
            Some(Ok(None)) => GuiState::Running,
            Some(Err(_)) => GuiState::Unknown,
            Some(Ok(Some(_))) => {
                clients.remove(program);
                GuiState::NotTracked
            }
            None => GuiState::NotTracked,
        }
    }

    fn gui_presence(program: &Path) -> GuiState {
        CLIENTS.lock().map_or(GuiState::Unknown, |mut clients| {
            gui_state(&mut clients, program)
        })
    }

    fn gui_command(program: &Path) -> Command {
        let mut command = Command::new(program);
        if let Some(dir) = program.parent() {
            command.current_dir(dir);
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    fn launch_gui(program: &Path) -> Result<bool, String> {
        let mut clients = CLIENTS.lock().map_err(|_| "客户端进程记录不可用")?;
        match gui_state(&mut clients, program) {
            GuiState::Running => Ok(false),
            GuiState::Unknown => Err("无法确认已启动的客户端进程，请在客户端中操作。".into()),
            GuiState::NotTracked => {
                let child = gui_command(program)
                    .spawn()
                    .map_err(|_| "无法启动客户端程序。")?;
                clients.insert(program.to_owned(), child);
                Ok(true)
            }
        }
    }

    pub(super) fn close_client(connection: &VpnConnection) -> Result<(), String> {
        let adapter = resolve(connection)?;
        let program = adapter.gui().ok_or(NO_OWNED_GUI)?;
        let mut clients = CLIENTS.lock().map_err(|_| "客户端进程记录不可用")?;
        if gui_state(&mut clients, program) != GuiState::Running {
            return Err(NO_OWNED_GUI.into());
        }
        let child = clients.get_mut(program).ok_or(NO_OWNED_GUI)?;
        // Child preserves the original OS handle; never find a process by name or PID.
        child
            .kill()
            .map_err(|_| "无法关闭该客户端进程；它可能已退出。")?;
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    clients.remove(program);
                    return Ok(());
                }
                Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
                _ => return Err("已请求关闭客户端，但尚未确认进程退出。".into()),
            }
        }
    }

    // Peek without waiting for EOF (a GUI or descendant might inherit the write end).
    // The anonymous pipe is owned by this worker, which is its only reader.
    #[link(name = "kernel32")]
    extern "system" {
        fn PeekNamedPipe(
            pipe: *mut c_void,
            buffer: *mut c_void,
            buffer_size: u32,
            bytes_read: *mut u32,
            available: *mut u32,
            bytes_left: *mut u32,
        ) -> i32;
    }

    fn pipe_ready(pipe: &ChildStdout) -> io::Result<usize> {
        let mut available = 0;
        // SAFETY: pipe's handle is live for this call; only `available` is written.
        let ok = unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(available as usize)
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::BrokenPipe {
                Ok(0)
            } else {
                Err(err)
            }
        }
    }

    fn wait_cli(child: &mut Child, timeout: Duration) -> io::Result<(ExitStatus, Vec<u8>)> {
        let deadline = Instant::now() + timeout;
        let mut output = Vec::new();
        let mut buf = [0; 8192];
        loop {
            let exited = child.try_wait()?;
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if let Some(pipe) = &mut child.stdout {
                let ready = pipe_ready(pipe)?;
                if ready != 0 {
                    let len = ready.min(buf.len());
                    let count = pipe.read(&mut buf[..len])?;
                    if output.len() + count > OUTPUT_LIMIT {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if count != 0 {
                        output.extend_from_slice(&buf[..count]);
                        continue;
                    }
                }
            }
            if let Some(status) = exited {
                return Ok((status, output));
            }
            std::thread::sleep(POLL);
        }
    }

    fn run_cli(
        program: &Path,
        args: &[&str],
        timeout: Duration,
        json: bool,
    ) -> io::Result<(ExitStatus, Vec<u8>)> {
        let mut child = gui_command(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(if json { Stdio::piped() } else { Stdio::null() })
            .spawn()?;
        let result = wait_cli(&mut child, timeout);
        if result.is_err() {
            let _ = child.kill(); // Only this invocation; never a service or process tree.
        }
        result
    }

    #[derive(Clone, Copy, Deserialize, PartialEq, Eq, Debug)]
    enum TailscaleState {
        Running,
        Starting,
        Stopped,
        NeedsLogin,
        NeedsMachineAuth,
        #[serde(other)]
        Unknown,
    }

    fn parse_tailscale(output: &[u8]) -> TailscaleState {
        #[derive(Deserialize)]
        struct Response {
            #[serde(rename = "BackendState")]
            backend_state: TailscaleState,
        }
        serde_json::from_slice::<Response>(output)
            .map_or(TailscaleState::Unknown, |response| response.backend_state)
    }

    fn tailscale_state(cli: &Path) -> TailscaleState {
        // Some CLI versions exit nonzero when logged out/stopped but still return JSON.
        run_cli(cli, &["status", "--json"], QUERY_TIMEOUT, true)
            .map_or(TailscaleState::Unknown, |(_, output)| {
                parse_tailscale(&output)
            })
    }

    fn tailscale_status(state: TailscaleState) -> (Status, &'static str, bool) {
        match state {
            TailscaleState::Running => (Status::Connected, "Tailscale 隧道已连接。", true),
            TailscaleState::Starting => (Status::Connecting, "Tailscale 正在启动隧道。", true),
            TailscaleState::Stopped => (Status::Disconnected, "Tailscale 隧道未连接。", false),
            TailscaleState::NeedsLogin => (
                Status::Disconnected,
                "请在 Tailscale 官方客户端登录。",
                false,
            ),
            TailscaleState::NeedsMachineAuth => (
                Status::Connecting,
                "Tailscale 正在等待管理员批准此设备。",
                true,
            ),
            TailscaleState::Unknown => (
                Status::Unknown,
                "无法读取 Tailscale 本机服务的状态。",
                false,
            ),
        }
    }

    fn try_action(gate: &Mutex<()>) -> Result<MutexGuard<'_, ()>, String> {
        gate.try_lock()
            .map_err(|_| "客户端有操作正在执行，请稍后重试。".into())
    }

    fn tailscale_connect(cli: &Path, gui: Option<&Path>) -> Result<String, String> {
        let _action = try_action(&TAILSCALE_ACTION)?;
        // Bring up the official UI before waiting on `up` if it already needs login.
        // Credentials and any URL printed by `up` stay out of Sealbox.
        let login_ui_ready = tailscale_state(cli) == TailscaleState::NeedsLogin
            && gui.is_some_and(|program| launch_gui(program).is_ok());
        if run_cli(
            cli,
            &["up", "--timeout=30s"],
            Duration::from_secs(33),
            false,
        )
        .is_ok_and(|(status, _)| status.success())
        {
            return Ok(format!("Tailscale 已连接。{SHARED_TAILSCALE}"));
        }
        match tailscale_state(cli) {
            TailscaleState::NeedsLogin => {
                let message = format!("请在 Tailscale 官方客户端的托盘菜单中选择登录，并在官方页面完成验证。{SHARED_TAILSCALE}");
                if login_ui_ready || gui.is_some_and(|program| launch_gui(program).is_ok()) {
                    Ok(message)
                } else {
                    Err(format!("请先手动打开 Tailscale。{message}"))
                }
            }
            state @ (TailscaleState::Running
            | TailscaleState::Starting
            | TailscaleState::NeedsMachineAuth) => {
                Ok(format!("{}{SHARED_TAILSCALE}", tailscale_status(state).1))
            }
            _ => Err(format!(
                "Tailscale 未能连接。请在官方客户端检查登录、配置和服务状态。{SHARED_TAILSCALE}"
            )),
        }
    }

    #[derive(Deserialize)]
    struct OpenVpnProfile {
        id: String,
        name: String,
    }

    fn openvpn_profile(output: &[u8], gateway: &str) -> Result<String, &'static str> {
        let profiles: Vec<OpenVpnProfile> =
            serde_json::from_slice(output.strip_prefix(b"\xef\xbb\xbf").unwrap_or(output))
                .map_err(|_| "无法读取 OpenVPN Connect 配置；请确认使用 3.3 或更新版本。")?;
        let mut matches = profiles
            .iter()
            .filter(|profile| profile.id == gateway || profile.name == gateway);
        let matched = matches
            .next()
            .ok_or("未找到匹配的 OpenVPN 配置。请在网关栏填写已导入配置的准确名称或 ID。")?;
        if matches.next().is_some() {
            return Err("匹配到多个 OpenVPN 配置，请在网关栏填写唯一的配置 ID。");
        }
        // Permit only identifier characters in a shortcut argument, not arbitrary CLI text.
        let id = &matched.id;
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
        {
            return Err("OpenVPN Connect 返回了无效的配置 ID。");
        }
        Ok(id.clone())
    }

    fn openvpn_shortcut(program: &Path, gateway: &str, connect: bool) -> Result<(), String> {
        let _action = try_action(&OPENVPN_ACTION)?;
        let (status, output) = run_cli(program, &["--list-profiles"], QUERY_TIMEOUT, true)
            .map_err(|_| "无法列出 OpenVPN Connect 配置，请在官方客户端中确认。")?;
        if !status.success() {
            return Err("无法列出 OpenVPN Connect 配置，请在官方客户端中确认。".into());
        }
        let id = openvpn_profile(&output, gateway.trim())?;
        let arg = if connect {
            "--connect-shortcut"
        } else {
            "--disconnect-shortcut"
        };
        let mut clients = CLIENTS.lock().map_err(|_| "客户端进程记录不可用")?;
        let mut child = gui_command(program)
            .arg(format!("{arg}={id}"))
            .spawn()
            .map_err(|_| "无法向 OpenVPN Connect 发送快捷命令。")?;
        // The shortcut may start a GUI or hand off to an existing GUI. Notice immediate
        // failures, but never wait for a GUI to exit or interpret handoff as tunnel state.
        let deadline = Instant::now() + Duration::from_millis(300);
        loop {
            match child.try_wait() {
                Ok(Some(result)) if result.success() => return Ok(()),
                Ok(Some(_)) | Err(_) => {
                    return Err("OpenVPN Connect 快捷命令未正常完成，请在客户端确认。".into())
                }
                Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
                Ok(None) => break,
            }
        }
        if gui_state(&mut clients, program) == GuiState::NotTracked {
            clients.insert(program.to_owned(), child);
        }
        Ok(())
    }

    pub(super) fn connect(
        connection: &VpnConnection,
        credentials: Option<super::VpnCredentials>,
    ) -> Result<String, String> {
        match resolve(connection)? {
            Adapter::Tailscale { cli, gui } => {
                let _ = credentials;
                tailscale_connect(&cli, gui.as_deref())
            }
            Adapter::OpenVpn { program } => {
                let _ = credentials;
                openvpn_shortcut(&program, &connection.gateway, true)?;
                Ok("已向 OpenVPN Connect 请求连接该配置。请在官方客户端完成登录或 MFA 并确认隧道状态。".into())
            }
            Adapter::Manual { program } => {
                let started = launch_gui(&program)?;
                let client = connection.client.label();
                match credentials {
                    Some(creds) => sangfor_autofill(
                        connection.client.clone(),
                        &program,
                        connection.gateway.trim(),
                        &creds,
                        started,
                    ),
                    None => Ok(if started {
                        format!("已启动 {client}。未绑定账号，请在客户端手动登录。")
                    } else {
                        format!("{client} 已在运行。未绑定账号，请在客户端手动登录。")
                    }),
                }
            }
        }
    }

    fn sangfor_autofill(
        client: VpnClient,
        program: &Path,
        gateway: &str,
        creds: &super::VpnCredentials,
        started: bool,
    ) -> Result<String, String> {
        let label = client.label();
        // Best-effort: focus the client, then type username/password via UI Automation.
        // EasyConnect/aTrust login UIs are Chromium/WebView based and vary by version.
        match autofill::fill_login(program, gateway, &creds.username, creds.password.as_str()) {
            Ok(AutofillResult::Submitted) => Ok(format!(
                "已{}并尝试自动登录 {label}。若出现验证码或 MFA，请在客户端完成。",
                if started { "启动" } else { "切换到" }
            )),
            Ok(AutofillResult::FilledOnly) => Ok(format!(
                "已填入账号密码，但未能确认点击登录。请在 {label} 中确认。"
            )),
            Err(reason) => Err(format!(
                "{}{label} 后自动登录失败：{reason}。请在客户端手动登录。",
                if started { "已启动" } else { "已打开" }
            )),
        }
    }

    #[derive(Clone, Copy)]
    enum AutofillResult {
        Submitted,
        FilledOnly,
    }

    mod autofill {
        use super::*;
        use windows::core::BSTR;
        use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED,
        };
        use windows::Win32::UI::Accessibility::{
            CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationInvokePattern,
            IUIAutomationValuePattern, TreeScope_Descendants, UIA_ButtonControlTypeId,
            UIA_EditControlTypeId, UIA_InvokePatternId, UIA_ValuePatternId,
        };
        use windows::Win32::UI::Input::KeyboardAndMouse::{
            SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
            KEYEVENTF_KEYUP, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_ABSOLUTE,
            MOUSEEVENTF_MOVE, MOUSEINPUT, VIRTUAL_KEY,
        };
        use windows::Win32::Foundation::{POINT, RECT};
        use windows::Win32::Graphics::Gdi::ClientToScreen;
        use windows::Win32::UI::WindowsAndMessaging::{
            EnumChildWindows, EnumWindows, GetClientRect, GetSystemMetrics, GetWindowTextW,
            GetWindowThreadProcessId, IsWindowVisible, SetForegroundWindow, ShowWindow,
            SW_RESTORE, SM_CXSCREEN, SM_CYSCREEN,
        };

        pub(super) fn fill_login(
            program: &Path,
            gateway: &str,
            username: &str,
            password: &str,
        ) -> Result<AutofillResult, String> {
            if username.is_empty() && password.is_empty() {
                return Err("账号和密码都为空".into());
            }
            if username.is_empty() {
                return Err("VPN 账号缺少用户名".into());
            }
            let target = wait_for_window(program, Duration::from_secs(12))?;
            unsafe {
                let _ = ShowWindow(target, SW_RESTORE);
                let _ = SetForegroundWindow(target);
            }
            // aTrust/EasyConnect 登录页是 WebView，窗口出来后控件还要再等一会。
            std::thread::sleep(Duration::from_secs(2));

            // Chromium 内嵌页通常没有可用的 UIA 编辑框，优先走坐标点击。
            if has_chrome_render_child(target) {
                return chromium_fill(target, gateway, username, password);
            }

            let filled = unsafe { try_uia_fill(target, gateway, username, password) };
            match filled {
                Ok(result) => Ok(result),
                Err(_) => chromium_fill(target, gateway, username, password),
            }
        }

        fn has_chrome_render_child(parent: HWND) -> bool {
            struct State {
                found: bool,
            }
            unsafe extern "system" fn proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
                let state = &mut *(lparam.0 as *mut State);
                let mut buf = [0u16; 256];
                let len = windows::Win32::UI::WindowsAndMessaging::GetClassNameW(hwnd, &mut buf);
                if len > 0 {
                    let class = String::from_utf16_lossy(&buf[..len as usize]);
                    if class.contains("Chrome_RenderWidgetHostHWND") {
                        state.found = true;
                        return BOOL(0);
                    }
                }
                BOOL(1)
            }
            let mut state = State { found: false };
            unsafe {
                let _ = EnumChildWindows(parent, Some(proc), LPARAM(&mut state as *mut _ as isize));
            }
            state.found
        }

        fn chromium_fill(
            hwnd: HWND,
            gateway: &str,
            username: &str,
            password: &str,
        ) -> Result<AutofillResult, String> {
            // aTrust 登录页在 Chromium 里，UIA 读不到控件。
            // 真机可用序列：点账号框 → Ctrl+A 输入账号 → Tab → 直接输入密码（不要 Ctrl+A）。
            // 若 Tab 失败时还 Ctrl+A，会把密码写进账号框——这就是用户遇到的 bug。
            force_foreground(hwnd)?;
            let _ = gateway; // 地址通常已由客户端记住；再填会打乱 Tab 顺序。

            click_client_ratio(hwnd, 0.50, 0.48)?;
            std::thread::sleep(Duration::from_millis(250));
            tap_vk_with_mod(0x41, 0x11)?;
            std::thread::sleep(Duration::from_millis(100));
            type_text(username)?;
            std::thread::sleep(Duration::from_millis(350));

            // 真机验证：账号框一次 Tab 就到密码框。不要 Ctrl+A。
            tap_vk(0x09)?;
            std::thread::sleep(Duration::from_millis(300));

            if !password.is_empty() {
                type_text(password)?;
                std::thread::sleep(Duration::from_millis(200));
            }

            press_enter();
            std::thread::sleep(Duration::from_millis(250));
            for (x, y) in [(0.42, 0.68), (0.50, 0.68), (0.42, 0.70)] {
                click_client_ratio(hwnd, x, y)?;
                std::thread::sleep(Duration::from_millis(120));
            }
            std::thread::sleep(Duration::from_millis(400));
            Ok(AutofillResult::Submitted)
        }

        fn force_foreground(hwnd: HWND) -> Result<(), String> {
            unsafe {
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(
                    windows::Win32::UI::WindowsAndMessaging::ASFW_ANY,
                );
                if !SetForegroundWindow(hwnd).as_bool() {
                    click_client_ratio(hwnd, 0.5, 0.2)?;
                    std::thread::sleep(Duration::from_millis(100));
                    let _ = SetForegroundWindow(hwnd);
                }
            }
            Ok(())
        }

        fn click_client_ratio(hwnd: HWND, rx: f64, ry: f64) -> Result<(), String> {
            let mut client = RECT::default();
            unsafe {
                GetClientRect(hwnd, &mut client).map_err(|_| "无法读取客户端窗口区域")?;
            }
            let width = (client.right - client.left).max(1) as f64;
            let height = (client.bottom - client.top).max(1) as f64;
            let mut point = POINT {
                x: (width * rx) as i32,
                y: (height * ry) as i32,
            };
            unsafe {
                if !ClientToScreen(hwnd, &mut point).as_bool() {
                    return Err("无法换算屏幕坐标".into());
                }
                let _ = SetForegroundWindow(hwnd);
            }
            move_click(point.x, point.y)
        }

        fn move_click(x: i32, y: i32) -> Result<(), String> {
            let screen_w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(1) as i64;
            let screen_h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(1) as i64;
            let abs_x = ((x as i64) * 65535 / (screen_w - 1)).clamp(0, 65535) as u32;
            let abs_y = ((y as i64) * 65535 / (screen_h - 1)).clamp(0, 65535) as u32;
            let inputs = [
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: abs_x as i32,
                            dy: abs_y as i32,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                },
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: abs_x as i32,
                            dy: abs_y as i32,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_ABSOLUTE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                },
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: abs_x as i32,
                            dy: abs_y as i32,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_LEFTUP | MOUSEEVENTF_ABSOLUTE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                },
            ];
            unsafe {
                if SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) == 0 {
                    return Err("模拟鼠标点击失败".into());
                }
            }
            Ok(())
        }

        fn wait_for_window(program: &Path, timeout: Duration) -> Result<HWND, String> {
            let needle = program
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("EasyConnect")
                .to_ascii_lowercase();
            let deadline = Instant::now() + timeout;
            loop {
                if let Some(hwnd) = find_window_by_title_hint(&needle) {
                    return Ok(hwnd);
                }
                if Instant::now() >= deadline {
                    return Err("等待客户端登录窗口超时".into());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }

        struct EnumState {
            needle: String,
            found: HWND,
        }

        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let state = &mut *(lparam.0 as *mut EnumState);
            if !IsWindowVisible(hwnd).as_bool() {
                return BOOL(1);
            }
            let mut buf = [0u16; 512];
            let len = GetWindowTextW(hwnd, &mut buf);
            if len <= 0 {
                return BOOL(1);
            }
            let title = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
            if title.contains(&state.needle)
                || title.contains("easyconnect")
                || title.contains("atrust")
                || title.contains("sangfor")
                || title.contains("深信服")
            {
                let mut pid = 0;
                GetWindowThreadProcessId(hwnd, Some(&mut pid));
                if pid != 0 {
                    state.found = hwnd;
                    return BOOL(0);
                }
            }
            BOOL(1)
        }

        fn find_window_by_title_hint(needle: &str) -> Option<HWND> {
            let mut state = EnumState {
                needle: needle.to_string(),
                found: HWND::default(),
            };
            unsafe {
                let _ = EnumWindows(Some(enum_proc), LPARAM(&mut state as *mut _ as isize));
            }
            if state.found.is_invalid() {
                None
            } else {
                Some(state.found)
            }
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum FieldKind {
            Gateway,
            Username,
            Password,
            Other,
        }

        unsafe fn element_text(elem: &IUIAutomationElement) -> String {
            let mut parts = Vec::new();
            if let Ok(name) = elem.CurrentName() {
                parts.push(name.to_string());
            }
            if let Ok(id) = elem.CurrentAutomationId() {
                parts.push(id.to_string());
            }
            if let Ok(help) = elem.CurrentHelpText() {
                parts.push(help.to_string());
            }
            if let Ok(cls) = elem.CurrentClassName() {
                parts.push(cls.to_string());
            }
            parts.join(" ").to_ascii_lowercase()
        }

        unsafe fn classify_edit(elem: &IUIAutomationElement) -> FieldKind {
            let is_password = elem
                .CurrentIsPassword()
                .map(|flag| flag.as_bool())
                .unwrap_or(false);
            if is_password {
                return FieldKind::Password;
            }
            let text = element_text(elem);
            if text.contains("密码")
                || text.contains("password")
                || text.contains("passwd")
                || text.contains("pwd")
            {
                return FieldKind::Password;
            }
            if text.contains("账号")
                || text.contains("用户")
                || text.contains("user")
                || text.contains("account")
                || text.contains("loginname")
            {
                return FieldKind::Username;
            }
            if text.contains("地址")
                || text.contains("网关")
                || text.contains("服务器")
                || text.contains("server")
                || text.contains("gateway")
                || text.contains("host")
                || text.contains("url")
                || text.contains("vpn")
            {
                return FieldKind::Gateway;
            }
            FieldKind::Other
        }

        unsafe fn current_value(elem: &IUIAutomationElement) -> String {
            elem.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                .ok()
                .and_then(|pattern| pattern.CurrentValue().ok())
                .map(|value| value.to_string())
                .unwrap_or_default()
        }

        unsafe fn try_uia_fill(
            hwnd: HWND,
            gateway: &str,
            username: &str,
            password: &str,
        ) -> Result<AutofillResult, String> {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let result = (|| -> Result<AutofillResult, String> {
                let automation: IUIAutomation =
                    CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                        .map_err(|_| "无法初始化 UI Automation")?;
                let root = automation
                    .ElementFromHandle(hwnd)
                    .map_err(|_| "无法读取客户端窗口")?;
                let true_cond = automation
                    .CreateTrueCondition()
                    .map_err(|_| "无法创建 UI 条件")?;
                let all = root
                    .FindAll(TreeScope_Descendants, &true_cond)
                    .map_err(|_| "无法枚举客户端控件")?;
                let count = all.Length().unwrap_or(0);

                let mut edits: Vec<(FieldKind, IUIAutomationElement)> = Vec::new();
                let mut login_buttons: Vec<IUIAutomationElement> = Vec::new();
                for i in 0..count {
                    let Ok(elem) = all.GetElement(i) else { continue };
                    let Ok(control) = elem.CurrentControlType() else { continue };
                    if control == UIA_EditControlTypeId {
                        edits.push((classify_edit(&elem), elem));
                    } else if control == UIA_ButtonControlTypeId {
                        let text = element_text(&elem);
                        if text.contains("登录")
                            || text.contains("登 录")
                            || text.contains("login")
                            || text.contains("sign in")
                            || text.contains("connect")
                        {
                            login_buttons.push(elem);
                        }
                    }
                }
                if edits.is_empty() {
                    return Err("未找到可填写的输入框".into());
                }

                // Prefer classified fields; fall back by common aTrust order: address, user, password.
                let mut gateway_elem = edits
                    .iter()
                    .find(|(kind, _)| *kind == FieldKind::Gateway)
                    .map(|(_, elem)| elem);
                let mut username_elem = edits
                    .iter()
                    .find(|(kind, _)| *kind == FieldKind::Username)
                    .map(|(_, elem)| elem);
                let mut password_elem = edits
                    .iter()
                    .find(|(kind, _)| *kind == FieldKind::Password)
                    .map(|(_, elem)| elem);

                let plain_edits: Vec<&IUIAutomationElement> = edits
                    .iter()
                    .filter(|(kind, _)| *kind != FieldKind::Password)
                    .map(|(_, elem)| elem)
                    .collect();
                if gateway_elem.is_none() && !gateway.is_empty() && plain_edits.len() >= 2 {
                    gateway_elem = Some(plain_edits[0]);
                }
                if username_elem.is_none() {
                    username_elem = if plain_edits.len() >= 2 {
                        Some(plain_edits[1])
                    } else {
                        plain_edits.first().copied()
                    };
                }
                if password_elem.is_none() {
                    password_elem = edits
                        .iter()
                        .find(|(kind, _)| *kind == FieldKind::Password)
                        .map(|(_, elem)| elem)
                        .or_else(|| edits.last().map(|(_, elem)| elem));
                }

                if let (Some(elem), true) = (gateway_elem, !gateway.is_empty()) {
                    let existing = current_value(elem);
                    // 地址已有值时不要反复覆盖，避免抢焦点。
                    if existing.trim().is_empty() || existing.trim() != gateway.trim() {
                        set_value(elem, gateway)?;
                    }
                }
                if let Some(elem) = username_elem {
                    if !username.is_empty() {
                        set_value(elem, username)?;
                    }
                } else if !username.is_empty() {
                    return Err("未找到账号输入框".into());
                }
                if let Some(elem) = password_elem {
                    if !password.is_empty() {
                        set_value(elem, password)?;
                    }
                } else if !password.is_empty() {
                    return Err("未找到密码输入框".into());
                }

                if let Some(button) = login_buttons.first() {
                    click_button(button)?;
                    std::thread::sleep(Duration::from_millis(400));
                    return Ok(AutofillResult::Submitted);
                }
                // 找不到登录按钮时，把焦点放到密码框再回车。
                if let Some(elem) = password_elem {
                    let _ = elem.SetFocus();
                }
                press_enter();
                std::thread::sleep(Duration::from_millis(300));
                Ok(AutofillResult::FilledOnly)
            })();
            CoUninitialize();
            result
        }

        unsafe fn set_value(elem: &IUIAutomationElement, value: &str) -> Result<(), String> {
            let _ = elem.SetFocus();
            std::thread::sleep(Duration::from_millis(80));
            let pattern = elem
                .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                .map_err(|_| "输入框不支持填写")?;
            pattern
                .SetValue(&BSTR::from(value))
                .map_err(|_| "写入输入框失败")?;
            Ok(())
        }

        unsafe fn click_button(elem: &IUIAutomationElement) -> Result<(), String> {
            let _ = elem.SetFocus();
            if let Ok(pattern) =
                elem.GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
            {
                pattern.Invoke().map_err(|_| "点击登录按钮失败")?;
                return Ok(());
            }
            Err("登录按钮不可点击".into())
        }

        fn type_credentials(username: &str, password: &str) -> Result<(), String> {
            // Fallback for clients that expose no ValuePattern: assume focus is on username.
            std::thread::sleep(Duration::from_millis(200));
            if !username.is_empty() {
                // Ctrl+A then type, so we replace instead of appending into a stale field.
                tap_vk_with_mod(0x41, 0x11)?; // Ctrl+A
                type_text(username)?;
            }
            tap_vk(0x09)?; // Tab to password
            if !password.is_empty() {
                tap_vk_with_mod(0x41, 0x11)?;
                type_text(password)?;
            }
            press_enter();
            Ok(())
        }

        fn tap_vk_with_mod(vk: u16, modifier: u16) -> Result<(), String> {
            send_key(VIRTUAL_KEY(modifier), KEYBD_EVENT_FLAGS(0))?;
            send_key(VIRTUAL_KEY(vk), KEYBD_EVENT_FLAGS(0))?;
            send_key(VIRTUAL_KEY(vk), KEYEVENTF_KEYUP)?;
            send_key(VIRTUAL_KEY(modifier), KEYEVENTF_KEYUP)
        }

        fn type_text(text: &str) -> Result<(), String> {
            for ch in text.chars() {
                tap_unicode(ch)?;
            }
            Ok(())
        }

        fn press_enter() {
            let _ = tap_vk(0x0D);
        }

        fn tap_vk(vk: u16) -> Result<(), String> {
            send_key(VIRTUAL_KEY(vk), KEYBD_EVENT_FLAGS(0))?;
            send_key(VIRTUAL_KEY(vk), KEYEVENTF_KEYUP)
        }

        fn tap_unicode(ch: char) -> Result<(), String> {
            let code = ch as u32;
            if code > 0xFFFF {
                return Err("不支持的字符".into());
            }
            unsafe {
                let inputs = [
                    INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(0),
                                wScan: code as u16,
                                dwFlags: windows::Win32::UI::Input::KeyboardAndMouse::KEYEVENTF_UNICODE,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    },
                    INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(0),
                                wScan: code as u16,
                                dwFlags: windows::Win32::UI::Input::KeyboardAndMouse::KEYEVENTF_UNICODE
                                    | KEYEVENTF_KEYUP,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    },
                ];
                if SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) == 0 {
                    return Err("模拟键盘输入失败".into());
                }
            }
            Ok(())
        }

        fn send_key(vk: VIRTUAL_KEY, flags: KEYBD_EVENT_FLAGS) -> Result<(), String> {
            unsafe {
                let mut input = INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: vk,
                            wScan: 0,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                if SendInput(std::slice::from_mut(&mut input), std::mem::size_of::<INPUT>() as i32)
                    == 0
                {
                    return Err("模拟按键失败".into());
                }
            }
            Ok(())
        }
    }

    pub(super) fn disconnect(connection: &VpnConnection) -> Result<(), String> {
        match resolve(connection)? {
            Adapter::Tailscale { cli, .. } => {
                let _action = try_action(&TAILSCALE_ACTION)?;
                if run_cli(&cli, &["down"], QUERY_TIMEOUT, false)
                    .is_ok_and(|(status, _)| status.success())
                {
                    Ok(())
                } else {
                    Err("Tailscale 断开命令未成功，请在官方客户端确认本机隧道状态。".into())
                }
            }
            Adapter::OpenVpn { program } => openvpn_shortcut(&program, &connection.gateway, false),
            Adapter::Manual { .. } => {
                Err("此连接没有可用的隧道控制接口，请在官方客户端断开。".into())
            }
        }
    }

    fn sangfor_tunnel_up(client: VpnClient) -> bool {
        match client {
            VpnClient::EasyConnect | VpnClient::Atrust => adapters::sangfor_up(client),
            _ => false,
        }
    }

    mod adapters {
        use sealbox_core::vpn::VpnClient;
        use windows::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
            GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::Networking::WinSock::AF_UNSPEC;

        pub(super) fn sangfor_up(client: VpnClient) -> bool {
            let needles: &[&str] = match client {
                VpnClient::EasyConnect => &["sangfor ssl vpn", "ssl vpn cs support", "easyconnect"],
                VpnClient::Atrust => &["sangfor atrust", "atrust vnic"],
                _ => return false,
            };
            unsafe { adapter_description_up(needles) }
        }

        unsafe fn adapter_description_up(needles: &[&str]) -> bool {
            let mut size = 0u32;
            let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
            let _ = GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, None, &mut size);
            if size == 0 {
                return false;
            }
            let mut buf = vec![0u8; size as usize];
            let head = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
            if GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(head), &mut size) != 0 {
                return false;
            }
            let mut current = head;
            while !current.is_null() {
                let adapter = &*current;
                let desc = adapter.Description.to_string().unwrap_or_default().to_ascii_lowercase();
                let name = adapter.FriendlyName.to_string().unwrap_or_default().to_ascii_lowercase();
                let matched = needles
                    .iter()
                    .any(|needle| desc.contains(needle) || name.contains(needle));
                // OperStatus 1 = IfOperStatusUp
                if matched && adapter.OperStatus.0 == 1 {
                    return true;
                }
                current = adapter.Next;
            }
            false
        }
    }

    pub(super) fn statuses(connections: Vec<VpnConnection>) -> Vec<VpnRuntimeStatus> {
        if let Ok(mut clients) = CLIENTS.lock() {
            clients.retain(|_, child| !matches!(child.try_wait(), Ok(Some(_))));
        }
        let mut tailscale = None;
        connections.into_iter().map(|connection| {
            let adapter = match resolve(&connection) {
                Ok(adapter) => adapter,
                Err(reason) => return VpnRuntimeStatus::new(connection.id, Status::Unavailable, reason),
            };
            let running = adapter.gui().is_some_and(|program| gui_presence(program) == GuiState::Running);
            let (state, message, can_disconnect) = match adapter {
                Adapter::Tailscale { cli, .. } => {
                    // Windows has one local Tailscale backend regardless of the CLI path.
                    let backend = *tailscale.get_or_insert_with(|| {
                        let preferred = existing_exe(Path::new(TAILSCALE_CLI));
                        tailscale_state(preferred.as_deref().unwrap_or(&cli))
                    });
                    let (state, message, can_disconnect) = tailscale_status(backend);
                    (state, format!("{message}{SHARED_TAILSCALE}"), can_disconnect)
                }
                Adapter::OpenVpn { .. } => (
                    Status::Unknown,
                    "OpenVPN Connect 不提供隧道状态查询。断开命令只针对网关栏指定的配置，请在官方客户端确认。".into(),
                    true,
                ),
                Adapter::Manual { .. } => {
                    let tunnel = sangfor_tunnel_up(connection.client);
                    if tunnel {
                        (
                            Status::Connected,
                            "检测到 Sangfor 虚拟网卡已连接。".into(),
                            false,
                        )
                    } else if running {
                        (
                            Status::ClientRunning,
                            "客户端进程在运行，隧道尚未连接。".into(),
                            false,
                        )
                    } else {
                        (
                            Status::Disconnected,
                            "未检测到已连接的 Sangfor 隧道。".into(),
                            false,
                        )
                    }
                }
            };
            let mut status = VpnRuntimeStatus::new(connection.id, state, message);
            status.can_disconnect = can_disconnect;
            status.can_close = running;
            status
        }).collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn cli_keeps_stdout_on_nonzero_exit() {
            // Built-ins in the installed Windows command processor, not a VPN executable.
            let cmd =
                PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
            let (status, output) = run_cli(
                &cmd,
                &["/d", "/c", "echo", "vpn-fixture&exit", "/b", "7"],
                QUERY_TIMEOUT,
                true,
            )
            .unwrap();
            assert_eq!(status.code(), Some(7));
            assert_eq!(String::from_utf8(output).unwrap().trim(), "vpn-fixture");
        }

        #[test]
        fn tailscale_uses_only_backend_state() {
            use TailscaleState::*;
            for (json, expected) in [
                (
                    r#"{"BackendState":"Running","Self":{"Online":false}}"#,
                    Running,
                ),
                (r#"{"BackendState":"Starting"}"#, Starting),
                (r#"{"BackendState":"Stopped"}"#, Stopped),
                (
                    r#"{"BackendState":"NeedsLogin","AuthURL":"https://login.example/sensitive"}"#,
                    NeedsLogin,
                ),
                (r#"{"BackendState":"NeedsMachineAuth"}"#, NeedsMachineAuth),
                (r#"{"BackendState":"NoState"}"#, Unknown),
                (r#"{"Version":"1.0"}"#, Unknown),
                ("not json", Unknown),
            ] {
                assert_eq!(parse_tailscale(json.as_bytes()), expected);
            }
        }

        #[test]
        fn openvpn_requires_an_exact_unique_name_or_id() {
            let profiles = r#"[
                {"id":"first", "name":"Office", "host":"vpn.example"},
                {"id":"second", "name":"Office", "host":"vpn2.example"},
                {"id":"third", "name":"Remote Office"},
                {"id":"fourth", "name":"third"},
                {"id":"\" --quit", "name":"Invalid"}
            ]"#
            .as_bytes();
            assert_eq!(openvpn_profile(profiles, "first"), Ok("first".into()));
            assert_eq!(
                openvpn_profile(profiles, "Remote Office"),
                Ok("third".into())
            );
            for invalid in ["Office", "third", "office", "vpn.example", "Invalid", ""] {
                assert!(openvpn_profile(profiles, invalid).is_err());
            }
        }
    }
}

#[tauri::command]
pub fn vpn_plan(
    state: State<AppState>,
    portal_id: String,
    reachable: bool,
    explicit_switch: bool,
) -> Result<String, String> {
    let mut session = lock_session(&state.session);
    session.require_unlocked().map_err(map_err)?;
    let vault = session.vault().map_err(map_err)?;
    let workbench = load_workbench(vault);
    let portal = workbench
        .portals
        .iter()
        .find(|item| item.id == portal_id)
        .ok_or("找不到入口")?;
    let entries = vault
        .list_entries(&ListFilter {
            kind: Some(EntryKind::Vpn),
            ..Default::default()
        })
        .map_err(map_err)?;
    let accounts: Vec<KnownAccount> = portal
        .account_ids
        .iter()
        .map(|id| KnownAccount {
            id: id.clone(),
            alive: entries.iter().any(|entry| &entry.id == id),
        })
        .collect();
    let plan = sealbox_core::vpn::plan_access(portal, &accounts, reachable, explicit_switch);
    Ok(format!("{plan:?}"))
}
