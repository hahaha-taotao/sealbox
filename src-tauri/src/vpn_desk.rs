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
    let account_id = account_id.filter(|id| !id.trim().is_empty());
    let (connection, _generation) = {
        let mut session = lock_session(&state.session);
        session.require_unlocked().map_err(map_err)?;
        let connection = load_workbench(session.vault().map_err(map_err)?)
            .connections
            .into_iter()
            .find(|item| item.id == connection_id)
            .ok_or("找不到 VPN 连接")?;
        if account_id
            .as_ref()
            .is_some_and(|id| !connection.account_ids.contains(id))
        {
            return Err("所选 VPN 账号未绑定到此连接".into());
        }
        (connection, session.generation())
    };
    let session_id = {
        let mut current = CONNECT_SESSION.lock().map_err(|_| "VPN 会话不可用")?;
        current.id += 1;
        current.cancelled = false;
        current.id
    };
    #[cfg(windows)]
    let result = {
        let vault = state.session.clone();
        vpn_worker(move || {
            let request = account_id.as_deref().map(|account_id| NativeLoginRequest {
                connection: &connection,
                account_id,
                vault: &vault,
                generation: _generation,
                session_id,
            });
            runtime::connect(&connection, request)
        })
        .await?
    };
    #[cfg(not(windows))]
    let result = Err(UNSUPPORTED_PLATFORM.to_string());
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

#[cfg(windows)]
struct NativeLoginRequest<'a> {
    connection: &'a VpnConnection,
    account_id: &'a str,
    vault: &'a Mutex<crate::session::Session>,
    generation: u64,
    session_id: u64,
}

#[cfg(windows)]
impl NativeLoginRequest<'_> {
    fn checked_vault<'a>(
        &self,
        session: &'a crate::session::Session,
    ) -> Result<&'a crate::vault::Vault, String> {
        if session.generation() != self.generation
            || !session.is_unlocked()
            || !CONNECT_SESSION
                .lock()
                .is_ok_and(|current| session_may_open(self.session_id, &current, false).is_ok())
        {
            return Err("VPN 自动登录请求已失效".into());
        }
        let vault = session.vault().map_err(map_err)?;
        if !load_workbench(vault)
            .connections
            .iter()
            .any(|item| item == self.connection)
        {
            return Err("VPN 连接或绑定账号已更改".into());
        }
        Ok(vault)
    }

    fn current(&self) -> bool {
        self.checked_vault(&lock_session(self.vault)).is_ok()
    }

    fn submit(
        &self,
        gateway: &crate::vpn_native::Gateway,
        fill_and_submit: &dyn Fn(&str, &str) -> &'static str,
    ) -> Result<&'static str, String> {
        use crate::vault::SecretPayload;
        use crate::vpn_native::Gateway;
        // Unlock and read the active entry only after a verified form is found.
        // No vault or connection lock remains held during cross-process COM calls.
        let payload = {
            let session = lock_session(self.vault);
            let vault = self.checked_vault(&session)?;
            zeroize::Zeroizing::new(
                vault
                    .get_active_secret(session.dek().map_err(map_err)?, self.account_id)
                    .map_err(|_| "所选 VPN 账号已失效")?,
            )
        };
        let SecretPayload::Vpn {
            username: Some(user),
            password,
            login_url,
        } = &*payload
        else {
            return Err("所选条目不是可用的 VPN 账号或缺少用户名".into());
        };
        if user.trim().is_empty()
            || password.is_empty()
            || user.contains('\0')
            || password.contains('\0')
        {
            return Err(String::from("所选 VPN 凭据不完整"));
        }
        if login_url
            .as_deref()
            .filter(|url| !url.trim().is_empty())
            .is_some_and(|url| Gateway::parse(url).as_ref() != Some(gateway))
        {
            return Err("VPN 账号的登录地址与连接网关不匹配".into());
        }
        Ok(fill_and_submit(user.trim(), password))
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
    use super::{NativeLoginRequest, VpnConnection, VpnRuntimeState as Status, VpnRuntimeStatus};
    use crate::vpn_native::{self, Client, Gateway};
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
        launch_gui_with_args(program, &[])
    }

    fn launch_gui_with_args(program: &Path, args: &[&str]) -> Result<bool, String> {
        let mut clients = CLIENTS.lock().map_err(|_| "客户端进程记录不可用")?;
        match gui_state(&mut clients, program) {
            GuiState::Running => Ok(false),
            GuiState::Unknown => Err("无法确认已启动的客户端进程，请在客户端中操作。".into()),
            GuiState::NotTracked => {
                let child = gui_command(program)
                    .args(args)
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
        request: Option<NativeLoginRequest<'_>>,
    ) -> Result<String, String> {
        match resolve(connection)? {
            Adapter::Tailscale { cli, gui } => tailscale_connect(&cli, gui.as_deref()),
            Adapter::OpenVpn { program } => {
                openvpn_shortcut(&program, &connection.gateway, true)?;
                Ok("已向 OpenVPN Connect 请求连接该配置。请在官方客户端完成登录或 MFA 并确认隧道状态。".into())
            }
            Adapter::Manual { program } => {
                let login = request.as_ref().and_then(|request| {
                    let gateway = Gateway::parse(&connection.gateway)?;
                    if !request.current() {
                        return None;
                    }
                    Some((Client::verified(&connection.client, &program)?, gateway))
                });
                if request.as_ref().is_some_and(|request| !request.current()) {
                    return Err("VPN 连接请求已失效".into());
                }
                let label = connection.client.label();
                let Some((request, (client, gateway))) = request.as_ref().zip(login) else {
                    launch_gui(&program)?;
                    let reason = match connection.client {
                        VpnClient::Atrust | VpnClient::EasyConnect if request.is_none() => {
                            "未选用绑定账号"
                        }
                        VpnClient::Atrust | VpnClient::EasyConnect
                            if Gateway::parse(&connection.gateway).is_none() =>
                        {
                            "未配置有效的 HTTPS 网关"
                        }
                        VpnClient::Atrust | VpnClient::EasyConnect => {
                            "此客户端版本或安装位置不支持安全的自动登录"
                        }
                        _ => "请在客户端确认配置和连接状态",
                    };
                    return Ok(format!("已唤起 {label}。{reason}，请在客户端操作。"));
                };
                launch_gui_with_args(&program, client.launch_args())?;
                Ok(
                    match vpn_native::login(
                        &client,
                        &gateway,
                        || request.current(),
                        |submit| request.submit(&gateway, submit),
                    ) {
                        Ok(message) => message.to_string(),
                        Err(reason) => format!("{reason}。请在 {label} 中手动登录。"),
                    },
                )
            }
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
                let desc = adapter
                    .Description
                    .to_string()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let name = adapter
                    .FriendlyName
                    .to_string()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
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
