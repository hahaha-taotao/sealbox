//! VPN 入口编排。只保存连接引用和账号 ID，不保存密码。

use serde::{Deserialize, Serialize};

pub mod native_login;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnClient {
    Atrust,
    EasyConnect,
    OpenVpnConnect,
    Clash,
    Tailscale,
}

impl VpnClient {
    pub fn supports_native_login(&self) -> bool {
        matches!(self, Self::Atrust | Self::EasyConnect)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Atrust => "aTrust",
            Self::EasyConnect => "EasyConnect",
            Self::OpenVpnConnect => "OpenVPN Connect",
            Self::Clash => "Clash",
            Self::Tailscale => "Tailscale",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnConnection {
    pub id: String,
    pub client: VpnClient,
    pub label: String,
    /// 网关地址或已导入配置名。不是口令。
    pub gateway: String,
    /// 用户指定的 Windows 程序。空字符串表示使用默认安装路径。
    #[serde(default)]
    pub program: String,
    /// 绑定的密码库 VPN 账号 ID。只存引用，不存密码。
    #[serde(default)]
    pub account_ids: Vec<String>,
    #[serde(default)]
    pub default_account_id: Option<String>,
    #[serde(default)]
    pub ask_each_time: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnTargetKind {
    Url,
    App,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnPortal {
    pub id: String,
    pub name: String,
    pub target_kind: VpnTargetKind,
    pub target: String,
    pub connection_id: String,
    pub account_ids: Vec<String>,
    pub default_account_id: Option<String>,
    pub ask_each_time: bool,
    /// 首版不执行自动提交。字段保留，保存时强制为 false。
    pub auto_submit: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnWorkbench {
    pub connections: Vec<VpnConnection>,
    pub portals: Vec<VpnPortal>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownAccount {
    pub id: String,
    pub alive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortalError {
    EmptyName,
    BadTarget,
    MissingConnection,
    DefaultNotBound,
    DuplicateAccount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionError {
    EmptyId,
    EmptyLabel,
    DefaultNotBound,
    DuplicateAccount,
}

fn normalize_account_bindings(
    account_ids: Vec<String>,
    default_account_id: Option<String>,
) -> Result<(Vec<String>, Option<String>), ConnectionError> {
    let mut seen = Vec::new();
    for id in account_ids {
        let id = id.trim().to_string();
        if id.is_empty() || seen.contains(&id) {
            return Err(ConnectionError::DuplicateAccount);
        }
        seen.push(id);
    }
    if let Some(default_id) = default_account_id.as_deref() {
        if !seen.iter().any(|id| id == default_id) {
            return Err(ConnectionError::DefaultNotBound);
        }
    }
    Ok((seen, default_account_id))
}

pub fn normalize_connection(mut connection: VpnConnection) -> Result<VpnConnection, ConnectionError> {
    connection.id = connection.id.trim().to_string();
    connection.label = connection.label.trim().to_string();
    connection.gateway = connection.gateway.trim().to_string();
    if connection.id.is_empty() {
        return Err(ConnectionError::EmptyId);
    }
    if connection.label.is_empty() {
        return Err(ConnectionError::EmptyLabel);
    }
    let (account_ids, default_account_id) =
        normalize_account_bindings(connection.account_ids, connection.default_account_id)?;
    connection.account_ids = account_ids;
    connection.default_account_id = default_account_id;
    if connection.account_ids.len() <= 1 {
        connection.ask_each_time = false;
    }
    Ok(connection)
}

/// 把旧版 portals 上的账号绑定合并进对应连接，然后清空 portals（UI 已不再使用）。
pub fn migrate_portals_onto_connections(mut workbench: VpnWorkbench) -> VpnWorkbench {
    for portal in workbench.portals.drain(..) {
        let Some(connection) = workbench
            .connections
            .iter_mut()
            .find(|item| item.id == portal.connection_id)
        else {
            continue;
        };
        for id in portal.account_ids {
            let id = id.trim().to_string();
            if id.is_empty() || connection.account_ids.iter().any(|existing| existing == &id) {
                continue;
            }
            connection.account_ids.push(id);
        }
        if connection.default_account_id.is_none() {
            if let Some(default_id) = portal.default_account_id {
                if connection
                    .account_ids
                    .iter()
                    .any(|id| id == &default_id)
                {
                    connection.default_account_id = Some(default_id);
                }
            }
        }
        if portal.ask_each_time && connection.account_ids.len() > 1 {
            connection.ask_each_time = true;
        }
    }
    workbench.portals.clear();
    workbench
}

pub fn normalize_portal(
    mut portal: VpnPortal,
    connections: &[VpnConnection],
) -> Result<VpnPortal, PortalError> {
    portal.name = portal.name.trim().to_string();
    portal.target = portal.target.trim().to_string();
    if portal.name.is_empty() {
        return Err(PortalError::EmptyName);
    }
    if portal.target.is_empty() || portal.target.chars().any(|c| c.is_control()) {
        return Err(PortalError::BadTarget);
    }
    if matches!(portal.target_kind, VpnTargetKind::Url) {
        let ok = portal.target.starts_with("https://") && !portal.target.contains(' ');
        if !ok {
            return Err(PortalError::BadTarget);
        }
    }
    if !connections.iter().any(|item| item.id == portal.connection_id) {
        return Err(PortalError::MissingConnection);
    }
    let (account_ids, default_account_id) =
        normalize_account_bindings(portal.account_ids, portal.default_account_id).map_err(
            |err| match err {
                ConnectionError::DuplicateAccount => PortalError::DuplicateAccount,
                ConnectionError::DefaultNotBound => PortalError::DefaultNotBound,
                ConnectionError::EmptyId | ConnectionError::EmptyLabel => PortalError::EmptyName,
            },
        )?;
    portal.account_ids = account_ids;
    portal.default_account_id = default_account_id;
    portal.auto_submit = false;
    Ok(portal)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessPlan {
    /// 目标已可达，且用户没有要求切换账号。
    OpenDirect,
    UseAccount(String),
    Ask,
    /// 默认账号已删除或失效，不自动改用列表中的其他账号。
    DefaultUnavailable,
    NoAccount,
}

pub fn plan_access(
    portal: &VpnPortal,
    accounts: &[KnownAccount],
    reachable: bool,
    explicit_switch: bool,
) -> AccessPlan {
    let alive: Vec<&str> = portal
        .account_ids
        .iter()
        .filter(|id| accounts.iter().any(|item| item.alive && &item.id == *id))
        .map(String::as_str)
        .collect();
    if explicit_switch {
        return if alive.is_empty() {
            AccessPlan::NoAccount
        } else {
            AccessPlan::Ask
        };
    }
    if reachable {
        return AccessPlan::OpenDirect;
    }
    if !portal.ask_each_time {
        if let Some(id) = portal.default_account_id.as_deref() {
            if portal.account_ids.iter().any(|item| item == id) && !alive.contains(&id) {
                return AccessPlan::DefaultUnavailable;
            }
        }
    }
    match alive.as_slice() {
        [] => AccessPlan::NoAccount,
        [only] => AccessPlan::UseAccount((*only).to_string()),
        _ if portal.ask_each_time => AccessPlan::Ask,
        _ => match portal.default_account_id.as_deref() {
            Some(id) if alive.contains(&id) => AccessPlan::UseAccount(id.to_string()),
            Some(_) => AccessPlan::DefaultUnavailable,
            None => AccessPlan::Ask,
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FillRequest {
    pub account_id: String,
    pub account_alive: bool,
    pub account_is_vpn: bool,
    pub origin: String,
    pub expected_origin: String,
    pub tab_id: String,
    pub expected_tab_id: String,
    pub vault_unlocked: bool,
    pub grant_expired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FillDecision {
    Deny(String),
    /// 现有扩展桥不能把一次性授权绑定到精确标签页，因此拒绝自动填充。
    ManualLogin,
}

pub fn decide_fill(request: &FillRequest) -> FillDecision {
    if !request.vault_unlocked {
        return FillDecision::Deny("密码库已锁定".into());
    }
    if request.grant_expired {
        return FillDecision::Deny("授权已过期".into());
    }
    if !request.account_is_vpn || !request.account_alive {
        return FillDecision::Deny("不是可用的 VPN 账号".into());
    }
    if request.origin != request.expected_origin || request.tab_id != request.expected_tab_id {
        return FillDecision::Deny("页面或标签页不匹配".into());
    }
    FillDecision::ManualLogin
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClientStatus {
    pub client: VpnClient,
    pub installed: bool,
    pub path: Option<String>,
}

pub fn candidate_paths(client: &VpnClient) -> &'static [&'static str] {
    match client {
        VpnClient::Atrust => &[
            r"C:\Program Files\Sangfor\aTrust\aTrustTray\aTrustTray.exe",
            r"C:\Program Files (x86)\Sangfor\aTrust\aTrustTray\aTrustTray.exe",
            r"C:\Program Files\aTrust\aTrust.exe",
            r"C:\Program Files (x86)\aTrust\aTrust.exe",
        ],
        VpnClient::EasyConnect => &[
            "C:\\Program Files\\Sangfor\\SSL\\EasyConnect\\EasyConnect.exe",
            "C:\\Program Files (x86)\\Sangfor\\SSL\\EasyConnect\\EasyConnect.exe",
        ],
        VpnClient::OpenVpnConnect => &[
            "C:\\Program Files\\OpenVPN Connect\\OpenVPNConnect.exe",
            "C:\\Program Files\\OpenVPN Technologies\\OpenVPN Client\\ovpnconnector.exe",
        ],
        VpnClient::Clash => &[
            "C:\\Program Files\\Clash for Windows\\Clash for Windows.exe",
            "C:\\Program Files\\Clash Verge\\clash-verge.exe",
        ],
        VpnClient::Tailscale => &["C:\\Program Files\\Tailscale\\tailscale-ipn.exe"],
    }
}

pub fn probe_clients(exists: impl Fn(&str) -> bool) -> Vec<ClientStatus> {
    [
        VpnClient::Atrust,
        VpnClient::EasyConnect,
        VpnClient::OpenVpnConnect,
        VpnClient::Clash,
        VpnClient::Tailscale,
    ]
    .into_iter()
    .map(|client| {
        let path = candidate_paths(&client)
            .iter()
            .copied()
            .find(|path| exists(path))
            .map(str::to_string);
        ClientStatus {
            installed: path.is_some(),
            path,
            client,
        }
    })
    .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchPlan {
    Spawn { program: String },
    Unavailable { reason: String },
}

/// 空路径表示继续自动检测。非空路径必须是 Windows 上的绝对 `.exe`。
pub fn normalize_program_path(raw: &str) -> Result<String, String> {
    let mut path = raw.trim();
    if path.is_empty() {
        return Ok(String::new());
    }
    if path.len() >= 2 {
        let bytes = path.as_bytes();
        let quoted = (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'');
        if quoted {
            path = path[1..path.len() - 1].trim();
        }
    }
    if path.is_empty() || path.len() > 1024 || path.chars().any(|c| c.is_control()) {
        return Err("客户端路径无效".into());
    }
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let unc = path.starts_with(r"\\") && !path.starts_with(r"\\\");
    if !drive && !unc {
        return Err("请填写客户端程序的完整路径".into());
    }
    let file_name = path.rsplit(['\\', '/']).next().unwrap_or("");
    let exe = file_name
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("exe"));
    if file_name.is_empty() || file_name == "." || !exe {
        return Err("请选择 .exe 程序".into());
    }
    Ok(path.to_string())
}

pub fn launch_plan(client: &VpnClient, installed_path: Option<&str>, platform_windows: bool) -> LaunchPlan {
    if !platform_windows {
        return LaunchPlan::Unavailable {
            reason: "当前平台只保存 VPN 条目，不启动客户端".into(),
        };
    }
    if matches!(client, VpnClient::Tailscale) {
        return LaunchPlan::Unavailable {
            reason: "Tailscale 首版不发起连接，只保留以后接入".into(),
        };
    }
    match installed_path.map(str::trim).filter(|path| !path.is_empty()) {
        Some(program) => LaunchPlan::Spawn {
            program: program.to_string(),
        },
        None => LaunchPlan::Unavailable {
            reason: format!("未找到已安装的 {}。可在连接设置中指定客户端程序。", client.label()),
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectSession {
    pub id: u64,
    pub cancelled: bool,
}

pub fn session_may_open(current: u64, session: &ConnectSession, timed_out: bool) -> Result<(), &'static str> {
    if session.cancelled || session.id != current {
        return Err("已取消，不再打开目标");
    }
    if timed_out {
        return Err("等待超时，可在登录完成后手动打开");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn portal(accounts: &[&str], default: Option<&str>, ask: bool) -> VpnPortal {
        VpnPortal {
            id: "p".into(),
            name: "内网".into(),
            target_kind: VpnTargetKind::Url,
            target: "https://intranet.example".into(),
            connection_id: "c".into(),
            account_ids: accounts.iter().map(|s| (*s).to_string()).collect(),
            default_account_id: default.map(str::to_string),
            ask_each_time: ask,
            auto_submit: true,
        }
    }

    fn conn() -> VpnConnection {
        VpnConnection {
            id: "c".into(),
            client: VpnClient::Atrust,
            label: "办公".into(),
            gateway: "vpn.example".into(),
            program: String::new(),
            account_ids: Vec::new(),
            default_account_id: None,
            ask_each_time: false,
        }
    }

    #[test]
    fn portal_keeps_refs_and_drops_auto_submit() {
        let saved = normalize_portal(portal(&["a", "b"], Some("a"), false), &[conn()]).unwrap();
        assert!(!saved.auto_submit);
        assert!(normalize_portal(portal(&["a"], Some("b"), false), &[conn()]).is_err());
    }

    #[test]
    fn connection_keeps_account_bindings() {
        let mut item = conn();
        item.account_ids = vec!["a".into(), "b".into()];
        item.default_account_id = Some("a".into());
        item.ask_each_time = true;
        let saved = normalize_connection(item).unwrap();
        assert_eq!(saved.account_ids, ["a", "b"]);
        assert_eq!(saved.default_account_id.as_deref(), Some("a"));
        assert!(saved.ask_each_time);

        let mut bad = conn();
        bad.account_ids = vec!["a".into()];
        bad.default_account_id = Some("b".into());
        assert_eq!(normalize_connection(bad), Err(ConnectionError::DefaultNotBound));
    }

    #[test]
    fn migrate_portals_merges_accounts_onto_connections() {
        let mut workbench = VpnWorkbench {
            connections: vec![conn()],
            portals: vec![
                portal(&["a", "b"], Some("a"), true),
                VpnPortal {
                    id: "p2".into(),
                    name: "另一入口".into(),
                    target_kind: VpnTargetKind::App,
                    target: "远程桌面".into(),
                    connection_id: "missing".into(),
                    account_ids: vec!["ghost".into()],
                    default_account_id: None,
                    ask_each_time: false,
                    auto_submit: false,
                },
            ],
        };
        workbench = migrate_portals_onto_connections(workbench);
        assert!(workbench.portals.is_empty());
        assert_eq!(workbench.connections[0].account_ids, ["a", "b"]);
        assert_eq!(workbench.connections[0].default_account_id.as_deref(), Some("a"));
        assert!(workbench.connections[0].ask_each_time);
    }

    #[test]
    fn deleted_default_is_not_replaced() {
        let item = portal(&["gone", "other"], Some("gone"), false);
        let accounts = vec![
            KnownAccount { id: "gone".into(), alive: false },
            KnownAccount { id: "other".into(), alive: true },
        ];
        assert_eq!(
            plan_access(&item, &accounts, false, false),
            AccessPlan::DefaultUnavailable
        );
        assert_eq!(
            plan_access(&item, &accounts, true, false),
            AccessPlan::OpenDirect
        );
        assert_eq!(plan_access(&item, &accounts, true, true), AccessPlan::Ask);
    }

    #[test]
    fn fill_never_auto_submits_without_tab_binding() {
        let request = FillRequest {
            account_id: "a".into(),
            account_alive: true,
            account_is_vpn: true,
            origin: "https://vpn.example".into(),
            expected_origin: "https://vpn.example".into(),
            tab_id: "1".into(),
            expected_tab_id: "1".into(),
            vault_unlocked: true,
            grant_expired: false,
        };
        assert_eq!(decide_fill(&request), FillDecision::ManualLogin);
        let mut wrong = request.clone();
        wrong.origin = "https://vpn.example:8443".into();
        assert!(matches!(decide_fill(&wrong), FillDecision::Deny(_)));
        wrong = request.clone();
        wrong.account_is_vpn = false;
        assert!(matches!(decide_fill(&wrong), FillDecision::Deny(_)));
        wrong = request;
        wrong.vault_unlocked = false;
        assert!(matches!(decide_fill(&wrong), FillDecision::Deny(_)));
    }

    #[test]
    fn launch_uses_fixed_program_only() {
        assert!(matches!(
            launch_plan(&VpnClient::Atrust, Some("C:\\aTrust.exe"), true),
            LaunchPlan::Spawn { program } if program == "C:\\aTrust.exe"
        ));
        assert!(matches!(
            launch_plan(&VpnClient::Tailscale, Some("C:\\tailscale.exe"), true),
            LaunchPlan::Unavailable { .. }
        ));
        assert!(matches!(
            launch_plan(&VpnClient::Clash, None, false),
            LaunchPlan::Unavailable { .. }
        ));
        let found = probe_clients(|path| path.ends_with("aTrust.exe"));
        assert!(found.iter().any(|item| item.client == VpnClient::Atrust && item.installed));
        assert!(found.iter().any(|item| item.client == VpnClient::Clash && !item.installed));
    }

    #[test]
    fn program_path_accepts_only_absolute_windows_exe() {
        assert_eq!(normalize_program_path("  ").unwrap(), "");
        assert_eq!(
            normalize_program_path(r#""C:\Program Files (x86)\Sangfor\aTrust\aTrustTray\aTrustTray.exe""#).unwrap(),
            r"C:\Program Files (x86)\Sangfor\aTrust\aTrustTray\aTrustTray.exe"
        );
        assert!(normalize_program_path(r"C:\aTrust\aTrustTray.exe").is_ok());
        assert!(normalize_program_path(r"\\server\share\aTrustTray.exe").is_ok());
        assert!(normalize_program_path("aTrustTray.exe").is_err());
        assert!(normalize_program_path(r"C:\aTrust\readme.txt").is_err());
        assert!(normalize_program_path("C:\\aTrust\\bad\n.exe").is_err());
    }

    #[test]
    fn cancelled_session_does_not_open() {
        let session = ConnectSession { id: 1, cancelled: true };
        assert!(session_may_open(1, &session, false).is_err());
        let next = ConnectSession { id: 2, cancelled: false };
        assert!(session_may_open(3, &next, false).is_err());
        assert!(session_may_open(2, &next, true).is_err());
        assert!(session_may_open(2, &next, false).is_ok());
    }
}
