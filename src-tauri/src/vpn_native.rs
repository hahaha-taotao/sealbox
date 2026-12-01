//! Windows-only, one-shot login through an identified Sangfor accessibility tree.
use sealbox_core::vpn::{
    candidate_paths,
    native_login::{classify, Control, Form, Role},
    VpnClient,
};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tauri::Url;
use windows::core::{Interface, BSTR, PWSTR, VARIANT};
use windows::Win32::Foundation::{CloseHandle, BOOL, HWND, LPARAM};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Accessibility::*;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetWindowThreadProcessId, IsWindowVisible,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gateway(String, u16);

impl Gateway {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty()
            || raw.starts_with('/')
            || raw.contains('\\')
            || raw.chars().any(char::is_whitespace)
        {
            return None;
        }
        let url = if raw.contains("://") {
            Url::parse(raw)
        } else {
            Url::parse(&format!("https://{raw}"))
        }
        .ok()?;
        Self::from_url(&url)
    }

    fn from_url(url: &Url) -> Option<Self> {
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return None;
        }
        let port = url.port_or_known_default().filter(|&port| port != 0)?;
        Some(Self(url.host_str()?.to_string(), port))
    }
}

pub struct Client {
    kind: VpnClient,
    program: PathBuf,
    class: &'static str,
}

impl Client {
    pub fn verified(kind: &VpnClient, program: &Path) -> Option<Self> {
        // Only automate the inspected, signed builds in the vendor installation paths.
        // Other versions and user-selected wrappers still launch normally, without secrets.
        // Windows aTrust 2.5.16.20 / EasyConnect 7.6.7.201, with valid Authenticode signatures.
        let (class, digest) = match kind {
            VpnClient::Atrust => (
                "Chrome_WidgetWin_1",
                "92e10a5412a77ba42ca49d8599220df76984bf9ef98050d89e2a3db256421614",
            ),
            VpnClient::EasyConnect => (
                "dlgWindow_1",
                "71f8e5466f7b5b00ed527b5177587e714eea9f4e8bcd5bd15dcd064078c38523",
            ),
            _ => return None,
        };
        let real = program.canonicalize().ok()?;
        let canonical = real.to_str()?.strip_prefix(r"\\?\")?;
        let allowed = candidate_paths(kind)
            .iter()
            .find(|path| canonical.eq_ignore_ascii_case(path))?;
        let mut executable = std::fs::File::open(&real).ok()?;
        if executable.metadata().ok()?.len() > 150_000_000 {
            return None;
        }
        let mut hash = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            let n = executable.read(&mut buffer).ok()?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        if hex::encode(hash.finalize()) != digest {
            return None;
        }
        Some(Self {
            kind: kind.clone(),
            program: PathBuf::from(allowed),
            class,
        })
    }

    pub fn launch_args(&self) -> &'static [&'static str] {
        if self.kind == VpnClient::Atrust {
            &["--force-renderer-accessibility"]
        } else {
            &[]
        }
    }
}

fn is_gateway_document(kind: &VpnClient, raw: &str, gateway: &Gateway) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    // A local shell's host query string is not proof of where it sends credentials.
    if Gateway::from_url(&url).as_ref() != Some(gateway) {
        return false;
    }
    match kind {
        VpnClient::Atrust => {
            url.path().starts_with("/portal/")
                && url.fragment().is_some_and(|hash| {
                    hash.trim_start_matches('!').split('?').next() == Some("/login")
                })
        }
        VpnClient::EasyConnect => {
            url.path().starts_with("/portal/") || url.path().starts_with("/por/")
        }
        _ => false,
    }
}

const SUBMITTED: &str =
    "已向官方客户端提交一次。请在客户端确认登录结果；若出现额外验证，请在客户端继续。";
const CANCELLED: &str = "自动登录请求已失效，请手动登录。";
const CHALLENGE: &str = "检测到验证码、额外验证或安全提示，已切换为手动登录。请在官方客户端处理。";
const NO_FORM: &str = "未能确认当前网关和普通账号密码表单，已切换为手动登录。请在官方客户端处理。";
const UNAVAILABLE: &str = "无法读取客户端登录控件，已切换为手动登录。请在官方客户端处理。";
const INTERRUPTED: &str =
    "登录表单已变化或客户端不支持写入，未继续自动提交。请在客户端核对后手动登录。";

struct Com;
impl Drop for Com {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

struct Automation {
    ui: IUIAutomation,
    _com: Com, // Dropped after the interface.
}

pub fn login(
    client: &Client,
    gateway: &Gateway,
    current: impl Fn() -> bool,
    with_credentials: impl FnOnce(&dyn Fn(&str, &str) -> &'static str) -> Result<&'static str, String>,
) -> Result<&'static str, String> {
    let Some(automation) = init() else {
        return Ok(UNAVAILABLE);
    };
    let ui = &automation.ui;
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut previous: Option<LoginForm> = None;
    while Instant::now() < deadline {
        if !current() {
            return Err(CANCELLED.into());
        }
        previous = if let [(hwnd, pid)] = client_windows(client).as_slice() {
            match inspect(ui, client, gateway, *hwnd, *pid, deadline) {
                Scan::Challenge => return Ok(CHALLENGE),
                Scan::Ready(form) => {
                    if previous.as_ref().is_some_and(|last| form.same_as(last, ui))
                        && Instant::now() < deadline
                    {
                        return with_credentials(&|user, password| {
                            submit(
                                ui, client, gateway, &form, user, password, &current, deadline,
                            )
                        });
                    }
                    Some(form)
                }
                Scan::Unknown => None,
            }
        } else {
            None
        };
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(NO_FORM)
}

fn init() -> Option<Automation> {
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().ok()?;
        let com = Com;
        let automation: IUIAutomation =
            CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER).ok()?;
        let timeouts: IUIAutomation2 = automation.cast().ok()?;
        timeouts.SetConnectionTimeout(350).ok()?;
        timeouts.SetTransactionTimeout(450).ok()?;
        Some(Automation {
            ui: automation,
            _com: com,
        })
    }
}

fn client_windows(client: &Client) -> Vec<(HWND, u32)> {
    struct Search<'a> {
        client: &'a Client,
        result: Vec<(HWND, u32)>,
    }
    unsafe extern "system" fn collect(hwnd: HWND, context: LPARAM) -> BOOL {
        let search = &mut *(context.0 as *mut Search<'_>);
        if IsWindowVisible(hwnd).as_bool() {
            let mut class = [0u16; 96];
            let n = GetClassNameW(hwnd, &mut class);
            if n > 0 && String::from_utf16_lossy(&class[..n as usize]) == search.client.class {
                let mut pid = 0;
                GetWindowThreadProcessId(hwnd, Some(&mut pid));
                if image_matches(pid, &search.client.program) {
                    search.result.push((hwnd, pid));
                }
            }
        }
        BOOL(1)
    }
    let mut search = Search {
        client,
        result: Vec::new(),
    };
    let _ = unsafe { EnumWindows(Some(collect), LPARAM(&mut search as *mut _ as isize)) };
    search.result
}

fn image_matches(pid: u32, expected: &Path) -> bool {
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut buffer = [0u16; 1024];
        let mut len = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        result.is_ok()
            && String::from_utf16_lossy(&buffer[..len as usize])
                .eq_ignore_ascii_case(&expected.to_string_lossy())
    }
}

struct LoginForm {
    hwnd: HWND,
    pid: u32,
    document: IUIAutomationElement,
    user: IUIAutomationElement,
    password: IUIAutomationElement,
    button: IUIAutomationElement,
}

impl LoginForm {
    fn same_as(&self, other: &Self, automation: &IUIAutomation) -> bool {
        self.hwnd == other.hwnd
            && self.pid == other.pid
            && [
                (&self.document, &other.document),
                (&self.user, &other.user),
                (&self.password, &other.password),
                (&self.button, &other.button),
            ]
            .iter()
            .all(|&(a, b)| unsafe {
                automation
                    .CompareElements(a, b)
                    .is_ok_and(|same| same.as_bool())
            })
    }
}

enum Scan {
    Ready(LoginForm),
    Challenge,
    Unknown,
}

fn inspect(
    automation: &IUIAutomation,
    client: &Client,
    gateway: &Gateway,
    hwnd: HWND,
    pid: u32,
    deadline: Instant,
) -> Scan {
    (|| unsafe {
        let mut now_pid = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut now_pid));
        if now_pid != pid || !IsWindowVisible(hwnd).as_bool() {
            return None;
        }
        let root = automation.ElementFromHandle(hwnd).ok()?;
        if !root.CurrentIsEnabled().ok()?.as_bool() {
            return None;
        }
        let shown = automation
            .CreatePropertyCondition(UIA_IsOffscreenPropertyId, &VARIANT::from(false))
            .ok()?;
        let docs = automation
            .CreatePropertyCondition(
                UIA_ControlTypePropertyId,
                &VARIANT::from(UIA_DocumentControlTypeId.0),
            )
            .ok()?;
        let visible_docs = automation.CreateAndCondition(&shown, &docs).ok()?;
        let docs = root.FindAll(TreeScope_Descendants, &visible_docs).ok()?;
        if docs.Length().ok()? != 1 {
            return None;
        }
        let document = docs.GetElement(0).ok()?;
        if document.CurrentProcessId().ok()? as u32 != pid {
            return None;
        }
        let url = document_url(&document)?;
        if !is_gateway_document(&client.kind, &url, gateway) {
            return None;
        }
        let cache = automation.CreateCacheRequest().ok()?;
        for property in [
            UIA_ControlTypePropertyId,
            UIA_IsPasswordPropertyId,
            UIA_AutomationIdPropertyId,
            UIA_NamePropertyId,
            UIA_HelpTextPropertyId,
        ] {
            cache.AddProperty(property).ok()?;
        }
        let items = document
            .FindAllBuildCache(TreeScope_Descendants, &shown, &cache)
            .ok()?;
        let count = items.Length().ok()?;
        if !(3..=160).contains(&count) {
            return None;
        }
        let mut rows = Vec::with_capacity(count as usize);
        for i in 0..count {
            if Instant::now() >= deadline {
                return None;
            }
            let el = items.GetElement(i).ok()?;
            let kind = el.CachedControlType().ok()?;
            let role = match kind {
                UIA_EditControlTypeId => Role::Edit,
                UIA_ComboBoxControlTypeId => Role::ComboBox,
                UIA_ButtonControlTypeId => Role::Button,
                // A second visible document/modal could conceal different authentication.
                UIA_DocumentControlTypeId | UIA_WindowControlTypeId => return None,
                _ => Role::Other,
            };
            let pass = el.CachedIsPassword().ok()?.as_bool();
            let id = el.CachedAutomationId().ok()?.to_string();
            let name = el.CachedName().ok()?.to_string();
            let help = el.CachedHelpText().ok()?.to_string();
            rows.push((el, role, pass, id, name, help));
        }
        let controls = rows
            .iter()
            .map(|(_, role, password, id, name, help)| Control {
                role: *role,
                id,
                name,
                help,
                password: *password,
            })
            .collect::<Vec<_>>();
        let (user, password, submit) = match classify(&client.kind, &controls) {
            Form::Plain {
                user,
                password,
                submit,
            } => (user, password, submit),
            Form::Challenge => return Some(Scan::Challenge),
            Form::Unknown => return None,
        };
        let (user, password, button) = (&rows[user].0, &rows[password].0, &rows[submit].0);
        for el in [user, password, button] {
            if el.CurrentProcessId().ok()? as u32 != pid {
                return None;
            }
        }
        // Some clients enable the button only after both fields have values.
        if !user.CurrentIsEnabled().ok()?.as_bool() || !password.CurrentIsEnabled().ok()?.as_bool()
        {
            return None;
        }
        // Refuse to put anything into a document whose controls do not support targeted writes.
        value_pattern(user)?;
        value_pattern(password)?;
        button
            .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
            .ok()?;
        Some(Scan::Ready(LoginForm {
            hwnd,
            pid,
            document,
            user: user.clone(),
            password: password.clone(),
            button: button.clone(),
        }))
    })()
    .unwrap_or(Scan::Unknown)
}

fn document_url(document: &IUIAutomationElement) -> Option<String> {
    unsafe {
        if let Ok(value) = document
            .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
            .and_then(|pattern| pattern.CurrentValue())
        {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
        Some(
            document
                .GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(
                    UIA_LegacyIAccessiblePatternId,
                )
                .ok()?
                .CurrentValue()
                .ok()?
                .to_string(),
        )
    }
}

fn value_pattern(field: &IUIAutomationElement) -> Option<IUIAutomationValuePattern> {
    unsafe {
        let pattern: IUIAutomationValuePattern =
            field.GetCurrentPatternAs(UIA_ValuePatternId).ok()?;
        if pattern.CurrentIsReadOnly().ok()?.as_bool() {
            return None;
        }
        Some(pattern)
    }
}

fn set_value(field: &IUIAutomationElement, value: &str) -> Option<()> {
    let pattern = value_pattern(field)?;
    let mut wide: Zeroizing<Vec<u16>> = Zeroizing::new(value.encode_utf16().collect());
    let input = BSTR::from_wide(&wide).ok()?;
    wide.zeroize();
    unsafe {
        let result = pattern.SetValue(&input).ok();
        // This BSTR was just allocated by us; clear its contents before SysFreeString.
        std::slice::from_raw_parts_mut(input.as_ptr().cast_mut(), input.len()).zeroize();
        result
    }
}

fn submit(
    automation: &IUIAutomation,
    client: &Client,
    gateway: &Gateway,
    form: &LoginForm,
    user: &str,
    password: &str,
    current: &impl Fn() -> bool,
    deadline: Instant,
) -> &'static str {
    let same_form = || {
        if Instant::now() >= deadline || !current() {
            return Err(CANCELLED);
        }
        if !matches!(client_windows(client).as_slice(), [(w, pid)] if *w == form.hwnd && *pid == form.pid)
        {
            return Err(INTERRUPTED);
        }
        match inspect(automation, client, gateway, form.hwnd, form.pid, deadline) {
            Scan::Ready(found) if form.same_as(&found, automation) => {
                if Instant::now() < deadline && current() {
                    Ok(())
                } else {
                    Err(CANCELLED)
                }
            }
            Scan::Challenge => Err(CHALLENGE),
            _ => Err(INTERRUPTED),
        }
    };
    let run = || {
        same_form()?;
        set_value(&form.user, user).ok_or(INTERRUPTED)?;
        same_form()?;
        set_value(&form.password, password).ok_or(INTERRUPTED)?;
        same_form()?;
        unsafe {
            if !form
                .button
                .CurrentIsEnabled()
                .map_err(|_| INTERRUPTED)?
                .as_bool()
            {
                return Err(INTERRUPTED);
            }
            let button = form
                .button
                .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                .map_err(|_| INTERRUPTED)?;
            if Instant::now() >= deadline || !current() {
                return Err(CANCELLED);
            }
            button
                .Invoke()
                .map_err(|_| "未能确认登录请求的结果。请检查客户端；Sealbox 不会重试。")?;
        }
        Ok(SUBMITTED)
    };
    run().unwrap_or_else(|msg| msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_document_must_have_the_exact_https_origin_and_expected_route() {
        let gateway = Gateway::parse("vpn.example.test:8443").unwrap();
        for (kind, route) in [
            (VpnClient::Atrust, "/portal/index.html#/login"),
            (VpnClient::EasyConnect, "/por/login.html"),
        ] {
            assert!(is_gateway_document(
                &kind,
                &format!("https://vpn.example.test:8443{route}"),
                &gateway
            ));
            for origin in [
                "https://vpn.example.test",
                "http://vpn.example.test:8443",
                "https://a.vpn.example.test:8443",
                "https://user@vpn.example.test:8443",
            ] {
                assert!(!is_gateway_document(
                    &kind,
                    &format!("{origin}{route}"),
                    &gateway
                ));
            }
            assert!(!is_gateway_document(
                &kind,
                "file:///C:/index.html?host=vpn.example.test:8443#/login",
                &gateway
            ));
            assert!(!is_gateway_document(
                &kind,
                "https://vpn.example.test:8443/proxy/settings",
                &gateway
            ));
        }
    }
}
