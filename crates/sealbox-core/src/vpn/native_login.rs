//! Fail-closed classifier for the visible controls of a verified VPN login document.
use super::VpnClient;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Edit,
    ComboBox,
    Button,
    Other,
}

pub struct Control<'a> {
    pub role: Role,
    pub id: &'a str,
    pub name: &'a str,
    pub help: &'a str,
    pub password: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Form {
    Plain {
        user: usize,
        password: usize,
        submit: usize,
    },
    Challenge,
    Unknown,
}

fn matches_label(text: &str, labels: &[&str]) -> bool {
    let text = text.trim().trim_end_matches([':', '：', '*']).trim();
    labels.iter().any(|label| text.eq_ignore_ascii_case(label))
}

fn challenge(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    [
        "验证码",
        "校验码",
        "动态口令",
        "动态密码",
        "短信认证",
        "短信验证",
        "手机验证",
        "扫码",
        "二次认证",
        "多因素",
        "双因素",
        "证书错误",
        "证书不受信任",
        "继续访问",
        "安全警告",
        "captcha",
        "verification code",
        "security code",
        "one-time",
        "one time",
        "otp",
        "authenticator",
        "sms code",
        "two-factor",
        "multifactor",
        "multi-factor",
        "qr code",
        "certificate error",
        "certificate is not trusted",
        "certificate warning",
        "proceed anyway",
        "代理设置",
        "代理认证",
        "proxy settings",
        "proxy authentication",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

pub fn classify(client: &VpnClient, controls: &[Control<'_>]) -> Form {
    if !client.supports_native_login() {
        return Form::Unknown;
    }
    if controls
        .iter()
        .any(|control| challenge(control.id) || challenge(control.name) || challenge(control.help))
    {
        return Form::Challenge;
    }
    let mut user = None;
    let mut password = None;
    let mut submit = None;
    for (i, control) in controls.iter().enumerate() {
        let label =
            |labels| matches_label(control.name, labels) || matches_label(control.help, labels);
        let slot = match control.role {
            Role::Edit | Role::ComboBox if control.password => {
                if matches_label(control.id, &["password", "svpn_password"])
                    || label(&[
                        "密码",
                        "请输入密码",
                        "Password",
                        "Enter password",
                        "Enter your password",
                    ])
                {
                    &mut password
                } else {
                    return Form::Unknown;
                }
            }
            Role::Edit | Role::ComboBox => {
                let ids = match client {
                    VpnClient::Atrust => &["username"][..],
                    VpnClient::EasyConnect => &["username", "svpn_name", "svpn_user"] as &[&str],
                    _ => unreachable!(),
                };
                if matches_label(control.id, ids)
                    || label(&[
                        "用户名",
                        "请输入用户名",
                        "账号",
                        "帐号",
                        "请输入账号",
                        "Username",
                        "User name",
                        "Enter username",
                        "Enter your username",
                    ])
                {
                    &mut user
                } else {
                    // Another field may be a challenge even if the vendor gave it no label.
                    return Form::Unknown;
                }
            }
            Role::Button
                if matches_label(
                    control.name,
                    &[
                        "登录",
                        "登 录",
                        "登陆",
                        "立即登录",
                        "Login",
                        "Log in",
                        "Sign in",
                    ],
                ) =>
            {
                &mut submit
            }
            _ => continue,
        };
        if slot.replace(i).is_some() {
            return Form::Unknown;
        }
    }
    match (user, password, submit) {
        (Some(user), Some(password), Some(submit)) => Form::Plain {
            user,
            password,
            submit,
        },
        _ => Form::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(role: Role, id: &'static str, name: &'static str, password: bool) -> Control<'static> {
        Control {
            role,
            id,
            name,
            help: "",
            password,
        }
    }

    #[test]
    fn recognizes_only_an_unambiguous_plain_form() {
        let mut controls = vec![
            field(Role::Edit, "username", "用户名", false),
            field(Role::Edit, "password", "密码", true),
            field(Role::Button, "", "登录", false),
        ];
        for client in [VpnClient::Atrust, VpnClient::EasyConnect] {
            assert_eq!(
                classify(&client, &controls),
                Form::Plain {
                    user: 0,
                    password: 1,
                    submit: 2
                }
            );
        }
        assert_eq!(
            classify(&VpnClient::OpenVpnConnect, &controls),
            Form::Unknown
        );
        controls[1].password = false;
        assert_eq!(classify(&VpnClient::Atrust, &controls), Form::Unknown);
        controls[1].password = true;
        controls.push(field(Role::Button, "", "登录", false));
        assert_eq!(classify(&VpnClient::Atrust, &controls), Form::Unknown);
    }

    #[test]
    fn challenge_or_unknown_extra_inputs_never_submit() {
        let mut controls = vec![
            field(Role::Edit, "username", "", false),
            field(Role::Edit, "password", "", true),
            field(Role::Button, "", "Sign in", false),
            field(Role::Other, "", "请输入验证码", false),
        ];
        assert_eq!(classify(&VpnClient::Atrust, &controls), Form::Challenge);
        controls[3] = field(Role::Edit, "", "", false);
        assert_eq!(classify(&VpnClient::EasyConnect, &controls), Form::Unknown);
        controls[3] = field(Role::Other, "", "证书不受信任", false);
        assert_eq!(
            classify(&VpnClient::EasyConnect, &controls),
            Form::Challenge
        );
    }
}
