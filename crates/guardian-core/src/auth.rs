//! ePortal JSONP 认证与注销协议实现。
//!
//! 协议要点（对照学校现网 Dr.COM 门户 a41.js 与 /drcom/chkstatus 实测）：
//! - 认证前先查 80 端口 `/drcom/chkstatus?callback=dr1002` 获取 AC 认定的真实 `v46ip`/`v4ip`、MAC、`ss6`
//! - 运营商后缀：`校园网` 官方默认无后缀（`""`），兼容回退 `@campus`；移动/联通/电信分别为 `@cmcc`/`@unicom`/`@telecom`
//! - 认证请求：GET `{auth_url}?callback=dr1005&login_method=1&user_account=%2C0%2C...&...`（无代理直连）
//! - 响应：JSONP `dr1005({"result":1,"msg":"...","ret_code":0})`，兼容数字与字符串型 result/ret_code
//! - 日志严格脱敏，绝不输出明文 `user_password`

use std::time::Duration;

use serde_json::Value;

use crate::config::{Config, Operator};
use crate::ipdetect;
use crate::netcheck;
use crate::{log_info, log_warn};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Success,
    AlreadyOnline,
    Failed { msg: String },
    NetworkError { msg: String },
}

impl AuthOutcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, AuthOutcome::Success | AuthOutcome::AlreadyOnline)
    }
}

/// 门户 AC 上下文参数（来自 captive portal 重定向或 `/drcom/chkstatus`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcParams {
    pub ac_ip: String,
    pub ac_name: String,
    pub user_ip: String,
    pub user_mac: String,
}

/// URL 百分号编码（RFC 3986 非保留字符外的全部转义）。
pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 对可能含百分号编码的门户返回消息做 UTF-8 解码（非合法编码原样保留）。
pub fn urldecode_lossy(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 日志脱敏：把 URL 中的 `user_password=...` 替换为 `user_password=***`。
pub fn redact_url_password(url: &str) -> String {
    const KEY: &str = "user_password=";
    let Some(start) = url.find(KEY) else {
        return url.to_string();
    };
    let val_start = start + KEY.len();
    let val_end = url[val_start..]
        .find('&')
        .map(|i| val_start + i)
        .unwrap_or(url.len());
    format!("{}***{}", &url[..val_start], &url[val_end..])
}

/// 构造待尝试的 `user_account` 列表：
/// - 若学号已含 `@`（用户手填完整账号），不重复附加运营商后缀
/// - `Operator::Campus` 优先无后缀 `,0,{id}`（现网 carrier 规范），兼容回退 `,0,{id}@campus`
/// - 其他运营商使用 `,0,{id}@{op}`
pub fn build_account_candidates(student_id: &str, operator: Operator) -> Vec<String> {
    let raw = student_id.trim();
    let clean = raw.strip_prefix(",0,").unwrap_or(raw).trim();
    if clean.is_empty() {
        return Vec::new();
    }
    if clean.contains('@') {
        return vec![format!(",0,{clean}")];
    }
    match operator {
        Operator::Campus => vec![format!(",0,{clean}"), format!(",0,{clean}@campus")],
        op => vec![format!(",0,{clean}{}", op.portal_suffix())],
    }
}

/// 构造指定 `user_account` 与 MAC 的完整认证 URL。
pub fn build_login_url_with_account(
    cfg: &Config,
    account: &str,
    ip: &str,
    callback: &str,
    ac: Option<(&str, &str)>,
    mac: Option<&str>,
) -> String {
    let (ac_ip, ac_name) = ac.unwrap_or(("", ""));
    let mac_clean = mac
        .map(|m| m.replace(['-', ':'], "").to_ascii_lowercase())
        .filter(|m| m.len() == 12)
        .unwrap_or_else(|| "000000000000".into());
    format!(
        "{}?callback={cb}&login_method=1&user_account={acc}&user_password={pw}\
         &wlan_user_ip={ip}&wlan_user_ipv6=&wlan_user_mac={mac}\
         &wlan_ac_ip={acip}&wlan_ac_name={acname}&jsVersion=4.1.3&terminal_type=1&lang=zh-cn&v=3015&lang=zh",
        cfg.auth_url,
        cb = urlencode(callback),
        acc = urlencode(account),
        pw = urlencode(&cfg.password),
        ip = urlencode(ip),
        mac = urlencode(&mac_clean),
        acip = urlencode(ac_ip),
        acname = urlencode(ac_name),
    )
}

/// 兼容接口：按配置主账号格式构造认证 URL。
pub fn build_login_url(cfg: &Config, ip: &str, callback: &str, ac: Option<(&str, &str)>) -> String {
    let account = build_account_candidates(&cfg.student_id, cfg.operator)
        .into_iter()
        .next()
        .unwrap_or_else(|| format!(",0,{}{}", cfg.student_id.trim(), cfg.operator.portal_suffix()));
    build_login_url_with_account(cfg, &account, ip, callback, ac, None)
}

/// 解析 JSONP `dr1005({...})` 提取 result/ret_code/msg（兼容数字与数字字符串字段）。
fn parse_jsonp(text: &str) -> Option<(i64, Option<i64>, String)> {
    let start = text.find('(')?;
    let end = text.rfind(')')?;
    if start >= end {
        return None;
    }
    let v: Value = serde_json::from_str(&text[start + 1..end]).ok()?;
    let to_i64 = |val: &Value| val.as_i64().or_else(|| val.as_str()?.trim().parse().ok());
    let result = to_i64(v.get("result")?)?;
    let ret_code = v.get("ret_code").and_then(to_i64);
    let raw_msg = v.get("msg").and_then(|m| m.as_str()).unwrap_or("");
    let msg = urldecode_lossy(raw_msg);
    Some((result, ret_code, msg))
}

/// 判定失败消息是否属于账号/密码/欠费等确定性业务错误（换 IP 重试无意义，且防错密锁号）。
pub fn is_credential_error(msg: &str) -> bool {
    const HINTS: &[&str] = &[
        "密码错误",
        "密码不正确",
        "口令错误",
        "账号不存在",
        "用户不存在",
        "欠费",
        "停机",
        "余额不足",
        "黑名单",
        "锁定",
        "超出",
        "上限",
        "ldap",
        "password",
    ];
    let lower = msg.to_ascii_lowercase();
    HINTS.iter().any(|h| lower.contains(h))
}

/// 执行一次认证（自动探测门户 `/drcom/chkstatus` 获取权威 IP/AC/MAC）。
pub fn authenticate(cfg: &Config) -> AuthOutcome {
    authenticate_with_ac(cfg, None)
}

/// 带门户 AC 参数的认证（captive portal 检测到后调用）。
/// `ac` = (wlanacip, wlanacname, portal_user_ip)，全程透传至认证请求，不再丢弃。
pub fn authenticate_with_ac(cfg: &Config, ac: Option<(&str, &str, &str)>) -> AuthOutcome {
    if cfg.student_id.trim().is_empty() {
        return AuthOutcome::Failed { msg: "学号未配置".into() };
    }
    if cfg.password.is_empty() {
        return AuthOutcome::Failed { msg: "密码未配置".into() };
    }

    let mut params = AcParams::default();
    if let Some((ac_ip, ac_name, portal_ip)) = ac {
        params.ac_ip = ac_ip.trim().to_string();
        params.ac_name = ac_name.trim().to_string();
        params.user_ip = portal_ip.trim().to_string();
    }

    // 预查 80 端口 /drcom/chkstatus：零 DNS 依赖，直接拿 AC 认定的客户端真实 IPv4 与 MAC
    let portal_host = cfg.portal_host();
    if let Some(host) = &portal_host {
        if let Some(ps) = netcheck::query_drcom_status(host, Duration::from_millis(2500)) {
            if params.user_ip.is_empty() {
                if let Some(ip) = ps.client_ip {
                    params.user_ip = ip;
                }
            }
            if params.ac_ip.is_empty() {
                if let Some(ac_ip) = ps.ac_ip {
                    params.ac_ip = ac_ip;
                }
            }
            if params.user_mac.is_empty() {
                if let Some(mac) = ps.mac {
                    params.user_mac = mac;
                }
            }
            log_info!(
                "门户预检: online={} ip={} ac_ip={} uid={}",
                ps.online,
                params.user_ip,
                params.ac_ip,
                ps.uid.as_deref().unwrap_or("")
            );
        }
    }

    let candidates = ipdetect::list_candidate_ips(
        portal_host.as_deref(),
        cfg.fixed_ip.as_deref(),
        (!params.user_ip.is_empty()).then_some(params.user_ip.as_str()),
    );
    if candidates.is_empty() {
        return AuthOutcome::NetworkError { msg: "未检测到可用本机 IP".into() };
    }
    let accounts = build_account_candidates(&cfg.student_id, cfg.operator);
    log_info!("认证候选 IP: {:?}", candidates);

    let ac_pair = (!params.ac_ip.is_empty() || !params.ac_name.is_empty())
        .then_some((params.ac_ip.as_str(), params.ac_name.as_str()));

    let mut last: Option<AuthOutcome> = None;
    for (i, ip) in candidates.iter().enumerate() {
        let mac = if !params.user_mac.is_empty() {
            Some(params.user_mac.clone())
        } else {
            ipdetect::lookup_mac_for_ip(ip)
        };

        for account in &accounts {
            let outcome = authenticate_once(cfg, account, ip, ac_pair, mac.as_deref());
            log_info!(
                "候选 {}/{} IP {ip} 账号 {account} 结果: {}",
                i + 1,
                candidates.len(),
                outcome_label(&outcome)
            );
            if outcome.is_ok() {
                return outcome;
            }
            if let AuthOutcome::Failed { msg } = &outcome {
                if is_credential_error(msg) {
                    return outcome;
                }
            }
            last = Some(outcome);
        }
    }
    last.unwrap_or_else(|| AuthOutcome::NetworkError { msg: "全部候选 IP 认证失败".into() })
}

/// 向 ePortal 发送注销请求（无代理直连，自动探测真实客户端 IP 与 MAC）。
pub fn logout(cfg: &Config) -> Result<String, String> {
    let portal_host = cfg.portal_host();
    let ps = portal_host
        .as_deref()
        .and_then(|h| netcheck::query_drcom_status(h, Duration::from_millis(2500)));

    let ip = ps
        .as_ref()
        .and_then(|p| p.client_ip.clone())
        .or_else(|| cfg.fixed_ip.clone())
        .or_else(|| portal_host.as_deref().and_then(|h| ipdetect::route_source_ip(h, 801)))
        .or_else(ipdetect::detect_local_ip)
        .unwrap_or_default();
    let mac = ps
        .as_ref()
        .and_then(|p| p.mac.clone())
        .or_else(|| ipdetect::lookup_mac_for_ip(&ip))
        .unwrap_or_else(|| "000000000000".into());

    let url = format!(
        "{}?callback=dr1005&login_method=1&wlan_user_ip={}&wlan_user_ipv6=&wlan_vlan_id=0&wlan_user_mac={}&wlan_ac_ip=&wlan_ac_name=&jsVersion=4.1.3&lang=zh",
        cfg.logout_url(),
        urlencode(&ip),
        urlencode(&mac),
    );
    log_info!("注销请求: {url}");

    let agent = direct_agent();
    match agent.get(&url).call() {
        Ok(resp) => {
            let body = resp.into_string().unwrap_or_default();
            log_info!("注销响应: {}", truncate(&body, 300));
            if let Some((result, _, msg)) = parse_jsonp(&body) {
                if result == 1 {
                    return Ok(if msg.is_empty() { "注销成功".into() } else { msg });
                }
            }
            // 部分部署注销接口在 80 端口 /drcom/logout
            if let Some(http_base) = cfg.portal_http_base() {
                let fallback = format!("{http_base}/drcom/logout?callback=dr1002");
                if let Ok(r2) = agent.get(&fallback).call() {
                    let b2 = r2.into_string().unwrap_or_default();
                    log_info!("80 端口注销响应: {}", truncate(&b2, 300));
                    if let Some((1, _, m2)) = parse_jsonp(&b2) {
                        return Ok(if m2.is_empty() { "注销成功".into() } else { m2 });
                    }
                }
            }
            Ok("注销请求已发送".into())
        }
        Err(e) => Err(format!("注销请求失败: {e}")),
    }
}

/// 兼容旧签名导出：IP 候选评分（委托给 `ipdetect::score_adapter`）。
pub fn ip_score(ip: &str) -> u8 {
    let s = ipdetect::score_adapter(ip, false, false);
    if s <= 0 {
        0
    } else {
        s.min(255) as u8
    }
}

fn direct_agent() -> ureq::Agent {
    // ureq::AgentBuilder::new() 不启用环境代理，直连目标地址且不跟随重定向
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .build()
}

fn authenticate_once(
    cfg: &Config,
    account: &str,
    ip: &str,
    ac: Option<(&str, &str)>,
    mac: Option<&str>,
) -> AuthOutcome {
    let agent = direct_agent();
    let url = build_login_url_with_account(cfg, account, ip, "dr1005", ac, mac);
    log_info!("Auth URL: {}", redact_url_password(&url));

    match agent.get(&url).call() {
        Ok(resp) => {
            let status = resp.status();
            log_info!("HTTP status: {status}");
            if status != 200 {
                return AuthOutcome::NetworkError { msg: format!("HTTP {status}") };
            }
            match resp.into_string() {
                Ok(body) => {
                    log_info!("HTTP Response: {}", truncate(&body, 300));
                    interpret(&body)
                }
                Err(e) => AuthOutcome::NetworkError { msg: format!("读取响应失败: {e}") },
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            log_warn!("HTTP {code} body: {}", truncate(&body, 300));
            interpret(&body)
        }
        Err(e) => AuthOutcome::NetworkError { msg: e.to_string() },
    }
}

/// 根据 JSONP 响应判定认证结果。
pub fn interpret(jsonp: &str) -> AuthOutcome {
    match parse_jsonp(jsonp) {
        Some((1, _, _)) => AuthOutcome::Success,
        Some((0, Some(2), _)) => AuthOutcome::AlreadyOnline,
        Some((0, _, msg)) if msg.contains("已经在线") || msg.contains("已在线") => {
            AuthOutcome::AlreadyOnline
        }
        Some((0, _, msg)) => AuthOutcome::Failed { msg },
        Some((code, _, _)) => AuthOutcome::Failed { msg: format!("未知 result={code}") },
        None => AuthOutcome::Failed { msg: "响应非 JSONP".into() },
    }
}

fn outcome_label(o: &AuthOutcome) -> String {
    match o {
        AuthOutcome::Success => "成功".into(),
        AuthOutcome::AlreadyOnline => "已在线".into(),
        AuthOutcome::Failed { msg } => format!("失败({msg})"),
        AuthOutcome::NetworkError { msg } => format!("网络错误({msg})"),
    }
}

fn truncate(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn build_url_encodes_account_and_ac() {
        let mut cfg = Config::default();
        cfg.student_id = "12345678".into();
        cfg.operator = Operator::Unicom;
        cfg.password = "TestPass123".into();
        let url = build_login_url(&cfg, "10.20.30.40", "dr1005", Some(("10.10.102.49", "AC01")));
        assert!(url.contains("user_account=%2C0%2C12345678%40unicom"));
        assert!(url.contains("user_password=TestPass123"));
        assert!(url.contains("wlan_user_ip=10.20.30.40"));
        assert!(url.contains("wlan_ac_ip=10.10.102.49"));
        assert!(url.contains("wlan_ac_name=AC01"));
    }

    #[test]
    fn account_candidates_campus_bare_first_and_preserves_explicit_at() {
        assert_eq!(
            build_account_candidates("12345678", Operator::Campus),
            vec![",0,12345678", ",0,12345678@campus"]
        );
        assert_eq!(
            build_account_candidates("12345678", Operator::Unicom),
            vec![",0,12345678@unicom"]
        );
        // 用户手填含 @ 后缀时不重复拼接
        assert_eq!(
            build_account_candidates("12345678@unicom", Operator::Campus),
            vec![",0,12345678@unicom"]
        );
        assert_eq!(
            build_account_candidates(",0,12345678@cmcc", Operator::Campus),
            vec![",0,12345678@cmcc"]
        );
    }

    #[test]
    fn redact_password_masks_secret() {
        let u = "http://10.10.102.50:801/eportal/portal/login?user_account=%2C0%2C1&user_password=Sec%40123&wlan_user_ip=10.0.0.1";
        let masked = redact_url_password(u);
        assert!(!masked.contains("Sec%40123"));
        assert!(masked.contains("user_password=***&wlan_user_ip=10.0.0.1"));
    }

    #[test]
    fn interpret_success_online_and_string_codes() {
        assert_eq!(
            interpret(r#"dr1005({"result":1,"msg":"Portal协议认证成功！","ret_code":0});"#),
            AuthOutcome::Success
        );
        assert_eq!(
            interpret(r#"dr1005({"result":"1","msg":"ok"});"#),
            AuthOutcome::Success
        );
        assert_eq!(
            interpret(r#"dr1005({"result":0,"msg":"IP: 10.20.30.40 已经在线！","ret_code":2});"#),
            AuthOutcome::AlreadyOnline
        );
        assert_eq!(
            interpret(r#"dr1005({"result":"0","msg":"已经在线","ret_code":"2"});"#),
            AuthOutcome::AlreadyOnline
        );
    }

    #[test]
    fn interpret_ac_fail_and_non_numeric_result() {
        let o = interpret(r#"dr1005({"result":0,"msg":"AC认证失败","ret_code":1});"#);
        assert_eq!(o, AuthOutcome::Failed { msg: "AC认证失败".into() });
        let bad = interpret(r#"dr1005({"result":"abc","msg":"ok"});"#);
        assert!(matches!(bad, AuthOutcome::Failed { .. }));
    }

    #[test]
    fn interpret_garbage() {
        assert!(matches!(interpret("not jsonp"), AuthOutcome::Failed { .. }));
    }

    #[test]
    fn urlencode_edge_empty_and_special() {
        assert_eq!(urlencode(""), "");
        assert_eq!(urlencode("=&%#+"), "%3D%26%25%23%2B");
        assert_eq!(urlencode("中文"), "%E4%B8%AD%E6%96%87");
        assert_eq!(urlencode("a b"), "a%20b");
        assert_eq!(urlencode("-_.~"), "-_.~");
    }

    #[test]
    fn urldecode_percent_encoded_msg() {
        let o = interpret(r#"dr1005({"result":0,"msg":"%E5%AF%86%E7%A0%81%E9%94%99%E8%AF%AF","ret_code":1});"#);
        assert_eq!(o, AuthOutcome::Failed { msg: "密码错误".into() });
    }

    #[test]
    fn parse_jsonp_msg_with_brackets() {
        let o = interpret(r#"dr1005({"result":0,"msg":"失败(原因:AC(x))","ret_code":1});"#);
        assert_eq!(o, AuthOutcome::Failed { msg: "失败(原因:AC(x))".into() });
    }

    #[test]
    fn interpret_unknown_result_code() {
        let o = interpret(r#"dr1005({"result":3,"msg":"奇怪"});"#);
        assert!(matches!(o, AuthOutcome::Failed { .. }));
    }

    #[test]
    fn parse_jsonp_no_parens() {
        assert!(matches!(interpret("dr1005"), AuthOutcome::Failed { .. }));
    }

    #[test]
    fn credential_error_stops_ip_iteration() {
        assert!(is_credential_error("密码错误"));
        assert!(is_credential_error("账号不存在"));
        assert!(!is_credential_error("AC认证失败"));
    }

    #[test]
    fn authenticate_with_ac_forwards_ac_params_over_real_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"dr1005({"result":1,"msg":"Portal协议认证成功！","ret_code":0});"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).unwrap();
            req
        });

        let mut cfg = Config::default();
        cfg.auth_url = format!("http://127.0.0.1:{port}/eportal/portal/login");
        cfg.student_id = "12345678".into();
        cfg.operator = Operator::Unicom;
        cfg.password = "TestPass123".into();

        let outcome = authenticate_with_ac(&cfg, Some(("10.10.102.49", "AC01", "10.20.30.40")));
        let captured_req = handle.join().unwrap();

        assert_eq!(outcome, AuthOutcome::Success);
        assert!(captured_req.contains("wlan_ac_ip=10.10.102.49"));
        assert!(captured_req.contains("wlan_ac_name=AC01"));
        assert!(captured_req.contains("wlan_user_ip=10.20.30.40"));
    }

    #[test]
    fn ip_score_ordering() {
        assert!(ip_score("10.20.30.40") > ip_score("192.168.100.100"));
        assert!(ip_score("172.29.144.2") > ip_score("169.254.1.1"));
        assert_eq!(ip_score("169.254.176.31"), 0);
        assert_eq!(ip_score("not-an-ip"), 0);
    }
}
