//! 网络连通性检测、Dr.COM 门户状态查询与 captive portal 识别。
//!
//! 设计原则：
//! - 全部使用原生直连 TCP，彻底绕过系统代理与 HTTP_PROXY 环境变量。
//! - 优先查询校园网门户 80 端口 `/drcom/chkstatus`（纯内网 IP 直连，零 DNS 依赖），
//!   在未认证且外网 DNS 被阻断时也能立刻识别为 CaptivePortal，杜绝 DnsPending 无限循环。
//! - 读取 HTTP 响应头 + 前 8KB body，识别 3xx 门户跳转与 200 OK JS/meta 劫持页，
//!   同时排除正常网站同域 HTTP→HTTPS 升级跳转造成的误判。

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::Value;

use crate::config::Config;
use crate::ipdetect::is_valid_campus_ip;
use crate::log_warn;

/// 纯 IP 外网 HTTP 探测地址（不依赖本机 DNS；任一返回非劫持有效 HTTP 响应即表明外网已放行）。
const RAW_IP_PROBE_HOSTS: &[&str] = &["223.5.5.5", "1.1.1.1"];
/// 标准 HTTP 204 连通性校验地址（当 check_url 出现同域 HTTPS 跳转时用于二次确认）。
const STANDARD_204_URL: &str = "http://connect.rom.miui.com/generate_204";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetStatus {
    /// 真实外网已连通
    Connected,
    /// 被劫持到认证门户或门户明确报告未认证（redirect 携带重定向/参数 URL）
    CaptivePortal { redirect: String },
    /// 门户已在线或外网 IP 可达，仅 DNS 暂未就绪（由守护循环限时缓冲）
    DnsPending,
    /// 无法联网（门户与外网均不可达）
    Disconnected { reason: String },
}

/// Dr.COM `/drcom/chkstatus` 返回的权威终端状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalStatus {
    pub online: bool,
    pub client_ip: Option<String>,
    pub ac_ip: Option<String>,
    pub mac: Option<String>,
    pub uid: Option<String>,
}

/// 从 captive portal 重定向 URL 提取 AC 参数（wlanacip / wlanacname / wlanuserip）。
pub fn extract_ac_params(redirect: &str) -> (String, String, String) {
    let query = redirect.split('?').nth(1).unwrap_or("");
    let get_any = |keys: &[&str]| -> String {
        query
            .split('&')
            .find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                keys.iter()
                    .any(|want| k.eq_ignore_ascii_case(want))
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_default()
    };
    let ac_ip = get_any(&["wlanacip", "acip", "switchip", "nasip", "nas-ip"]);
    let ac_name = get_any(&["wlanacname", "sysname", "nasname", "nas-name"]);
    let user_ip = get_any(&["wlanuserip", "userip", "user-ip", "ip", "client_ip", "uip"]);
    (ac_ip, ac_name, user_ip)
}

/// 解析 `/drcom/chkstatus` 的 JSONP 响应体。
pub fn parse_chkstatus_jsonp(text: &str) -> Option<PortalStatus> {
    let start = text.find('(')?;
    let end = text.rfind(')')?;
    if start >= end {
        return None;
    }
    let v: Value = serde_json::from_str(&text[start + 1..end]).ok()?;
    let result = json_i64(v.get("result")?)?;
    let pick_ip = |keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|k| {
            let s = v.get(*k)?.as_str()?.trim();
            is_valid_campus_ip(s).then(|| s.to_string())
        })
    };
    let client_ip = pick_ip(&["v46ip", "v4ip", "ss5"]);
    let ac_ip = pick_ip(&["ss6"]);
    let mac = ["olmac", "ss4"].iter().find_map(|k| {
        let m = v
            .get(*k)?
            .as_str()?
            .trim()
            .replace(['-', ':'], "")
            .to_ascii_lowercase();
        (m.len() == 12 && m != "000000000000" && m != "111111111111").then_some(m)
    });
    let uid = v
        .get("uid")
        .and_then(|u| u.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    Some(PortalStatus {
        online: result == 1,
        client_ip,
        ac_ip,
        mac,
        uid,
    })
}

fn json_i64(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.trim().parse().ok())
}

/// 直连门户 80 端口查询 `/drcom/chkstatus`，返回权威在线状态与客户端真实 IPv4。
pub fn query_drcom_status(portal_host: &str, timeout: Duration) -> Option<PortalStatus> {
    let resp = raw_http_get(
        portal_host,
        80,
        "/drcom/chkstatus?callback=dr1002",
        portal_host,
        timeout,
    )
    .ok()?;
    if resp.status != 200 {
        return None;
    }
    parse_chkstatus_jsonp(&resp.body)
}

/// 综合连通性检测（推荐使用）：结合门户 `/drcom/chkstatus` 与外网探测。
pub fn check_with_portal(check_url: &str, auth_url: &str, timeout: Duration) -> NetStatus {
    let portal_host = Config::extract_host(auth_url);
    let portal_status = portal_host
        .as_deref()
        .and_then(|h| query_drcom_status(h, timeout.min(Duration::from_millis(2500))));

    // 1) 门户明确报告本机未认证：无需等待外网 DNS，直接收集 AC 参数并返回 CaptivePortal
    if let Some(ps) = &portal_status {
        if !ps.online {
            let redirect = probe_captive_redirect_raw(Duration::from_secs(2))
                .unwrap_or_else(|| synth_portal_redirect(portal_host.as_deref().unwrap_or(""), ps));
            return NetStatus::CaptivePortal { redirect };
        }
    }

    // 2) 外网真实连通性探测
    let outer = check_url_inner(check_url, timeout, portal_status.as_ref());
    if matches!(outer, NetStatus::Connected) {
        return NetStatus::Connected;
    }

    // 3) 若 check_url 因同域 HTTPS 跳转或异常未通过，再用标准 204 端点二次确认
    if let NetStatus::Disconnected { .. } = outer {
        if !check_url.eq_ignore_ascii_case(STANDARD_204_URL) {
            if let NetStatus::Connected = check_url_inner(
                STANDARD_204_URL,
                timeout.min(Duration::from_secs(4)),
                portal_status.as_ref(),
            ) {
                return NetStatus::Connected;
            }
        }
    }

    outer
}

/// 兼容单 URL 检测入口（无门户上下文时自动在 DNS 失败后做纯 IP 劫持探测）。
pub fn check(url: &str, timeout: Duration) -> NetStatus {
    check_url_inner(url, timeout, None)
}

fn check_url_inner(url: &str, timeout: Duration, portal: Option<&PortalStatus>) -> NetStatus {
    if url.starts_with("https://") {
        return check_https(url, timeout);
    }
    let (host, port, path) = match parse_http_url(url) {
        Some(p) => p,
        None => {
            return NetStatus::Disconnected {
                reason: format!("非法检测地址: {url}"),
            }
        }
    };

    match raw_http_get(&host, port, &path, &host, timeout) {
        Ok(resp) => classify_http_response(&host, &path, &resp),
        Err(RawHttpErr::DnsFailed(e)) => {
            // 本机系统 DNS 失败（os error 11001）时，直连公网 IP:80 区分三类情况：
            // 1) 被 AC 劫持返回门户页 -> CaptivePortal
            // 2) 收到真实外网 HTTP 响应 -> 外网已放行（仅系统 DNS 故障或代理远端解析），判定 Connected
            // 3) 纯 IP 也不可达 -> 门户在线时暂记 DnsPending，否则 Disconnected
            match probe_raw_ip(Duration::from_secs(2)) {
                RawIpProbe::CaptivePortal(redirect) => NetStatus::CaptivePortal { redirect },
                RawIpProbe::Reachable => NetStatus::Connected,
                RawIpProbe::Unreachable => {
                    if portal.is_some_and(|p| p.online) {
                        log_warn!(
                            "DNS 解析 {host}:{port} 失败: {e}（门户已在线，外网直连暂不可达）"
                        );
                        return NetStatus::DnsPending;
                    }
                    log_warn!("DNS 解析 {host}:{port} 失败: {e}");
                    NetStatus::Disconnected {
                        reason: format!("DNS 解析 {host} 失败: {e}"),
                    }
                }
            }
        }
        Err(RawHttpErr::Io(reason)) => NetStatus::Disconnected { reason },
    }
}

/// 拼装合成门户重定向 URL（当 chkstatus 已拿到 client_ip/ac_ip 但无 302 重定向时）。
fn synth_portal_redirect(portal_host: &str, ps: &PortalStatus) -> String {
    let mut qs = Vec::new();
    if let Some(ip) = &ps.client_ip {
        qs.push(format!("wlanuserip={ip}"));
    }
    if let Some(ac) = &ps.ac_ip {
        qs.push(format!("wlanacip={ac}"));
    }
    if qs.is_empty() {
        format!("http://{portal_host}/")
    } else {
        format!("http://{portal_host}/?{}", qs.join("&"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawIpProbe {
    /// 收到真实外网 HTTP 响应且无门户劫持
    Reachable,
    /// 被 AC 劫持到门户登录页
    CaptivePortal(String),
    /// 纯 IP 探测连接失败或无有效响应
    Unreachable,
}

fn classify_raw_ip_response(probe_host: &str, resp: &RawHttpResp) -> RawIpProbe {
    if let Some(loc) = resp.location.as_deref() {
        let lower = loc.trim().to_ascii_lowercase();
        let is_https_public = lower.starts_with("https://")
            && !has_portal_hint(&lower)
            && !Config::extract_host(loc)
                .and_then(|h| h.parse::<Ipv4Addr>().ok())
                .is_some_and(is_private_v4);
        if !is_https_public && is_portal_redirect(probe_host, loc) {
            return RawIpProbe::CaptivePortal(loc.to_string());
        }
        return RawIpProbe::Reachable;
    }
    if let Some(portal_url) = detect_portal_in_body(&resp.body) {
        return RawIpProbe::CaptivePortal(portal_url);
    }
    // 2xx/3xx/4xx（如 223.5.5.5 返回 404、1.1.1.1 返回 403）说明真实外网已放行
    if (200..500).contains(&resp.status) {
        return RawIpProbe::Reachable;
    }
    RawIpProbe::Unreachable
}

/// 向公网纯 IP:80 发无 DNS HTTP 请求，同时区分外网已放行、门户劫持与完全不可达。
fn probe_raw_ip(timeout: Duration) -> RawIpProbe {
    for &ip in RAW_IP_PROBE_HOSTS {
        if let Ok(resp) = raw_http_get(ip, 80, "/", ip, timeout) {
            match classify_raw_ip_response(ip, &resp) {
                RawIpProbe::Unreachable => continue,
                decided => return decided,
            }
        }
    }
    RawIpProbe::Unreachable
}

/// 仅提取纯 IP 探测捕获到的门户重定向 URL。
fn probe_captive_redirect_raw(timeout: Duration) -> Option<String> {
    match probe_raw_ip(timeout) {
        RawIpProbe::CaptivePortal(url) => Some(url),
        RawIpProbe::Reachable | RawIpProbe::Unreachable => None,
    }
}

#[derive(Debug)]
struct RawHttpResp {
    status: u16,
    location: Option<String>,
    body: String,
}

#[derive(Debug)]
enum RawHttpErr {
    DnsFailed(String),
    Io(String),
}

fn raw_http_get(
    host: &str,
    port: u16,
    path: &str,
    host_header: &str,
    timeout: Duration,
) -> Result<RawHttpResp, RawHttpErr> {
    let addr = format!("{host}:{port}");
    let sockaddrs: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| RawHttpErr::DnsFailed(e.to_string()))?
        .collect();
    if sockaddrs.is_empty() {
        return Err(RawHttpErr::DnsFailed("解析结果为空".into()));
    }

    let mut last_err: Option<std::io::Error> = None;
    let mut stream = None;
    for sa in &sockaddrs {
        match TcpStream::connect_timeout(sa, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        let reason = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "无可用地址".into());
        RawHttpErr::Io(format!("连接 {addr} 失败: {reason}"))
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: CampusAuthGuardian/2.3\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| RawHttpErr::Io(format!("发送失败: {e}")))?;

    // 读取响应头 + 最多 8KB body（按 Content-Length / 204 / chunked 提前结束，避免 Dr.COM 忽略 Connection: close 时干等超时）
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut expected_body: Option<usize> = None;
    let mut is_chunked = false;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(he) = find_header_end(&buf) {
                        header_end = Some(he);
                        let head_str = String::from_utf8_lossy(&buf[..he]);
                        let code = parse_status_code(&head_str);
                        if matches!(code, Some(204 | 304)) {
                            break;
                        }
                        expected_body = parse_content_length(&head_str);
                        is_chunked = is_chunked_encoding(&head_str);
                    }
                }
                if let Some(he) = header_end {
                    let body_len = buf.len().saturating_sub(he);
                    if let Some(cl) = expected_body {
                        if body_len >= cl.min(8192) {
                            break;
                        }
                    } else if is_chunked && buf[he..].windows(5).any(|w| w == b"0\r\n\r\n") {
                        break;
                    }
                    if body_len >= 8192 {
                        break;
                    }
                }
                if buf.len() >= 16 * 1024 {
                    break;
                }
            }
            Err(_) if !buf.is_empty() => break,
            Err(e) => return Err(RawHttpErr::Io(format!("读取失败: {e}"))),
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = match raw.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (raw.as_ref(), ""),
    };
    let status =
        parse_status_code(head).ok_or_else(|| RawHttpErr::Io("无有效 HTTP 响应".into()))?;
    let location = extract_location(head);

    Ok(RawHttpResp {
        status,
        location,
        body: body.to_string(),
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|l| {
        let (name, v) = l.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
    })
}

fn is_chunked_encoding(head: &str) -> bool {
    head.lines().any(|l| {
        l.split_once(':').is_some_and(|(name, v)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    })
}

fn parse_status_code(head: &str) -> Option<u16> {
    let first = head.lines().next()?;
    if !first.starts_with("HTTP/1.") {
        return None;
    }
    first.split_whitespace().nth(1)?.parse().ok()
}

/// 从 HTTP 响应头提取 Location（仅 301/302/303/307/308，头名大小写不敏感）。
fn extract_location(head: &str) -> Option<String> {
    let code = parse_status_code(head)?;
    if !matches!(code, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    head.lines().find_map(|l| {
        let (name, v) = l.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("location")
            .then(|| v.trim().trim_end_matches('\r').to_string())
    })
}

/// 分类 HTTP 探测响应：区分真实外网连通、3xx 门户重定向、200 JS/meta 门户劫持。
fn classify_http_response(req_host: &str, req_path: &str, resp: &RawHttpResp) -> NetStatus {
    if let Some(loc) = &resp.location {
        if is_portal_redirect(req_host, loc) {
            return NetStatus::CaptivePortal {
                redirect: loc.clone(),
            };
        }
        // 同域 HTTP→HTTPS 升级跳转（如 http://www.baidu.com -> https://www.baidu.com/）属于正常外网
        return NetStatus::Connected;
    }
    if resp.status == 204 {
        return NetStatus::Connected;
    }
    if (200..300).contains(&resp.status) {
        if let Some(portal_url) = detect_portal_in_body(&resp.body) {
            return NetStatus::CaptivePortal {
                redirect: portal_url,
            };
        }
        // 对明确要求 204 的端点，200 但非空 body 很可能是劫持页
        if req_path.contains("generate_204") && !resp.body.trim().is_empty() {
            return NetStatus::CaptivePortal {
                redirect: format!("http://{req_host}{req_path}"),
            };
        }
        return NetStatus::Connected;
    }
    NetStatus::Disconnected {
        reason: format!("HTTP {}", resp.status),
    }
}

/// 判断 3xx Location 是否为校园网门户劫持（而非目标站自身的同域 HTTPS 跳转或相对路径）。
pub fn is_portal_redirect(orig_host: &str, location: &str) -> bool {
    let loc = location.trim();
    if loc.is_empty() || loc.starts_with('/') {
        return false;
    }
    let lower = loc.to_ascii_lowercase();
    if has_portal_hint(&lower) {
        return true;
    }
    let Some(target_host) = Config::extract_host(loc) else {
        return false;
    };
    // 跳转到私有内网 IP（10.x / 172.16-31.x / 192.168.x）必为内网门户
    if let Ok(IpAddr::V4(v4)) = target_host.parse::<IpAddr>() {
        if is_private_v4(v4) && !orig_host.eq_ignore_ascii_case(&target_host) {
            return true;
        }
    }
    // 同站点（完全相同或同主域，如 baidu.com / www.baidu.com）不算门户劫持
    !same_registrable_domain(orig_host, &target_host)
}
fn has_portal_hint(lower: &str) -> bool {
    const PORTAL_HINTS: &[&str] = &[
        "wlanuserip=",
        "wlanacip=",
        "wlanacname=",
        "/eportal",
        "/drcom",
        "a79.htm",
        "srun_portal",
        "portal/login",
    ];
    PORTAL_HINTS.iter().any(|h| lower.contains(h))
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn same_registrable_domain(a: &str, b: &str) -> bool {
    let a = a.to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    if a == b {
        return true;
    }
    fn tail2(h: &str) -> Option<(&str, &str)> {
        let mut it = h.rsplit('.');
        let tld = it.next()?;
        let sld = it.next()?;
        Some((sld, tld))
    }
    match (tail2(&a), tail2(&b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// 识别 HTTP 200 响应体中的校园网门户劫持特征（Dr.COM 登录页、JS 跳转、meta refresh）。
pub fn detect_portal_in_body(body: &str) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let is_drcom_page = lower.contains("dr.comwebloginid")
        || lower.contains("eportal/index.jsp")
        || lower.contains("eportal/portal/login")
        || lower.contains("wlanuserip=")
        || lower.contains("wlanacip=");

    if let Some(url) = extract_embedded_http_url(body) {
        if is_drcom_page
            || lower.contains("location.href")
            || lower.contains("location.replace")
            || lower.contains("http-equiv=\"refresh\"")
            || lower.contains("http-equiv='refresh'")
        {
            let u_lower = url.to_ascii_lowercase();
            let looks_portal = u_lower.contains("wlanuserip=")
                || u_lower.contains("wlanacip=")
                || u_lower.contains("/eportal")
                || u_lower.contains("/drcom")
                || u_lower.contains("a79.htm")
                || Config::extract_host(&url)
                    .and_then(|h| h.parse::<Ipv4Addr>().ok())
                    .is_some_and(is_private_v4);
            if looks_portal {
                return Some(url);
            }
        }
    }
    if is_drcom_page {
        return Some(String::new());
    }
    None
}

/// 从 JS/HTML 文本中提取第一个 `http://...` URL（截至引号/空白/右尖括号）。
fn extract_embedded_http_url(text: &str) -> Option<String> {
    let idx = text.find("http://")?;
    let rest = &text[idx..];
    let end = rest
        .find(['\'', '"', '<', '>', ' ', '\r', '\n', ';', ')'])
        .unwrap_or(rest.len());
    let url = rest[..end].trim();
    (url.len() > "http://".len()).then(|| url.to_string())
}

fn check_https(url: &str, timeout: Duration) -> NetStatus {
    match ureq::AgentBuilder::new()
        .timeout(timeout)
        .timeout_connect(timeout)
        .redirects(0)
        .build()
        .get(url)
        .call()
    {
        Ok(_) => NetStatus::Connected,
        Err(ureq::Error::Status(code, resp)) => {
            let loc = resp.header("location").map(|s| s.to_string());
            let orig = Config::extract_host(url).unwrap_or_default();
            match loc {
                Some(l) if (300..400).contains(&code) && is_portal_redirect(&orig, &l) => {
                    NetStatus::CaptivePortal { redirect: l }
                }
                _ => NetStatus::Connected,
            }
        }
        Err(e) => NetStatus::Disconnected {
            reason: e.to_string(),
        },
    }
}

/// 解析 http://host[:port]/path；返回 (host, port, path)。
pub fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().ok()?;
            if port == 0 {
                return None; // 端口 0 无效
            }
            (h, port)
        }
        None => (hostport, 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port, path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parse() {
        assert_eq!(
            parse_http_url("http://www.baidu.com"),
            Some(("www.baidu.com".into(), 80, "/".into()))
        );
        assert_eq!(
            parse_http_url("http://10.10.102.50:801/a79.htm?x=1"),
            Some(("10.10.102.50".into(), 801, "/a79.htm?x=1".into()))
        );
        assert_eq!(parse_http_url("ftp://x"), None);
    }

    #[test]
    fn extract_ac_params_full_and_aliases() {
        let (ip, name, user) = extract_ac_params(
            "http://10.10.102.50/a79.htm?wlanuserip=10.52.16.83&wlanacname=AC01&wlanacip=10.10.102.49",
        );
        assert_eq!(ip, "10.10.102.49");
        assert_eq!(name, "AC01");
        assert_eq!(user, "10.52.16.83");
    }

    #[test]
    fn extract_ac_params_missing_and_case() {
        let (ip, name, user) = extract_ac_params("http://x/a.htm?WLANACIP=1.2.3.4&WlanAcName=AC1");
        assert_eq!(ip, "1.2.3.4");
        assert_eq!(name, "AC1");
        assert_eq!(user, "");
    }

    #[test]
    fn extract_ac_params_no_query() {
        let (ip, name, user) = extract_ac_params("http://x/a.htm");
        assert_eq!((ip.as_str(), name.as_str(), user.as_str()), ("", "", ""));
    }

    #[test]
    fn url_parse_edge_ports() {
        assert_eq!(
            parse_http_url("http://h:65535/"),
            Some(("h".into(), 65535, "/".into()))
        );
        assert_eq!(parse_http_url("http://h:0/"), None);
        assert_eq!(parse_http_url("http://h:abc/"), None);
        assert_eq!(
            parse_http_url("http://h/a?b=c&d=e"),
            Some(("h".into(), 80, "/a?b=c&d=e".into()))
        );
    }

    #[test]
    fn location_extraction_case_insensitive() {
        let head = "HTTP/1.1 302 Found\r\nlocation: http://x/\r\n\r\n";
        assert_eq!(extract_location(head), Some("http://x/".into()));
        let head2 = "HTTP/1.1 302 Found\r\n\r\n";
        assert_eq!(extract_location(head2), None);
    }

    #[test]
    fn same_domain_https_upgrade_is_not_portal() {
        assert!(!is_portal_redirect(
            "www.baidu.com",
            "https://www.baidu.com/"
        ));
        assert!(!is_portal_redirect("www.baidu.com", "https://m.baidu.com/"));
        assert!(!is_portal_redirect("www.baidu.com", "/index.html"));
        assert!(is_portal_redirect(
            "www.baidu.com",
            "http://10.10.102.50/a79.htm?wlanuserip=10.52.16.83"
        ));
        assert!(is_portal_redirect("223.5.5.5", "http://10.10.102.50/"));
    }

    #[test]
    fn detects_200_js_and_drcom_portal_body() {
        let js_hijack = r#"<html><script>top.self.location.href='http://10.10.102.50/a79.htm?wlanuserip=10.52.16.83&wlanacip=10.10.102.49';</script></html>"#;
        assert_eq!(
            detect_portal_in_body(js_hijack).as_deref(),
            Some("http://10.10.102.50/a79.htm?wlanuserip=10.52.16.83&wlanacip=10.10.102.49")
        );
        let normal_baidu =
            "<html><head><title>百度一下，你就知道</title></head><body>ok</body></html>";
        assert_eq!(detect_portal_in_body(normal_baidu), None);
    }

    #[test]
    fn parses_drcom_chkstatus_online_and_offline() {
        let online = r#"dr1002({"result":1,"v46ip":"10.52.16.83","v4ip":"10.52.16.83","ss5":"10.52.16.83","ss6":"10.10.102.50","olmac":"400260a28a16","uid":"12345678@unicom"})"#;
        let ps = parse_chkstatus_jsonp(online).unwrap();
        assert!(ps.online);
        assert_eq!(ps.client_ip.as_deref(), Some("10.52.16.83"));
        assert_eq!(ps.ac_ip.as_deref(), Some("10.10.102.50"));
        assert_eq!(ps.mac.as_deref(), Some("400260a28a16"));
        assert_eq!(ps.uid.as_deref(), Some("12345678@unicom"));

        let offline = r#"dr1002({"result":0,"v46ip":"10.52.16.83","ss4":"000000000000","ss6":"10.10.102.50"})"#;
        let ps2 = parse_chkstatus_jsonp(offline).unwrap();
        assert!(!ps2.online);
        assert_eq!(ps2.client_ip.as_deref(), Some("10.52.16.83"));
        assert_eq!(ps2.mac, None);
    }

    #[test]
    fn dns_pending_is_not_disconnected() {
        let s = NetStatus::DnsPending;
        assert!(matches!(s, NetStatus::DnsPending));
        assert_ne!(s, NetStatus::Disconnected { reason: "x".into() });
    }

    #[test]
    fn raw_http_get_returns_promptly_on_keep_alive_content_length() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let body = r#"dr1002({"result":1,"v4ip":"10.20.30.40"})"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                // 故意保持连接打开 3 秒，验证客户端不干等超时
                std::thread::sleep(Duration::from_secs(3));
            }
        });

        let started = std::time::Instant::now();
        let resp = raw_http_get(
            "127.0.0.1",
            port,
            "/drcom/chkstatus",
            "127.0.0.1",
            Duration::from_secs(4),
        )
        .expect("should parse keep-alive response");
        let elapsed = started.elapsed();
        assert_eq!(resp.status, 200);
        assert!(resp.body.contains("10.20.30.40"));
        assert!(
            elapsed < Duration::from_secs(1),
            "expected prompt return on Content-Length, got {elapsed:?}"
        );
        drop(handle);
    }

    #[test]
    fn raw_ip_probe_distinguishes_reachable_portal_and_server_error() {
        let ali_404 = RawHttpResp {
            status: 404,
            location: None,
            body: "\n".into(),
        };
        assert_eq!(
            classify_raw_ip_response("223.5.5.5", &ali_404),
            RawIpProbe::Reachable
        );

        let cf_403 = RawHttpResp {
            status: 403,
            location: None,
            body: "Forbidden".into(),
        };
        assert_eq!(
            classify_raw_ip_response("1.1.1.1", &cf_403),
            RawIpProbe::Reachable
        );

        let https_redirect = RawHttpResp {
            status: 301,
            location: Some("https://one.one.one.one/".into()),
            body: String::new(),
        };
        assert_eq!(
            classify_raw_ip_response("1.1.1.1", &https_redirect),
            RawIpProbe::Reachable
        );

        let portal_302 = RawHttpResp {
            status: 302,
            location: Some("http://10.10.102.50/a79.htm?wlanuserip=10.20.30.40".into()),
            body: String::new(),
        };
        assert_eq!(
            classify_raw_ip_response("223.5.5.5", &portal_302),
            RawIpProbe::CaptivePortal("http://10.10.102.50/a79.htm?wlanuserip=10.20.30.40".into())
        );

        let portal_200_js = RawHttpResp {
            status: 200,
            location: None,
            body: "<script>location.href='http://10.10.102.50/eportal/index.jsp?wlanacip=10.10.102.49'</script>".into(),
        };
        assert!(matches!(
            classify_raw_ip_response("223.5.5.5", &portal_200_js),
            RawIpProbe::CaptivePortal(_)
        ));

        let err_502 = RawHttpResp {
            status: 502,
            location: None,
            body: "Bad Gateway".into(),
        };
        assert_eq!(
            classify_raw_ip_response("223.5.5.5", &err_502),
            RawIpProbe::Unreachable
        );
    }
}
