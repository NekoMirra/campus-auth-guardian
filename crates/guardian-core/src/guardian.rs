//! 守护循环：独立线程周期检测网络，断网/门户拦截时自动重连并指数退避。
//!
//! 并发语义：`Guardian` 可安全跨线程共享（内部 std 锁 + 原子旗标保护；
//! 同一时刻仅允许一次认证请求执行）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::auth::{self, AuthOutcome};
use crate::config::Config;
use crate::netcheck::{self, NetStatus};
use crate::{log_error, log_info, log_warn};

/// 刚认证成功后允许 `DnsPending` 缓冲的最长时间与最大连续次数。
const DNS_PENDING_GRACE_WINDOW: Duration = Duration::from_secs(20);
const DNS_PENDING_MAX_PROBES: u32 = 3;

/// 守护循环运行状态（对 UI 展示）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardianState {
    Stopped,
    Monitoring,
    Authenticating,
}

/// 发给 UI 的事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardianEvent {
    State(GuardianState),
    NetStatus {
        status: NetStatus,
        /// 仅在守护模式下从断网状态恢复连通时为 true
        reconnected: bool,
    },
    AuthResult {
        outcome: AuthOutcome,
        /// 仅在断网后自动重新认证成功时为 true
        notify: bool,
    },
    ConfigReloaded,
}

struct Inner {
    running: AtomicBool,
    shutdown: AtomicBool,
    /// 手动触发一次认证的旗标
    manual_kick: AtomicBool,
    /// 立即执行一次网络复检（配置变更/认证/注销/开启守护后置位）
    recheck_now: AtomicBool,
    state: Mutex<GuardianState>,
    cfg: Mutex<Config>,
    cfg_path: Mutex<std::path::PathBuf>,
    /// 认证互斥锁：防止手动认证与守护线程并发冲击门户
    auth_lock: Mutex<()>,
    /// 最近一次认证成功时刻（用于限定 DnsPending 缓冲窗）
    last_auth_ok: Mutex<Option<Instant>>,
}

pub struct Guardian {
    inner: Arc<Inner>,
    /// 事件接收端（clone 给 UI）
    pub events: crossbeam_channel::Receiver<GuardianEvent>,
    events_tx: crossbeam_channel::Sender<GuardianEvent>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Guardian {
    /// 创建守护器并启动工作线程；若配置 `guardian_enabled = true` 则自动进入守护监控。
    pub fn start(cfg: Config, cfg_path: std::path::PathBuf) -> Self {
        let initial_running = cfg.guardian_enabled;
        let initial_state = if initial_running {
            GuardianState::Monitoring
        } else {
            GuardianState::Stopped
        };
        let (tx, rx) = crossbeam_channel::unbounded();
        let inner = Arc::new(Inner {
            running: AtomicBool::new(initial_running),
            shutdown: AtomicBool::new(false),
            manual_kick: AtomicBool::new(false),
            recheck_now: AtomicBool::new(true),
            state: Mutex::new(initial_state),
            cfg: Mutex::new(cfg),
            cfg_path: Mutex::new(cfg_path),
            auth_lock: Mutex::new(()),
            last_auth_ok: Mutex::new(None),
        });
        let g = Self {
            inner,
            events: rx,
            events_tx: tx,
            handle: Mutex::new(None),
        };
        g.spawn_thread();
        g
    }

    fn spawn_thread(&self) {
        let inner = Arc::clone(&self.inner);
        let tx = self.events_tx.clone();
        let handle = std::thread::Builder::new()
            .name("guardian-loop".into())
            .spawn(move || run_loop(inner, tx))
            .expect("spawn guardian thread");
        *self.handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    /// 开启守护模式并持久化到 config.ini。
    pub fn enable(&self) {
        self.inner.running.store(true, Ordering::SeqCst);
        self.inner.recheck_now.store(true, Ordering::SeqCst);
        self.persist_guardian_enabled(true);
        self.set_state(GuardianState::Monitoring);
        log_info!("Guardian enabled");
    }

    /// 关闭守护模式并持久化到 config.ini。
    pub fn disable(&self) {
        self.inner.running.store(false, Ordering::SeqCst);
        self.persist_guardian_enabled(false);
        self.set_state(GuardianState::Stopped);
        log_info!("Guardian disabled");
    }

    fn persist_guardian_enabled(&self, enabled: bool) {
        let mut cfg = self.inner.cfg.lock().unwrap_or_else(|e| e.into_inner());
        if cfg.guardian_enabled == enabled {
            return;
        }
        cfg.guardian_enabled = enabled;
        let snapshot = cfg.clone();
        drop(cfg);
        let path = self
            .inner
            .cfg_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Err(e) = snapshot.save(&path) {
            log_warn!("保存守护开关状态失败: {e}");
        }
    }

    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }

    pub fn state(&self) -> GuardianState {
        *self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 手动触发一次异步认证（无论守护开关）。
    pub fn kick(&self) {
        self.inner.manual_kick.store(true, Ordering::SeqCst);
    }

    /// 请求后台线程立即执行一次网络状态复检。
    pub fn request_recheck(&self) {
        self.inner.recheck_now.store(true, Ordering::SeqCst);
    }

    /// 热重载配置文件。
    pub fn reload_config(&self) -> std::io::Result<()> {
        let path = self
            .inner
            .cfg_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let cfg = Config::load_or_create(&path)?;
        let enabled = cfg.guardian_enabled;
        *self.inner.cfg.lock().unwrap_or_else(|e| e.into_inner()) = cfg;
        self.inner.running.store(enabled, Ordering::SeqCst);
        self.inner.recheck_now.store(true, Ordering::SeqCst);
        self.set_state(if enabled {
            GuardianState::Monitoring
        } else {
            GuardianState::Stopped
        });
        self.events_tx.send(GuardianEvent::ConfigReloaded).ok();
        log_info!("配置已重载");
        Ok(())
    }

    /// 直接替换配置（UI 保存后调用）并持久化。
    pub fn update_config(&self, cfg: Config) -> std::io::Result<()> {
        let path = self
            .inner
            .cfg_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        cfg.save(&path)?;
        *self.inner.cfg.lock().unwrap_or_else(|e| e.into_inner()) = cfg;
        self.inner.recheck_now.store(true, Ordering::SeqCst);
        self.events_tx.send(GuardianEvent::ConfigReloaded).ok();
        log_info!("配置已保存");
        Ok(())
    }

    /// 当前配置快照。
    pub fn config(&self) -> Config {
        self.inner
            .cfg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 同步执行一次认证（阻塞调用线程，与守护循环互斥）。
    pub fn auth_once(&self) -> AuthOutcome {
        let r = do_auth(&self.inner, &self.events_tx, None, false);
        self.inner.recheck_now.store(true, Ordering::SeqCst);
        r
    }

    /// 同步执行一次门户注销并触发状态复检（不修改配置）。
    pub fn logout_once(&self) -> Result<String, String> {
        let _guard = self
            .inner
            .auth_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg = self
            .inner
            .cfg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let res = auth::logout(&cfg);
        *self
            .inner
            .last_auth_ok
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.inner.recheck_now.store(true, Ordering::SeqCst);
        res
    }

    /// 优雅停止工作线程（不篡改配置中的 `guardian_enabled`）。
    pub fn stop(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
    }

    fn set_state(&self, s: GuardianState) {
        *self.inner.state.lock().unwrap_or_else(|e| e.into_inner()) = s;
        self.events_tx.send(GuardianEvent::State(s)).ok();
    }
}

impl Drop for Guardian {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 判断当前是否仍处于“刚认证成功后的短暂 DNS 缓冲窗”内。
fn allow_dns_pending_grace(
    last_auth_ok: Option<Instant>,
    dns_pending_count: u32,
    now: Instant,
) -> bool {
    if dns_pending_count >= DNS_PENDING_MAX_PROBES {
        return false;
    }
    match last_auth_ok {
        Some(t) => now.saturating_duration_since(t) <= DNS_PENDING_GRACE_WINDOW,
        None => false,
    }
}

/// 判定本次认证结果是否应触发系统通知：仅限断网后的自动重新认证成功。
fn should_notify_auth(notify_on_success: bool, outcome: &AuthOutcome) -> bool {
    notify_on_success && matches!(outcome, AuthOutcome::Success)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BurstResult {
    /// 实际完成一次新认证（AuthOutcome::Success）
    Authenticated,
    /// 门户返回本机已在线（AuthOutcome::AlreadyOnline）
    AlreadyOnline,
    /// 重试耗尽或遇凭证错误
    Failed(u32),
}

fn run_loop(inner: Arc<Inner>, tx: crossbeam_channel::Sender<GuardianEvent>) {
    let mut next_check = Instant::now();
    let mut consecutive_failures: u32 = 0;
    let mut dns_pending_count: u32 = 0;
    // 仅追踪守护模式开启期间是否进入过断网/未认证状态，保证只在“断网 -> 重连”边沿发一次通知
    let mut was_offline = false;

    while !inner.shutdown.load(Ordering::SeqCst) {
        if inner.manual_kick.swap(false, Ordering::SeqCst) {
            do_auth(&inner, &tx, None, false);
            consecutive_failures = 0;
            dns_pending_count = 0;
            next_check = Instant::now();
        }

        let forced = inner.recheck_now.swap(false, Ordering::SeqCst);
        let now = Instant::now();
        if !forced && now < next_check {
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }

        let cfg = inner.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let status =
            netcheck::check_with_portal(&cfg.check_url, &cfg.auth_url, Duration::from_secs(8));

        if !inner.running.load(Ordering::SeqCst) {
            was_offline = false;
            consecutive_failures = 0;
            dns_pending_count = 0;
            tx.send(GuardianEvent::NetStatus {
                status,
                reconnected: false,
            })
            .ok();
            next_check = Instant::now() + cfg.check_interval;
            continue;
        }

        match status {
            NetStatus::Connected => {
                let reconnected = was_offline;
                was_offline = false;
                consecutive_failures = 0;
                dns_pending_count = 0;
                if reconnected {
                    log_info!("网络已从断开状态恢复连接");
                }
                tx.send(GuardianEvent::NetStatus {
                    status: NetStatus::Connected,
                    reconnected,
                })
                .ok();
                next_check = Instant::now() + cfg.check_interval;
            }
            NetStatus::DnsPending => {
                let last_ok = *inner.last_auth_ok.lock().unwrap_or_else(|e| e.into_inner());
                if allow_dns_pending_grace(last_ok, dns_pending_count, Instant::now()) {
                    dns_pending_count += 1;
                    tx.send(GuardianEvent::NetStatus {
                        status: NetStatus::DnsPending,
                        reconnected: false,
                    })
                    .ok();
                    log_info!("认证生效中，外网暂未就绪（{dns_pending_count}/{DNS_PENDING_MAX_PROBES}），5s 后复检");
                    next_check = Instant::now() + Duration::from_secs(5);
                } else {
                    dns_pending_count = 0;
                    was_offline = true;
                    log_warn!("外网与 DNS 持续不可用，尝试触发门户重认证");
                    tx.send(GuardianEvent::NetStatus {
                        status: NetStatus::Disconnected {
                            reason: "外网与 DNS 持续不可用，正在尝试重认证".into(),
                        },
                        reconnected: false,
                    })
                    .ok();
                    match run_retry_burst(&inner, &tx, None, was_offline) {
                        BurstResult::Authenticated => {
                            was_offline = false;
                            consecutive_failures = 0;
                            next_check = Instant::now() + Duration::from_secs(3);
                        }
                        BurstResult::AlreadyOnline => {
                            // 门户已在线但外网与 DNS 仍不通：指数退避，防止高频反复重认证
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            let backoff = backoff_delay(&cfg, consecutive_failures);
                            log_warn!("门户已在线但外网仍不可达，{}s 后再复检", backoff.as_secs());
                            next_check = Instant::now() + backoff;
                        }
                        BurstResult::Failed(n) => {
                            consecutive_failures = n;
                            next_check = Instant::now() + backoff_delay(&cfg, consecutive_failures);
                        }
                    }
                }
            }
            NetStatus::CaptivePortal { redirect } => {
                was_offline = true;
                dns_pending_count = 0;
                tx.send(GuardianEvent::NetStatus {
                    status: NetStatus::CaptivePortal {
                        redirect: redirect.clone(),
                    },
                    reconnected: false,
                })
                .ok();
                log_warn!("检测到 captive portal: {redirect}");
                let (ac_ip, ac_name, portal_user_ip) = netcheck::extract_ac_params(&redirect);
                log_info!("AC 参数: ip={ac_ip} name={ac_name} user_ip={portal_user_ip}");
                match run_retry_burst(
                    &inner,
                    &tx,
                    Some((ac_ip.as_str(), ac_name.as_str(), portal_user_ip.as_str())),
                    was_offline,
                ) {
                    BurstResult::Authenticated => {
                        was_offline = false;
                        consecutive_failures = 0;
                        next_check = Instant::now() + Duration::from_secs(3);
                    }
                    BurstResult::AlreadyOnline => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        next_check = Instant::now() + backoff_delay(&cfg, consecutive_failures);
                    }
                    BurstResult::Failed(n) => {
                        consecutive_failures = n;
                        next_check = Instant::now() + backoff_delay(&cfg, consecutive_failures);
                    }
                }
            }
            NetStatus::Disconnected { reason } => {
                was_offline = true;
                dns_pending_count = 0;
                tx.send(GuardianEvent::NetStatus {
                    status: NetStatus::Disconnected {
                        reason: reason.clone(),
                    },
                    reconnected: false,
                })
                .ok();
                log_warn!("网络不可达: {reason}");
                consecutive_failures = consecutive_failures.saturating_add(1);
                let backoff = backoff_delay(&cfg, consecutive_failures);
                next_check = Instant::now() + backoff;
            }
        }
    }
}

/// 指数退避：retry_interval * 2^(failures-1)，封顶 600s。
fn backoff_delay(cfg: &Config, failures: u32) -> Duration {
    if failures == 0 {
        return cfg.check_interval;
    }
    let exp = failures.saturating_sub(1).min(10);
    let secs = cfg
        .retry_interval
        .as_secs()
        .saturating_mul(1u64 << exp)
        .min(600);
    Duration::from_secs(secs)
}

/// 一轮认证爆发：最多 cfg.max_retries 次，每次间隔 retry_interval（响应关闭旗标）。
fn run_retry_burst(
    inner: &Arc<Inner>,
    tx: &crossbeam_channel::Sender<GuardianEvent>,
    ac: Option<(&str, &str, &str)>,
    notify_on_success: bool,
) -> BurstResult {
    let cfg = inner.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for attempt in 1..=cfg.max_retries {
        if inner.shutdown.load(Ordering::SeqCst) || !inner.running.load(Ordering::SeqCst) {
            return BurstResult::Failed(0);
        }
        let outcome = do_auth(inner, tx, ac, notify_on_success);
        match &outcome {
            AuthOutcome::Success => return BurstResult::Authenticated,
            AuthOutcome::AlreadyOnline => return BurstResult::AlreadyOnline,
            AuthOutcome::Failed { msg } if auth::is_credential_error(msg) => {
                log_error!("认证返回凭证错误（{msg}），停止自动重试，请检查账号/密码/运营商");
                return BurstResult::Failed(cfg.max_retries);
            }
            _ => {}
        }
        log_warn!("第 {attempt}/{} 次认证失败", cfg.max_retries);
        if attempt < cfg.max_retries {
            interruptible_sleep(inner, cfg.retry_interval);
        }
    }
    log_error!("连续 {} 次认证失败，进入退避等待", cfg.max_retries);
    BurstResult::Failed(cfg.max_retries)
}

fn interruptible_sleep(inner: &Arc<Inner>, total: Duration) {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if inner.shutdown.load(Ordering::SeqCst) || !inner.running.load(Ordering::SeqCst) {
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(rem.min(Duration::from_millis(250)));
    }
}

fn do_auth(
    inner: &Arc<Inner>,
    tx: &crossbeam_channel::Sender<GuardianEvent>,
    ac: Option<(&str, &str, &str)>,
    notify_on_success: bool,
) -> AuthOutcome {
    let _guard = inner.auth_lock.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = inner.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone();
    inner_state(inner, GuardianState::Authenticating, tx);
    let outcome = auth::authenticate_with_ac(&cfg, ac);
    if matches!(outcome, AuthOutcome::Success) {
        *inner.last_auth_ok.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }
    let notify = should_notify_auth(notify_on_success, &outcome);
    tx.send(GuardianEvent::AuthResult {
        outcome: outcome.clone(),
        notify,
    })
    .ok();
    let restore = if inner.running.load(Ordering::SeqCst) {
        GuardianState::Monitoring
    } else {
        GuardianState::Stopped
    };
    inner_state(inner, restore, tx);
    match &outcome {
        AuthOutcome::Success => log_info!("认证成功"),
        AuthOutcome::AlreadyOnline => log_info!("已在线，无需认证"),
        AuthOutcome::Failed { msg } => log_error!("认证失败: {msg}"),
        AuthOutcome::NetworkError { msg } => log_error!("认证网络错误: {msg}"),
    }
    outcome
}

fn inner_state(
    inner: &Arc<Inner>,
    s: GuardianState,
    tx: &crossbeam_channel::Sender<GuardianEvent>,
) {
    *inner.state.lock().unwrap_or_else(|e| e.into_inner()) = s;
    tx.send(GuardianEvent::State(s)).ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let mut cfg = Config::default();
        cfg.retry_interval = Duration::from_secs(10);
        assert_eq!(backoff_delay(&cfg, 0), Duration::from_secs(30));
        assert_eq!(backoff_delay(&cfg, 1), Duration::from_secs(10));
        assert_eq!(backoff_delay(&cfg, 2), Duration::from_secs(20));
        assert_eq!(backoff_delay(&cfg, 3), Duration::from_secs(40));
        assert_eq!(backoff_delay(&cfg, 8), Duration::from_secs(600));
    }

    #[test]
    fn dns_pending_grace_is_strictly_bounded() {
        let now = Instant::now();
        // 未曾认证成功 → 不允许无限等待 DnsPending
        assert!(!allow_dns_pending_grace(None, 0, now));
        // 刚认证成功且未超次数 → 允许缓冲
        assert!(allow_dns_pending_grace(
            Some(now),
            0,
            now + Duration::from_secs(5)
        ));
        assert!(allow_dns_pending_grace(
            Some(now),
            2,
            now + Duration::from_secs(15)
        ));
        // 超过次数或超过时间窗 → 停止缓冲，触发重认证
        assert!(!allow_dns_pending_grace(
            Some(now),
            3,
            now + Duration::from_secs(5)
        ));
        assert!(!allow_dns_pending_grace(
            Some(now),
            0,
            now + Duration::from_secs(25)
        ));
    }

    #[test]
    fn notify_only_on_auto_reconnect_success() {
        assert!(should_notify_auth(true, &AuthOutcome::Success));
        assert!(!should_notify_auth(false, &AuthOutcome::Success));
        assert!(!should_notify_auth(true, &AuthOutcome::AlreadyOnline));
        assert!(!should_notify_auth(false, &AuthOutcome::AlreadyOnline));
        assert!(!should_notify_auth(
            true,
            &AuthOutcome::Failed {
                msg: "AC认证失败".into()
            }
        ));
        assert!(!should_notify_auth(
            true,
            &AuthOutcome::NetworkError {
                msg: "timeout".into()
            }
        ));
    }
}
