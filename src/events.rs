//! Process-wide event channel between the VPN engine and a front end (the TUI).
//!
//! The engine reports lifecycle changes, session details and traffic counters
//! here instead of printing. When no sender is registered every call is a no-op.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnState {
    Idle,
    Preparing,
    WaitingSaml,
    Authenticating,
    Negotiating,
    Connected,
    Disconnecting,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionInfo {
    pub peer_cert_sha256: String,
    pub gateway: Option<String>,
    pub assigned_ip: Option<String>,
    pub dns_servers: Vec<String>,
    pub dns_suffix: Option<String>,
    pub route_count: usize,
    pub planned_actions: Vec<String>,
    pub interface: Option<String>,
    pub proxy_listen: Option<String>,
}

#[derive(Debug, Clone)]
pub enum VpnEvent {
    Log {
        level: u8,
        message: String,
    },
    State(ConnState),
    Session(Box<SessionInfo>),
    /// Final result of one connection attempt.
    Finished(std::result::Result<(), String>),
}

static SENDER: Mutex<Option<Sender<VpnEvent>>> = Mutex::new(None);
static PTY_TO_TLS: AtomicU64 = AtomicU64::new(0);
static TLS_TO_PTY: AtomicU64 = AtomicU64::new(0);

pub fn set_sender(sender: Option<Sender<VpnEvent>>) {
    if let Ok(mut guard) = SENDER.lock() {
        *guard = sender;
    }
}

pub fn is_active() -> bool {
    SENDER.lock().map(|guard| guard.is_some()).unwrap_or(false)
}

pub fn emit(event: VpnEvent) {
    if let Ok(guard) = SENDER.lock() {
        if let Some(sender) = guard.as_ref() {
            let _ = sender.send(event);
        }
    }
}

pub fn state(state: ConnState) {
    emit(VpnEvent::State(state));
}

pub fn reset_stats() {
    PTY_TO_TLS.store(0, Ordering::Relaxed);
    TLS_TO_PTY.store(0, Ordering::Relaxed);
}

pub fn add_tx_packet() {
    PTY_TO_TLS.fetch_add(1, Ordering::Relaxed);
}

pub fn add_rx_packet() {
    TLS_TO_PTY.fetch_add(1, Ordering::Relaxed);
}

/// Returns `(packets sent to gateway, packets received from gateway)`.
pub fn stats() -> (u64, u64) {
    (
        PTY_TO_TLS.load(Ordering::Relaxed),
        TLS_TO_PTY.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        // Other tests may bump the global counters concurrently, so compare deltas.
        let (tx, rx) = stats();
        add_tx_packet();
        add_tx_packet();
        add_rx_packet();
        let (tx_after, rx_after) = stats();
        assert!(tx_after >= tx + 2);
        assert!(rx_after >= rx + 1);
    }
}
