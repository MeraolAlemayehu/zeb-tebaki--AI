use std::{collections::HashMap, time::Instant};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct Limiter { map: HashMap<String, (f64, Instant)> }

impl Limiter {
    /// Token bucket per client, with bounded memory.
    pub fn allow(&mut self, key: &str, rate: f64, burst: f64, now: Instant) -> bool {
        if self.map.len() >= 10_000 && !self.map.contains_key(key) {
            self.map.retain(|_, b| now.saturating_duration_since(b.1).as_secs() < 60);
            if self.map.len() >= 10_000 { return true; }
        }
        let b = self.map.entry(key.to_string()).or_insert((burst, now));
        b.0 = (b.0 + now.saturating_duration_since(b.1).as_secs_f64() * rate).min(burst);
        b.1 = now;
        if b.0 >= 1.0 { b.0 -= 1.0; true } else { false }
    }
}

pub const BITS: u32 = 16;

fn mac(key: &[u8], ip: &str, issued: u64) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256>>::new_from_slice(key).expect("any key length works");
    m.update(format!("{ip}|{issued}").as_bytes());
    m
}

/// "issued.hmac", bound to one IP.
pub fn token(key: &[u8], ip: &str, issued: u64) -> String {
    let sig: String = mac(key, ip, issued).finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
    format!("{issued}.{sig}")
}

pub fn solved(token: &str, nonce: &str) -> bool {
    Sha256::digest(format!("{token}:{nonce}").as_bytes()).iter()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
        .take(BITS as usize).all(|bit| bit == 0)
}

/// Cookie is "token:nonce": genuine, under 10 minutes old, and the work done.
pub fn passes(key: &[u8], ip: &str, cookie: &str, now: u64) -> bool {
    let Some((tok, nonce)) = cookie.split_once(':') else { return false };
    let Some(t) = tok.split_once('.').and_then(|(t, _)| t.parse::<u64>().ok()) else { return false };
    now >= t && now - t < 600 && token(key, ip, t) == tok && solved(tok, nonce)
}

/// During overload, clients without calm history also share one smaller budget.
pub fn admit(l: &mut Limiter, ip: &str, trusted: bool, capacity: f64, now: Instant) -> bool {
    l.allow(ip, 10.0, 20.0, now) && (trusted || l.allow("*new", capacity * 0.3, capacity * 0.3, now))
}

/// Combines the model score with load signals, so the model never decides alone.
pub fn risk(ml: Option<f64>, rps: f64, capacity: f64, latency_ms: f64, errors: f64) -> f64 {
    let load = (rps / capacity).min(1.0);
    let health = (latency_ms / 1000.0).min(1.0).max(errors);
    match ml { Some(p) => 0.5 * p + 0.3 * load + 0.2 * health, None => 0.7 * load + 0.3 * health }
}

pub fn severity(r: f64) -> &'static str {
    if r >= 0.8 { "CRITICAL" } else if r >= 0.65 { "HIGH" } else if r >= 0.45 { "MEDIUM" } else if r >= 0.25 { "LOW" } else { "NORMAL" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn bucket_blocks_then_recovers() {
        let (mut l, t) = (Limiter::default(), Instant::now());
        assert!(l.allow("a", 1.0, 1.0, t));
        assert!(!l.allow("a", 1.0, 1.0, t));
        assert!(l.allow("b", 1.0, 1.0, t));
        assert!(l.allow("a", 1.0, 1.0, t + Duration::from_secs(2)));
    }
    #[test]
    fn newcomers_share_a_budget_but_trusted_clients_do_not() {
        let (mut l, t) = (Limiter::default(), Instant::now());
        assert!(admit(&mut l, "a", false, 4.0, t));
        assert!(!admit(&mut l, "b", false, 4.0, t));
        assert!(admit(&mut l, "c", true, 4.0, t));
    }
    #[test]
    fn puzzle_cookie_needs_work_and_matches_ip() {
        let tok = token(b"k", "a", 100);
        let good = (0..).map(|n: u64| n.to_string()).find(|n| solved(&tok, n)).unwrap();
        let bad = (0..).map(|n: u64| n.to_string()).find(|n| !solved(&tok, n)).unwrap();
        let c = format!("{tok}:{good}");
        assert!(passes(b"k", "a", &c, 101));
        assert!(!passes(b"k", "a", &format!("{tok}:{bad}"), 101));
        assert!(!passes(b"k", "b", &c, 101));
        assert!(!passes(b"k", "a", &c, 900));
    }
    #[test]
    fn model_alone_is_not_high() {
        assert!(risk(Some(1.0), 0.0, 100.0, 0.0, 0.0) < 0.65);
        assert_eq!(severity(risk(Some(1.0), 500.0, 100.0, 900.0, 0.0)), "CRITICAL");
    }
}
