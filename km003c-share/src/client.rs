//! Who is uploading: the client address, its salted hash, and a per-address
//! limit on upload attempts.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

use crate::storage::sha256_hex;

/// The client's address. A request from a trusted proxy is attributed to
/// the right-most address in `X-Forwarded-For` that is not itself a trusted
/// proxy; a request from anywhere else, to its peer address, whatever its
/// headers say.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &[IpAddr]) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted_proxies.contains(&peer) {
        return peer;
    }
    let forwarded: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .collect();
    for text in forwarded.iter().rev() {
        match text.parse::<IpAddr>() {
            Ok(ip) if trusted_proxies.contains(&ip.to_canonical()) => {}
            Ok(ip) => return ip.to_canonical(),
            // A garbled entry: nothing to its left can be trusted.
            Err(_) => return peer,
        }
    }
    peer
}

/// The hash stored for an uploader: SHA-256 of the salt and the address.
pub fn ip_hash(salt: &str, ip: IpAddr) -> String {
    sha256_hex(format!("{salt}\n{ip}").as_bytes())
}

/// The key an address is counted under: IPv4 addresses alone, IPv6
/// addresses by their /64 network, which one client usually holds whole.
fn limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
    }
}

/// Counts upload attempts per client in 24-hour windows, in memory: a
/// restart forgets the counts.
#[derive(Debug)]
pub struct UploadLimiter {
    per_window: u32,
    window: Duration,
    clients: Mutex<HashMap<IpAddr, Window>>,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    started: Instant,
    attempts: u32,
}

/// Clients remembered before expired windows are swept out.
const SWEEP_THRESHOLD: usize = 10_000;

impl UploadLimiter {
    /// A limiter allowing `per_day` attempts per client per 24 hours.
    pub fn per_day(per_day: u32) -> Self {
        Self::new(per_day, Duration::from_secs(24 * 60 * 60))
    }

    pub fn new(per_window: u32, window: Duration) -> Self {
        Self {
            per_window,
            window,
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Count an attempt from `ip`; when it is over the limit, returns how
    /// long until the client's window ends.
    pub fn check(&self, ip: IpAddr) -> Result<(), Duration> {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let mut clients = self.clients.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if clients.len() >= SWEEP_THRESHOLD {
            clients.retain(|_, window| now.duration_since(window.started) < self.window);
        }
        let window = clients.entry(limit_key(ip)).or_insert(Window {
            started: now,
            attempts: 0,
        });
        if now.duration_since(window.started) >= self.window {
            *window = Window {
                started: now,
                attempts: 0,
            };
        }
        if window.attempts >= self.per_window {
            return Err(self.window.saturating_sub(now.duration_since(window.started)));
        }
        window.attempts += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn forwarded(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn forwarded_for_counts_only_from_trusted_proxies() {
        let proxy = ip("10.8.0.1");
        let headers = forwarded("203.0.113.9");
        assert_eq!(client_ip(ip("198.51.100.4"), &headers, &[proxy]), ip("198.51.100.4"));
        assert_eq!(client_ip(proxy, &headers, &[]), proxy);
        assert_eq!(client_ip(proxy, &headers, &[proxy]), ip("203.0.113.9"));
        assert_eq!(client_ip(proxy, &HeaderMap::new(), &[proxy]), proxy);
    }

    #[test]
    fn forwarded_for_takes_the_right_most_untrusted_address() {
        let proxies = [ip("10.8.0.1"), ip("10.8.0.2")];
        let spoofed = forwarded("1.1.1.1, 203.0.113.9, 10.8.0.2");
        assert_eq!(client_ip(proxies[0], &spoofed, &proxies), ip("203.0.113.9"));
        let garbled = forwarded("203.0.113.9, nonsense");
        assert_eq!(client_ip(proxies[0], &garbled, &proxies), proxies[0]);
        let mapped = forwarded("::ffff:203.0.113.9");
        assert_eq!(client_ip(ip("::ffff:10.8.0.1"), &mapped, &proxies), ip("203.0.113.9"));
    }

    #[test]
    fn hashes_depend_on_the_salt() {
        let address = ip("203.0.113.9");
        assert_eq!(ip_hash("a", address), ip_hash("a", address));
        assert_ne!(ip_hash("a", address), ip_hash("b", address));
        assert_ne!(ip_hash("a", address), ip_hash("a", ip("203.0.113.10")));
    }

    #[test]
    fn limits_attempts_per_window() {
        let limiter = UploadLimiter::new(2, Duration::from_secs(100));
        let start = Instant::now();
        let client = ip("203.0.113.9");
        assert!(limiter.check_at(client, start).is_ok());
        assert!(limiter.check_at(client, start).is_ok());
        assert_eq!(
            limiter.check_at(client, start + Duration::from_secs(40)),
            Err(Duration::from_secs(60))
        );
        assert!(limiter.check_at(ip("203.0.113.10"), start).is_ok());
        assert!(limiter.check_at(client, start + Duration::from_secs(100)).is_ok());
    }

    #[test]
    fn counts_ipv6_clients_by_network() {
        let limiter = UploadLimiter::new(1, Duration::from_secs(100));
        let start = Instant::now();
        assert!(limiter.check_at(ip("2001:db8:1:2::1"), start).is_ok());
        assert!(limiter.check_at(ip("2001:db8:1:2::ffff"), start).is_err());
        assert!(limiter.check_at(ip("2001:db8:1:3::1"), start).is_ok());
    }
}
