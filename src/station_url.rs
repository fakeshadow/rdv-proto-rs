//! Shared Quazal `StationURL` parsing, server-authoritative peer URL
//! construction, and `NATTraversal` probe-relay authorization backed by
//! [`peer_nat_core`].

use std::fmt::{Display, Write as _};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};

use peer_nat_core::{CanonicalAddr, CanonicalIp, RelayDecision};

/// Default P2P PRUDP stream ID (`sid=15`) observed on Quazal `StationURL`s.
pub const DEFAULT_P2P_SID: u8 = 15;
/// Per-registration cap on client-submitted `StationURL`s.
pub const MAX_REGISTERED_STATION_URLS: usize = 16;

/// Parsed fields of a Quazal `prudp:/...` `StationURL`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ParsedStationUrl {
    pub scheme_is_prudp: bool,
    pub address: Option<IpAddr>,
    pub port: Option<u16>,
    pub pid: Option<u32>,
    pub cid: Option<u32>,
    pub rvcid: Option<u32>,
    pub sid: Option<u8>,
    pub stream: Option<u8>,
    pub url_type: Option<u32>,
    pub natm: Option<u32>,
    pub natf: Option<u32>,
    pub upnp: Option<u32>,
    pub pmp: Option<u32>,
    pub probeinit: Option<u32>,
}

impl ParsedStationUrl {
    /// Returns the parsed `(address, port)` socket address when both are present.
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.address?, self.port?))
    }
}

/// Parses known parameters from a Quazal `StationURL` string, canonicalizing
/// IPv4-mapped IPv6 addresses and rejecting port `0` or out-of-range stream/SID
/// values.
#[must_use]
pub fn parse_station_url(url: &str) -> ParsedStationUrl {
    let (scheme_is_prudp, query) = url.split_once(":/").map_or((false, url), |(scheme, rest)| {
        (scheme.trim().eq_ignore_ascii_case("prudp"), rest)
    });
    let mut parsed = ParsedStationUrl {
        scheme_is_prudp,
        ..ParsedStationUrl::default()
    };
    for (key, val) in query.split(';').filter_map(|seg| seg.split_once('=')) {
        let (key, val) = (key.trim(), val.trim());
        match key {
            "address" => parsed.address = val.parse::<IpAddr>().ok().map(CanonicalIp::canonical_ip),
            "port" => parsed.port = val.parse::<u16>().ok().filter(|&p| p != 0),
            "PID" => parsed.pid = val.parse().ok(),
            "CID" => parsed.cid = val.parse().ok(),
            "RVCID" => parsed.rvcid = val.parse().ok(),
            "sid" => parsed.sid = val.parse::<u8>().ok().filter(|s| (1..=15).contains(s)),
            "stream" => parsed.stream = val.parse::<u8>().ok().filter(|&s| s <= 15),
            "type" => parsed.url_type = val.parse().ok(),
            "natm" => parsed.natm = val.parse().ok(),
            "natf" => parsed.natf = val.parse().ok(),
            "upnp" => parsed.upnp = val.parse().ok(),
            "pmp" => parsed.pmp = val.parse().ok(),
            "probeinit" => parsed.probeinit = val.parse().ok(),
            _ => {}
        }
    }
    parsed
}

/// Formatting and NAT classification options for [`build_peer_station_urls`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StationUrlOptions {
    /// Fallback `sid` (`1..=15`) when client URLs omit a valid `sid=`.
    pub default_sid: u8,
    /// Optional fallback `stream=` value (e.g. `Some(hermes_rv::STREAM_MAIN)`
    /// for Hermes-RV titles; `None` when `stream=` should only be emitted if
    /// supplied by the client).
    pub force_stream: Option<u8>,
    /// When `true`, always emit `type=3` (behind NAT) on the public URL; when
    /// `false`, emit `type=2` only on an exact canonical `(ip, port)` match.
    pub force_behind_nat_type3: bool,
    /// When `true`, emit `CID=<cid>;PID=<pid>;RVCID=<cid>;sid=<sid>...`; when
    /// `false`, emit `sid=<sid>;type=<t>;RVCID=<cid>...` without `CID`/`PID`.
    pub include_pid_cid: bool,
}

#[derive(Default, Clone, Copy)]
struct NatAttrs {
    sid: Option<u8>,
    stream: Option<u8>,
    natf: Option<u32>,
    natm: Option<u32>,
    pmp: Option<u32>,
    upnp: Option<u32>,
}

impl NatAttrs {
    fn from_parsed(p: &ParsedStationUrl) -> Self {
        Self {
            sid: p.sid,
            stream: p.stream,
            natf: p.natf,
            natm: p.natm,
            pmp: p.pmp,
            upnp: p.upnp,
        }
    }

    fn or(self, fallback: Self) -> Self {
        Self {
            sid: self.sid.or(fallback.sid),
            stream: self.stream.or(fallback.stream),
            natf: self.natf.or(fallback.natf),
            natm: self.natm.or(fallback.natm),
            pmp: self.pmp.or(fallback.pmp),
            upnp: self.upnp.or(fallback.upnp),
        }
    }
}

fn append_opt(out: &mut String, key: &str, val: Option<impl Display>) {
    if let Some(v) = val {
        let _ = write!(out, ";{key}={v}");
    }
}

fn format_station_url(
    addr: SocketAddr,
    cid: u32,
    pid: u32,
    url_type: Option<u32>,
    attrs: NatAttrs,
    opts: StationUrlOptions,
) -> String {
    let (ip, port) = (addr.ip(), addr.port());
    let sid = attrs.sid.unwrap_or(opts.default_sid);
    let stream = attrs.stream.map(u32::from);
    let mut out = String::with_capacity(128);
    if opts.include_pid_cid {
        let _ = write!(
            &mut out,
            "prudp:/address={ip};port={port};CID={cid};PID={pid};RVCID={cid};sid={sid}"
        );
    } else {
        let _ = write!(&mut out, "prudp:/address={ip};port={port};sid={sid}");
        append_opt(&mut out, "type", url_type);
        let _ = write!(&mut out, ";RVCID={cid}");
    }
    let tail: &[(&str, Option<u32>)] = if opts.include_pid_cid {
        &[
            ("type", url_type),
            ("stream", stream),
            ("natf", attrs.natf),
            ("natm", attrs.natm),
            ("pmp", attrs.pmp),
            ("upnp", attrs.upnp),
        ]
    } else {
        &[
            ("stream", stream),
            ("natm", attrs.natm),
            ("natf", attrs.natf),
            ("upnp", attrs.upnp),
            ("pmp", attrs.pmp),
        ]
    };
    for &(key, val) in tail {
        append_opt(&mut out, key, val);
    }
    out
}

/// Builds the server-authoritative `public_url` and sanitized
/// `[private_lan_urls..., public_url]` list for a connected peer.
///
/// - Canonicalizes `peer_addr` (converting IPv4-mapped IPv6 to plain IPv4).
/// - Emits `type=2` only when `!opts.force_behind_nat_type3` and a client
///   `prudp:/` URL matches the exact observed `(ip, port)`; otherwise `type=3`.
/// - Preserves safe numeric client attributes (`sid`, `stream`, `natf`, `natm`,
///   `pmp`, `upnp`) while stamping server-authoritative IDs and address/port.
/// - Retains only usable RFC 1918 / RFC 6598 CGNAT IPv4 `prudp:/` client URLs
///   as private entries (without `type=`, preventing `type=2`/`type=3` spoofing).
#[must_use]
pub fn build_peer_station_urls(
    peer_addr: SocketAddr,
    pid: u32,
    cid: u32,
    client_urls: &[String],
    opts: StationUrlOptions,
) -> (String, Vec<String>) {
    let obs = peer_addr.canonical_addr();
    let mut parsed_buf = [ParsedStationUrl::default(); MAX_REGISTERED_STATION_URLS];
    let mut parsed_len = 0usize;
    for url in client_urls.iter().take(MAX_REGISTERED_STATION_URLS) {
        let parsed = parse_station_url(url);
        if parsed.scheme_is_prudp {
            parsed_buf[parsed_len] = parsed;
            parsed_len += 1;
        }
    }
    let parsed_urls = &parsed_buf[..parsed_len];

    let defaults = parsed_urls
        .iter()
        .fold(NatAttrs::default(), |acc, p| {
            acc.or(NatAttrs::from_parsed(p))
        })
        .or(NatAttrs {
            sid: Some(opts.default_sid),
            stream: opts.force_stream,
            ..NatAttrs::default()
        });

    let behind_nat = opts.force_behind_nat_type3 || {
        let mut locals_buf = [obs; MAX_REGISTERED_STATION_URLS];
        let mut locals_len = 0usize;
        for p in parsed_urls {
            if let Some(addr) = p.socket_addr() {
                locals_buf[locals_len] = addr;
                locals_len += 1;
            }
        }
        obs.is_behind_nat(&locals_buf[..locals_len])
    };
    let public_type = if behind_nat { 3 } else { 2 };
    let public_url = format_station_url(obs, cid, pid, Some(public_type), defaults, opts);

    let mut merged = Vec::with_capacity(parsed_urls.len() + 1);
    for p in parsed_urls {
        let Some(IpAddr::V4(v4)) = p.address else {
            continue;
        };
        let Some(port) = p.port else {
            continue;
        };
        let addr = SocketAddr::new(IpAddr::V4(v4), port);
        if !v4.is_usable_client_ipv4() || addr == obs || !v4.is_private_lan_ipv4() {
            continue;
        }
        let private_url = format_station_url(
            addr,
            cid,
            pid,
            None,
            NatAttrs::from_parsed(p).or(defaults),
            opts,
        );
        if !merged.contains(&private_url) {
            merged.push(private_url);
        }
    }

    if !merged.contains(&public_url) {
        merged.push(public_url.clone());
    }
    (public_url, merged)
}

/// Authorized caller `StationURL` to relay in `NATTraversal::InitiateProbe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeRelay {
    /// Server-authoritative public `StationURL` (safe to relay to any target).
    Public(String),
    /// Caller's own registered private LAN `StationURL` (relay ONLY to targets
    /// sharing the caller's canonical public IP).
    PrivateSameLan(String),
}

fn append_probeinit(base_url: &str, probeinit: Option<u32>) -> String {
    probeinit.map_or_else(
        || base_url.to_string(),
        |v| format!("{base_url};probeinit={v}"),
    )
}

/// Resolves the server-authoritative `caller_url` to relay in a `NATTraversal`
/// `InitiateProbe` notification, delegating endpoint ownership checks to
/// [`peer_nat_core::CanonicalAddr::classify_probe_relay`].
///
/// Never relays arbitrary client-supplied IP/port pairs (blocking UDP probe
/// reflection and stale NAT metadata). Preserves only validated numeric
/// `probeinit=` from `explicit_caller_url`.
#[must_use]
pub fn resolve_probe_relay(
    caller_addr: SocketAddr,
    caller_public_url: &str,
    caller_station_urls: &[String],
    explicit_caller_url: Option<&str>,
) -> Option<ProbeRelay> {
    let Some(raw) = explicit_caller_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(ProbeRelay::Public(caller_public_url.to_string()));
    };

    let parsed = parse_station_url(raw);
    let mut stack_addrs =
        [SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0); MAX_REGISTERED_STATION_URLS];
    let mut stack_len = 0usize;
    let mut heap_addrs: Vec<SocketAddrV4> = Vec::new();
    for url in caller_station_urls.iter().map(String::as_str) {
        if url == caller_public_url {
            continue;
        }
        let Some(SocketAddr::V4(v4_sock)) = parse_station_url(url).socket_addr() else {
            continue;
        };
        if heap_addrs.is_empty() && stack_len < stack_addrs.len() {
            stack_addrs[stack_len] = v4_sock;
            stack_len += 1;
        } else {
            if heap_addrs.is_empty() {
                heap_addrs.reserve(caller_station_urls.len());
                heap_addrs.extend_from_slice(&stack_addrs[..stack_len]);
            }
            heap_addrs.push(v4_sock);
        }
    }
    let private_addrs: &[SocketAddrV4] = if heap_addrs.is_empty() {
        &stack_addrs[..stack_len]
    } else {
        &heap_addrs
    };

    match caller_addr.classify_probe_relay(private_addrs, parsed.address, parsed.port) {
        RelayDecision::UseObservedPublic => Some(ProbeRelay::Public(append_probeinit(
            caller_public_url,
            parsed.probeinit,
        ))),
        RelayDecision::UseRegisteredPrivateSameLan(matched) => caller_station_urls
            .iter()
            .map(String::as_str)
            .find(|&url| {
                url != caller_public_url
                    && parse_station_url(url).socket_addr() == Some(SocketAddr::V4(matched))
            })
            .map(|matched_url| {
                ProbeRelay::PrivateSameLan(append_probeinit(matched_url, parsed.probeinit))
            }),
        RelayDecision::RejectUnowned => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const RRU_OPTS: StationUrlOptions = StationUrlOptions {
        default_sid: DEFAULT_P2P_SID,
        force_stream: None,
        force_behind_nat_type3: false,
        include_pid_cid: true,
    };

    const HERMES_OPTS: StationUrlOptions = StationUrlOptions {
        default_sid: DEFAULT_P2P_SID,
        force_stream: Some(crate::hermes_rv::STREAM_MAIN),
        force_behind_nat_type3: true,
        include_pid_cid: false,
    };

    #[test]
    fn nat_peer_builds_sanitized_lan_and_public_type3_urls() {
        let obs: SocketAddr = "203.0.113.5:41001".parse().unwrap();
        let client_urls = vec![
            "prudp:/address=192.168.1.10;port=9103;natf=0;natm=0;pmp=0;sid=15;upnp=0;type=2;PID=999;RVCID=888".to_string(),
            "prudp:/address=169.254.10.20;port=9103;sid=15".to_string(),
            "prudp:/address=127.0.0.1;port=9103;sid=15".to_string(),
            "prudp:/address=0.0.0.0;port=9103;sid=15".to_string(),
            "prudp:/address=8.8.8.8;port=53;sid=15".to_string(),
            "http:/address=192.168.1.11;port=9103".to_string(),
        ];

        let (public_url, merged) = build_peer_station_urls(obs, 10_001, 7, &client_urls, RRU_OPTS);
        assert_eq!(
            public_url,
            "prudp:/address=203.0.113.5;port=41001;CID=7;PID=10001;RVCID=7;sid=15;type=3;natf=0;natm=0;pmp=0;upnp=0"
        );
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0],
            "prudp:/address=192.168.1.10;port=9103;CID=7;PID=10001;RVCID=7;sid=15;natf=0;natm=0;pmp=0;upnp=0"
        );
        assert!(!merged[0].contains("type="));
        assert_eq!(merged[1], public_url);
    }

    #[test]
    fn direct_unnat_peer_gets_type2_when_not_forced() {
        let obs: SocketAddr = "10.0.0.220:9103".parse().unwrap();
        let client_urls = vec![
            "prudp:/address=10.0.0.220;port=9103;natf=0;natm=0;pmp=0;sid=15;upnp=0".to_string(),
        ];
        let (public_url, merged) = build_peer_station_urls(obs, 10_002, 8, &client_urls, RRU_OPTS);
        assert_eq!(
            public_url,
            "prudp:/address=10.0.0.220;port=9103;CID=8;PID=10002;RVCID=8;sid=15;type=2;natf=0;natm=0;pmp=0;upnp=0"
        );
        assert_eq!(merged, vec![public_url]);
    }

    #[test]
    fn hermes_profile_formats_rvcid_and_stream_and_canonicalizes_mapped_ipv6() {
        let mapped = Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped();
        let obs = SocketAddr::new(IpAddr::V6(mapped), 45_123);
        let client_urls =
            vec!["prudp:/address=192.168.1.99;port=3658;sid=14;natm=1;upnp=1".to_string()];
        let (public_url, _) = build_peer_station_urls(obs, 0, 77, &client_urls, HERMES_OPTS);
        assert_eq!(
            public_url,
            "prudp:/address=127.0.0.1;port=45123;sid=14;type=3;RVCID=77;stream=3;natm=1;upnp=1"
        );
    }

    #[test]
    fn resolve_probe_relay_authorizes_public_and_same_lan_and_blocks_reflection() {
        let obs: SocketAddr = "203.0.113.5:41001".parse().unwrap();
        let client_urls = vec!["prudp:/address=192.168.1.10;port=9103;sid=15;natm=0".to_string()];
        let (public_url, station_urls) =
            build_peer_station_urls(obs, 10_001, 42, &client_urls, RRU_OPTS);

        assert_eq!(
            resolve_probe_relay(obs, &public_url, &station_urls, None),
            Some(ProbeRelay::Public(public_url.clone()))
        );
        assert_eq!(
            resolve_probe_relay(
                obs,
                &public_url,
                &station_urls,
                Some("prudp:/address=203.0.113.5;port=9999;type=2;probeinit=1")
            ),
            Some(ProbeRelay::Public(format!("{public_url};probeinit=1")))
        );
        assert_eq!(
            resolve_probe_relay(
                obs,
                &public_url,
                &station_urls,
                Some("prudp:/address=192.168.1.10;port=9103;probeinit=2")
            ),
            Some(ProbeRelay::PrivateSameLan(format!(
                "{};probeinit=2",
                station_urls[0]
            )))
        );
        assert_eq!(
            resolve_probe_relay(
                obs,
                &public_url,
                &station_urls,
                Some("prudp:/address=8.8.8.8;port=53;probeinit=1")
            ),
            None
        );
        assert_eq!(
            resolve_probe_relay(
                obs,
                &public_url,
                &station_urls,
                Some("prudp:/address=192.168.1.99;port=9103;probeinit=1")
            ),
            None
        );
    }
}
