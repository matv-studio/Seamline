//! The addresses the server is reached at (mockup 62, D-200): its network cards, read here,
//! and those its admins add (a name, a router's public address). Given to members' apps in
//! `/v1/hello`; an app switches to one that answers with the same certificate.

use crate::config::Config;
use seamline_proto::org::{ServerAddress, ServerAddresses};
use std::net::IpAddr;

/// Cards of containers and virtual bridges: never a way to the server.
const VIRTUAL: [&str; 7] = [
    "docker",
    "veth",
    "br-",
    "lxc",
    "virbr",
    "vmnet",
    "vEthernet",
];

/// The machine's network cards that can carry the server: (name, address, speed in Mbit/s).
pub fn cards(c: &Config) -> Vec<(String, IpAddr, Option<u32>)> {
    // A server listening on given addresses only (a VPN's) is reached at those alone.
    let only: Vec<IpAddr> = c
        .listen
        .iter()
        .filter_map(|l| l.parse::<std::net::SocketAddr>().ok())
        .map(|a| a.ip())
        .filter(|ip| !ip.is_unspecified())
        .collect();
    let all_v4 = c.listen.iter().any(|l| l.starts_with("0.0.0.0:"));
    let mut out = vec![];
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        let ip = i.ip();
        if i.is_loopback()
            || i.is_link_local()
            || !ip.is_ipv4()
            || VIRTUAL.iter().any(|v| i.name.starts_with(v))
            || (!all_v4 && !only.contains(&ip))
            || out.iter().any(|(_, a, _)| *a == ip)
        {
            continue;
        }
        out.push((i.name.clone(), ip, speed(&i.name)));
    }
    out
}

/// A card's speed (Linux only: `/sys/class/net/<card>/speed`).
fn speed(card: &str) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{card}/speed")).ok()?;
    s.trim()
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .map(|v| v as u32)
}

/// `address` with `port` unless it has one (`[v6]:port`, `name:port`).
pub fn with_port(address: &str, port: u16) -> String {
    let a = address.trim();
    let has_port = if a.starts_with('[') {
        a.contains("]:")
    } else {
        a.matches(':').count() == 1
    };
    if has_port {
        a.to_owned()
    } else if a.contains(':') {
        format!("[{a}]:{port}")
    } else {
        format!("{a}:{port}")
    }
}

/// What an admin sees (mockup 62b).
pub fn view(c: &Config, port: u16) -> ServerAddresses {
    let mut list: Vec<ServerAddress> = cards(c)
        .into_iter()
        .map(|(card, ip, speed)| ServerAddress {
            on: !c.addresses.off.contains(&ip.to_string()),
            address: ip.to_string(),
            card: Some(card),
            speed,
            added: false,
        })
        .collect();
    for a in &c.addresses.added {
        list.push(ServerAddress {
            address: a.clone(),
            card: None,
            speed: None,
            on: true,
            added: true,
        });
    }
    ServerAddresses { port, list }
}

/// What members' apps get: `host:port` of each address switched on.
pub fn given(c: &Config, port: u16) -> Vec<String> {
    view(c, port)
        .list
        .into_iter()
        .filter(|a| a.on)
        .map(|a| with_port(&a.address, port))
        .collect()
}

/// The port the app reached the server on (its `Host`), else the default one.
pub fn port_of(host: Option<&str>) -> u16 {
    host.and_then(|h| h.rsplit_once(':'))
        .and_then(|(_, p)| p.parse().ok())
        .unwrap_or(8443)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_added_where_missing() {
        assert_eq!(with_port("192.168.1.216", 8443), "192.168.1.216:8443");
        assert_eq!(
            with_port("vault.example-studio.lan:9443", 8443),
            "vault.example-studio.lan:9443"
        );
        assert_eq!(with_port("fd00::1", 8443), "[fd00::1]:8443");
        assert_eq!(with_port("[fd00::1]:9000", 8443), "[fd00::1]:9000");
        assert_eq!(port_of(Some("192.168.1.38:9443")), 9443);
        assert_eq!(port_of(None), 8443);
    }

    #[test]
    fn cards_switched_off_and_names_added() {
        let mut c = Config::default();
        let found = cards(&c);
        if let Some((_, ip, _)) = found.first() {
            c.addresses.off.push(ip.to_string());
        }
        c.addresses.added.push("vault.example-studio.lan".into());
        let g = given(&c, 8443);
        assert!(g.contains(&"vault.example-studio.lan:8443".to_owned()));
        if let Some((_, ip, _)) = found.first() {
            assert!(!g.contains(&format!("{ip}:8443")));
        }
        // A server that listens on one address gives no other card.
        c.listen = vec!["10.8.0.1:8443".into()];
        assert!(
            cards(&c)
                .iter()
                .all(|(_, ip, _)| ip.to_string() == "10.8.0.1")
        );
    }
}
