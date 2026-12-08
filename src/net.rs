//! IP addresses and networks as integers (IPv4 mapped into the IPv6 space).

use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Net {
    pub addr: u128,
    pub prefix: u8, // over 128 bits
}

pub fn ip_u128(s: &str) -> Option<u128> {
    let s = s.trim().trim_matches(|c| c == '[' || c == ']');
    let ip: IpAddr = s.parse().ok()?;
    Some(match ip {
        IpAddr::V4(v) => 0xffff_0000_0000u128 | u32::from(v) as u128,
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                0xffff_0000_0000u128 | u32::from(v4) as u128
            } else {
                u128::from(v)
            }
        }
    })
}

pub fn is_v4(a: u128) -> bool {
    a >> 32 == 0xffff
}

pub fn v4_of(a: u128) -> Option<u32> {
    if is_v4(a) {
        Some(a as u32)
    } else {
        None
    }
}

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p.trim().parse::<u8>().ok()?)),
            None => (s, None),
        };
        let addr = ip_u128(a)?;
        let v4 = is_v4(addr);
        let prefix = match p {
            Some(p) if v4 => {
                if p > 32 {
                    return None;
                }
                96 + p
            }
            Some(p) => {
                if p > 128 {
                    return None;
                }
                p
            }
            None => 128,
        };
        Some(Net { addr: mask(addr, prefix), prefix })
    }
    #[inline]
    pub fn contains(&self, a: u128) -> bool {
        mask(a, self.prefix) == self.addr
    }
    pub fn to_string(&self) -> String {
        if is_v4(self.addr) {
            let v = self.addr as u32;
            format!("{}/{}", std::net::Ipv4Addr::from(v), self.prefix - 96)
        } else {
            format!("{}/{}", std::net::Ipv6Addr::from(self.addr), self.prefix)
        }
    }
}

/// An address as text (IPv4 without the mapping prefix).
pub fn fmt_ip(a: u128) -> String {
    if is_v4(a) {
        std::net::Ipv4Addr::from(a as u32).to_string()
    } else {
        std::net::Ipv6Addr::from(a).to_string()
    }
}

#[inline]
pub fn mask(a: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        a
    } else {
        a & (!0u128 << (128 - prefix))
    }
}

/// The /24 of an IPv4 address or the /64 of an IPv6 address.
pub fn neighborhood(a: u128) -> Net {
    let p = if is_v4(a) { 96 + 24 } else { 64 };
    Net { addr: mask(a, p), prefix: p }
}

pub fn is_private(a: u128) -> bool {
    if let Some(v) = v4_of(a) {
        let o = v.to_be_bytes();
        return o[0] == 10
            || o[0] == 127
            || (o[0] == 172 && (16..=31).contains(&o[1]))
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 169 && o[1] == 254)
            || (o[0] == 100 && (64..=127).contains(&o[1]))
            || o[0] == 0;
    }
    let hi = (a >> 112) as u16;
    a == 1 || (hi & 0xfe00) == 0xfc00 || (hi & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nets() {
        let n = Net::parse("92.255.57.0/24").unwrap();
        assert!(n.contains(ip_u128("92.255.57.9").unwrap()));
        assert!(!n.contains(ip_u128("92.255.58.9").unwrap()));
        assert_eq!(n.to_string(), "92.255.57.0/24");
        let n6 = Net::parse("2001:db8::/32").unwrap();
        assert!(n6.contains(ip_u128("2001:db8:1::5").unwrap()));
        assert!(is_private(ip_u128("10.1.2.3").unwrap()));
        assert_eq!(neighborhood(ip_u128("1.2.3.4").unwrap()).to_string(), "1.2.3.0/24");
    }
}
