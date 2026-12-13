// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::Error;
use ahash::AHashSet;
use ipnet::{IpNet, Ipv4Net};
use std::net::{AddrParseError, IpAddr};
use std::str::FromStr;

/// An IPv4-mapped prefix is the IPv4 network it stands for.
/// `::ffff:192.168.1.0/120` is `192.168.1.0/24`. A lookup goes through
/// `IpAddr::to_canonical`, and `IpNet::contains` does not match across
/// the two families, so the prefix has to be stored in that form. A
/// prefix shorter than 96 also holds addresses that are not mapped, and
/// stays IPv6. An IPv4 network is returned as it was written.
fn canonical_net(net: IpNet) -> IpNet {
    let IpNet::V6(v6) = net else {
        return net;
    };
    if v6.prefix_len() < 96 {
        return net;
    }
    let Some(addr) = v6.network().to_ipv4_mapped() else {
        return net;
    };
    // 96..=128 minus 96 is 0..=32, which an IPv4 prefix accepts.
    IpNet::V4(
        Ipv4Net::new(addr, v6.prefix_len() - 96)
            .expect("mapped prefix is 0..=32"),
    )
}

/// IpRules stores pre-parsed IP addresses and networks for efficient access control.
#[derive(Clone, Debug)]
pub struct IpRules {
    ip_net_list: Vec<IpNet>,
    // Use a HashSet for O(1) average time complexity for individual IP lookups.
    ip_set: AHashSet<IpAddr>,
}

impl IpRules {
    /// Creates a new IpRules instance from a list of IP addresses and/or CIDR networks.
    ///
    /// The input values are parsed and stored in optimized data structures for fast lookups.
    /// An entry that is neither is dropped; [`IpRules::try_new`] rejects it
    /// instead, which is what configuration validation wants.
    pub fn new<T: AsRef<str>>(values: &[T]) -> Self {
        Self::parse(values).0
    }

    /// Like [`IpRules::new`], but an entry that is neither an IP address nor
    /// a CIDR network is an error. A typo in an allow or deny list must fail
    /// validation rather than silently let traffic through or block it.
    pub fn try_new<T: AsRef<str>>(values: &[T]) -> Result<Self, Error> {
        let (rules, invalid) = Self::parse(values);
        if invalid.is_empty() {
            return Ok(rules);
        }
        Err(Error::Invalid {
            message: format!("ip or cidr: {}", invalid.join(", ")),
        })
    }

    /// Parses every entry, returning the rules and the entries that were
    /// neither an address nor a network.
    fn parse<T: AsRef<str>>(values: &[T]) -> (Self, Vec<String>) {
        let mut ip_net_list = vec![];
        let mut ip_set = AHashSet::new();
        let mut invalid = vec![];

        for item in values {
            let item_str = item.as_ref().trim();
            // Try parsing as a CIDR network first.
            if let Ok(value) = IpNet::from_str(item_str) {
                ip_net_list.push(canonical_net(value));
            // If not a network, try parsing as a single IP address.
            } else if let Ok(value) = IpAddr::from_str(item_str) {
                ip_set.insert(value.to_canonical());
            } else {
                invalid.push(item_str.to_string());
            }
        }
        (
            Self {
                ip_net_list,
                ip_set,
            },
            invalid,
        )
    }

    /// Checks if a given IP address matches any of the stored rules.
    ///
    /// This is the primary method for checking access. It parses the string
    /// and then performs the efficient matching logic.
    pub fn is_match(&self, ip: &str) -> Result<bool, AddrParseError> {
        let addr = ip.parse::<IpAddr>()?;
        Ok(self.is_match_addr(&addr))
    }

    /// A more performant version of `is_match` that accepts a pre-parsed `IpAddr`.
    ///
    /// This allows callers to avoid re-parsing the IP address if they already
    /// have it in `IpAddr` form.
    ///
    /// An IPv4-mapped IPv6 address (`::ffff:1.2.3.4`, what an IPv4 client
    /// of a dual-stack listener has) is matched as the IPv4 address it
    /// stands for. As an IPv6 address it matched none of the IPv4 entries,
    /// so a deny list let it through and an allow list kept it out.
    pub fn is_match_addr(&self, ip_addr: &IpAddr) -> bool {
        let ip_addr = &ip_addr.to_canonical();
        // First, perform a fast O(1) lookup in the HashSet.
        if self.ip_set.contains(ip_addr) {
            return true;
        }
        // If not found, iterate through the network ranges.
        self.ip_net_list.iter().any(|net| net.contains(ip_addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// Regression: an IPv4 client seen through a dual-stack listener.
    #[test]
    fn test_ipv4_mapped_addresses() {
        let rules =
            IpRules::new(&["192.168.1.0/24", "10.0.0.1", "::ffff:172.16.0.1"]);
        for ip in [
            "::ffff:192.168.1.7",
            "::ffff:10.0.0.1",
            "172.16.0.1",
            "::ffff:172.16.0.1",
        ] {
            assert_eq!(Ok(true), rules.is_match(ip), "{ip}");
        }
        for ip in ["::ffff:192.168.2.7", "::ffff:10.0.0.2", "::1"] {
            assert_eq!(Ok(false), rules.is_match(ip), "{ip}");
        }
    }

    /// A prefix written in the mapped form is the IPv4 network. One
    /// written as IPv4, and `::/0`, are unchanged.
    #[test]
    fn test_ipv4_mapped_network() {
        let rules = match IpRules::try_new(&["::ffff:192.168.1.0/120"]) {
            Ok(rules) => rules,
            Err(err) => panic!("{err}"),
        };
        for ip in [
            "192.168.1.0",
            "192.168.1.7",
            "192.168.1.255",
            "::ffff:192.168.1.7",
        ] {
            assert_eq!(Ok(true), rules.is_match(ip), "{ip}");
        }
        for ip in ["192.168.2.1", "::ffff:192.168.2.1", "2001:db8::1"] {
            assert_eq!(Ok(false), rules.is_match(ip), "{ip}");
        }

        // Host bits in the mapped prefix still name that network.
        let wide = match IpRules::try_new(&["::ffff:192.168.1.5/120"]) {
            Ok(rules) => rules,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(Ok(true), wide.is_match("192.168.1.9"));
        assert_eq!(Ok(false), wide.is_match("192.168.2.5"));

        let host = match IpRules::try_new(&["::ffff:10.1.2.3/128"]) {
            Ok(rules) => rules,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(Ok(true), host.is_match("10.1.2.3"));
        assert_eq!(Ok(true), host.is_match("::ffff:10.1.2.3"));
        assert_eq!(Ok(false), host.is_match("10.1.2.4"));

        // Every mapped address, and no other IPv6 address.
        let mapped = match IpRules::try_new(&["::ffff:0:0/96"]) {
            Ok(rules) => rules,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(Ok(true), mapped.is_match("8.8.8.8"));
        assert_eq!(Ok(true), mapped.is_match("::ffff:8.8.8.8"));
        assert_eq!(Ok(false), mapped.is_match("fe80::1"));

        let v6_all = match IpRules::try_new(&["::/0"]) {
            Ok(rules) => rules,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(Ok(true), v6_all.is_match("fe80::1"));
        assert_eq!(Ok(false), v6_all.is_match("8.8.8.8"));
        assert_eq!(Ok(false), v6_all.is_match("::ffff:8.8.8.8"));
    }

    #[test]
    fn test_ip_rules() {
        let rules = IpRules::new(&[
            "192.168.1.0/24", // A network
            "10.0.0.1",       // A single IP
            "2001:db8::/32",  // An IPv6 network
            "2001:db8:a::1",  // A single IPv6
            "not-an-ip",      // An invalid entry that should be ignored
        ]);

        // Check that the constructor correctly parsed and stored the rules.
        assert_eq!(rules.ip_net_list.len(), 2);
        assert_eq!(rules.ip_set.len(), 2);

        // --- Test is_match_addr for performance-critical paths ---
        let ip_in_net_v4 = "192.168.1.100".parse().unwrap();
        let exact_ip_v4 = "10.0.0.1".parse().unwrap();
        let outside_ip_v4 = "192.168.2.1".parse().unwrap();

        let ip_in_net_v6 = "2001:db8:dead:beef::1".parse().unwrap();
        let exact_ip_v6 = "2001:db8:a::1".parse().unwrap();
        let outside_ip_v6 = "2001:db9::1".parse().unwrap();

        assert!(rules.is_match_addr(&ip_in_net_v4));
        assert!(rules.is_match_addr(&exact_ip_v4));
        assert!(!rules.is_match_addr(&outside_ip_v4));

        assert!(rules.is_match_addr(&ip_in_net_v6));
        assert!(rules.is_match_addr(&exact_ip_v6));
        assert!(!rules.is_match_addr(&outside_ip_v6));

        // --- Test is_match for user-facing convenience ---
        assert_eq!(rules.is_match("192.168.1.1"), Ok(true));
        assert_eq!(rules.is_match("10.0.0.1"), Ok(true));
        assert_eq!(rules.is_match("192.168.3.1"), Ok(false));
        // Test invalid IP string input for is_match
        assert!(rules.is_match("999.999.999.999").is_err());
    }

    #[test]
    fn test_try_new_rejects_invalid_entries() {
        let rules =
            IpRules::try_new(&[" 10.0.0.1 ", "192.168.1.0/24"]).unwrap();
        assert_eq!(rules.is_match("10.0.0.1"), Ok(true));

        let err = IpRules::try_new(&["10.0.0.1", "not-an-ip", "10.0.0/8"])
            .unwrap_err();
        assert_eq!("Invalid ip or cidr: not-an-ip, 10.0.0/8", err.to_string());
    }

    #[test]
    fn test_empty_rules_prefixes_and_rejected_entries() {
        let empty = IpRules::new(&[] as &[&str]);
        assert_eq!(Ok(false), empty.is_match("127.0.0.1"));
        assert_eq!(true, empty.is_match("").is_err());
        assert_eq!(true, empty.is_match(" 10.0.0.1").is_err());

        let none = match IpRules::try_new(&[] as &[&str]) {
            Ok(rules) => rules,
            Err(err) => panic!("empty list is valid: {err}"),
        };
        assert_eq!(Ok(false), none.is_match("::1"));

        let err = match IpRules::try_new(&["", "  ", "10.0.0.1/33", "::1/129"])
        {
            Ok(_) => panic!("invalid entries were accepted"),
            Err(err) => err,
        };
        assert_eq!(
            "Invalid ip or cidr: , , 10.0.0.1/33, ::1/129",
            err.to_string()
        );

        // A host route is a network of one address. Host bits in a wider
        // prefix still describe that network.
        let rules = match IpRules::try_new(&[
            "10.0.0.1/32",
            "192.168.1.5/24",
            "2001:db8::1/128",
        ]) {
            Ok(rules) => rules,
            Err(err) => panic!("networks: {err}"),
        };
        for ip in ["10.0.0.1", "192.168.1.100", "192.168.1.5"] {
            assert_eq!(Ok(true), rules.is_match(ip), "{ip}");
        }
        assert_eq!(Ok(false), rules.is_match("192.168.2.1"));
        assert_eq!(Ok(true), rules.is_match("2001:db8::1"));
        assert_eq!(Ok(true), rules.is_match("2001:DB8::1"));
        assert_eq!(Ok(false), rules.is_match("2001:db9::1"));

        // `0.0.0.0/0` is every IPv4 address and no IPv6 address.
        // `::/0` is the other way round.
        let v4_all = match IpRules::try_new(&["0.0.0.0/0"]) {
            Ok(rules) => rules,
            Err(err) => panic!("v4 any: {err}"),
        };
        assert_eq!(Ok(true), v4_all.is_match("8.8.8.8"));
        assert_eq!(Ok(false), v4_all.is_match("fe80::1"));
        let v6_all = match IpRules::try_new(&["::/0"]) {
            Ok(rules) => rules,
            Err(err) => panic!("v6 any: {err}"),
        };
        assert_eq!(Ok(true), v6_all.is_match("fe80::1"));
        assert_eq!(Ok(false), v6_all.is_match("8.8.8.8"));

        // `::ffff:0:0/95` has prefix < 96 so it stays IPv6, while `::ffff:192.0.2.0/120` canonicalizes to IPv4.
        let rules = IpRules::try_new(&[
            "::ffff:0:0/95",
            "::ffff:192.0.2.0/120",
            "::ffff:10.0.0.5",
        ])
        .unwrap();
        assert_eq!(Ok(true), rules.is_match("192.0.2.42"));
        assert_eq!(Ok(true), rules.is_match("::ffff:192.0.2.42"));
        assert_eq!(Ok(true), rules.is_match("10.0.0.5"));
        assert_eq!(Ok(true), rules.is_match("::ffff:10.0.0.5"));
        assert_eq!(Ok(false), rules.is_match("198.51.100.1"));
    }
}
