//! Address policy for the public IPv4 Gateway Exit service.

use std::net::{IpAddr, Ipv4Addr};

use super::SubnetPrefix;

/// Sorted, disjoint exclusions from a public IPv4 Default Exit.
pub const DEFAULT_EXIT_EXCLUSIONS: [SubnetPrefix; 21] = [
    ipv4([0, 0, 0, 0], 8),
    ipv4([10, 0, 0, 0], 8),
    ipv4([100, 64, 0, 0], 10),
    ipv4([127, 0, 0, 0], 8),
    ipv4([169, 254, 0, 0], 16),
    ipv4([172, 16, 0, 0], 12),
    // Exclude 192.0.0.0/24 except the globally reachable PCP and TURN anycast addresses.
    ipv4([192, 0, 0, 0], 29),
    ipv4([192, 0, 0, 8], 32),
    ipv4([192, 0, 0, 11], 32),
    ipv4([192, 0, 0, 12], 30),
    ipv4([192, 0, 0, 16], 28),
    ipv4([192, 0, 0, 32], 27),
    ipv4([192, 0, 0, 64], 26),
    ipv4([192, 0, 0, 128], 25),
    ipv4([192, 0, 2, 0], 24),
    ipv4([192, 88, 99, 0], 24), // Deprecated 6to4 relay space, including the 6a44 address.
    ipv4([192, 168, 0, 0], 16),
    ipv4([198, 18, 0, 0], 15),
    ipv4([198, 51, 100, 0], 24),
    ipv4([203, 0, 113, 0], 24),
    ipv4([224, 0, 0, 0], 3), // Multicast, reserved and limited broadcast.
];

/// Whether the entire canonical IPv4 prefix is eligible for a public Gateway Exit.
#[must_use]
pub fn is_public_ipv4_prefix(prefix: SubnetPrefix) -> bool {
    prefix.address.is_ipv4()
        && prefix.validate().is_ok()
        && !DEFAULT_EXIT_EXCLUSIONS
            .iter()
            .any(|excluded| excluded.contains(prefix) || prefix.contains(*excluded))
}

const fn ipv4([a, b, c, d]: [u8; 4], length: u8) -> SubnetPrefix {
    SubnetPrefix {
        address: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
        length,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_exclusions_are_canonical_ordered_and_disjoint() {
        for (index, prefix) in DEFAULT_EXIT_EXCLUSIONS.iter().enumerate() {
            assert!(prefix.validate().is_ok());
            assert!(!is_public_ipv4_prefix(*prefix));
            for later in &DEFAULT_EXIT_EXCLUSIONS[index + 1..] {
                assert!(prefix < later && !prefix.contains(*later) && !later.contains(*prefix));
            }
        }
    }

    #[test]
    fn protocol_assignments_only_admit_the_two_public_anycast_addresses() {
        for octet in 0..=255 {
            assert_eq!(
                is_public_ipv4_prefix(ipv4([192, 0, 0, octet], 32)),
                matches!(octet, 9 | 10)
            );
            assert!(!is_public_ipv4_prefix(ipv4([192, 88, 99, octet], 32)));
        }
        assert!(!is_public_ipv4_prefix(ipv4([192, 0, 0, 8], 30)));
        assert!(!is_public_ipv4_prefix(ipv4([192, 88, 98, 0], 23)));
        assert!(is_public_ipv4_prefix(ipv4([192, 88, 98, 0], 24)));
        assert!(is_public_ipv4_prefix(ipv4([192, 88, 100, 0], 24)));
    }

    #[test]
    fn special_use_ipv4_destinations_are_excluded() {
        for address in [
            [0, 255, 255, 255],
            [10, 0, 0, 0],
            [10, 255, 255, 255],
            [100, 127, 255, 255],
            [127, 0, 0, 1],
            [169, 254, 255, 255],
            [172, 31, 255, 255],
            [192, 0, 2, 1],
            [192, 168, 255, 255],
            [198, 19, 255, 255],
            [198, 51, 100, 1],
            [203, 0, 113, 1],
            [224, 0, 0, 1],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
        ] {
            let prefix = ipv4(address, 32);
            assert!(!is_public_ipv4_prefix(prefix), "{}", prefix.address);
        }

        for address in [
            [11, 0, 0, 0],
            [100, 128, 0, 0],
            [172, 32, 0, 0],
            [223, 255, 255, 255],
        ] {
            let prefix = ipv4(address, 32);
            assert!(is_public_ipv4_prefix(prefix), "{}", prefix.address);
        }
    }

    #[test]
    fn public_exit_requires_a_canonical_ipv4_prefix() {
        assert!(is_public_ipv4_prefix(ipv4([1, 1, 1, 0], 24)));
        assert!(!is_public_ipv4_prefix(ipv4([1, 1, 1, 1], 24)));
        assert!(!is_public_ipv4_prefix(ipv4([1, 1, 1, 1], 33)));
        assert!(!is_public_ipv4_prefix(ipv4([0, 0, 0, 0], 0)));
        assert!(!is_public_ipv4_prefix(SubnetPrefix {
            address: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            length: 128
        }));
    }
}
