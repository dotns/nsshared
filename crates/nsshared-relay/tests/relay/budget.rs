//! Production budget defaults pinned by value: quick-protocol §5.2.1 as adopted by
//! quick-v2 §8.5, with the per-Node DATA rows raised to
//! 13.5 MiB/s, burst 27 MiB, and 10800 packets/s, burst 21600.

use nsshared_relay::budget::{
    DATA_BYTES_GLOBAL, DATA_BYTES_PER_NODE, DATA_PACKETS_GLOBAL, DATA_PACKETS_PER_NODE,
    HANDSHAKE_INITIATIONS_PER_DESTINATION, RateLimit,
};

const MIB: u64 = 1024 * 1024;

#[test]
fn per_node_data_byte_defaults() {
    assert_eq!(
        DATA_BYTES_PER_NODE,
        RateLimit {
            per_second: 14_155_776,
            burst: 28_311_552,
        }
    );
}

#[test]
fn per_node_data_packet_defaults() {
    assert_eq!(
        DATA_PACKETS_PER_NODE,
        RateLimit {
            per_second: 10_800,
            burst: 21_600,
        }
    );
}

#[test]
fn global_data_defaults_are_unchanged() {
    assert_eq!(
        DATA_BYTES_GLOBAL,
        RateLimit {
            per_second: 128 * MIB,
            burst: 256 * MIB,
        }
    );
    assert_eq!(
        DATA_PACKETS_GLOBAL,
        RateLimit {
            per_second: 100_000,
            burst: 200_000,
        }
    );
    assert_eq!(
        HANDSHAKE_INITIATIONS_PER_DESTINATION,
        RateLimit {
            per_second: 20,
            burst: 40,
        }
    );
}

#[test]
fn per_node_data_defaults_stay_within_the_global_budget() {
    // Checked at compile time; the test names the rule in the coverage table.
    const {
        assert!(DATA_BYTES_PER_NODE.per_second < DATA_BYTES_GLOBAL.per_second);
        assert!(DATA_BYTES_PER_NODE.burst < DATA_BYTES_GLOBAL.burst);
        assert!(DATA_PACKETS_PER_NODE.per_second < DATA_PACKETS_GLOBAL.per_second);
        assert!(DATA_PACKETS_PER_NODE.burst < DATA_PACKETS_GLOBAL.burst);
    }
}
