//! Production budget defaults pinned by value: quick-protocol §5.2.1 as adopted by
//! quick-v2 §8.5, with the per-Node DATA rows raised to
//! 12.5 MiB/s, burst 25 MiB, and 10000 packets/s, burst 20000.

use nsshared_relay::budget::{
    DATA_BYTES_GLOBAL, DATA_BYTES_PER_NODE, DATA_PACKETS_GLOBAL, DATA_PACKETS_PER_NODE,
    HANDSHAKE_INITIATIONS_PER_DESTINATION, RateLimit,
};

const MIB: u64 = 1024 * 1024;

#[test]
fn per_node_data_defaults_allow_100_mbit_per_second() {
    // 12.5 MiB/s = 13 107 200 B/s = 104 857 600 bit/s (just over 100 Mbit/s), burst 25 MiB.
    assert_eq!(
        DATA_BYTES_PER_NODE,
        RateLimit {
            per_second: 13_107_200,
            burst: 26_214_400,
        }
    );
    assert_eq!(DATA_BYTES_PER_NODE.per_second * 8, 100 * MIB);
    assert_eq!(DATA_BYTES_PER_NODE.burst, 25 * MIB);
    assert_eq!(
        DATA_PACKETS_PER_NODE,
        RateLimit {
            per_second: 10_000,
            burst: 20_000,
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
