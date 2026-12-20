//! The recording double logs the methods a test asserts on.

use super::RecordingMetrics;
use crate::metrics::{FactorMetrics, SessionMetrics};

/// An unread `sid` map count, a device cascade's shortfall and an unusable
/// password hash each reach the log, the shortfall with the devices it left.
#[test]
fn a_count_failure_a_cascade_shortfall_and_an_unusable_hash_are_recorded() {
    let recorder = RecordingMetrics::default();
    recorder.sid_map_count_failed();
    recorder.device_cascade_shortfall(3);
    recorder.device_cascade_shortfall(2);
    recorder.password_hash_unusable();

    assert_eq!(recorder.count("sid_map_count_failed"), 1);
    assert_eq!(
        recorder.count("device_cascade_shortfall"),
        5,
        "the shortfall adds the devices each cascade left live"
    );
    assert_eq!(recorder.count("password_hash_unusable"), 1);
    assert_eq!(
        recorder.calls(),
        [
            ("sid_map_count_failed", 1),
            ("device_cascade_shortfall", 3),
            ("device_cascade_shortfall", 2),
            ("password_hash_unusable", 1),
        ]
    );
}
