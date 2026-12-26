//! The instructions of each scenario, read by valgrind's callgrind: this
//! binary is run again under it, one scenario at a time, counting inside the
//! counted section alone.
//!
//! ```sh
//! cargo test --release -p axess-core --all-features --test request_cost -- --ignored instructions --nocapture
//! ```

use std::process::Command;

use crate::count::RUNS;

/// The scenarios and the most instructions a run of each takes. The bounds
/// leave a twentieth for the compiler and the C library. Some leave more: each
/// process seeds its hash maps anew, which moves a walk over a thousand
/// policies, and SQLite answers from a thread of its own, so the runtime parks
/// once more or once less at each wait, for about 10,000 instructions.
///
/// callgrind counts a block copied by `rep movsb` as one instruction per byte,
/// so a large copy weighs as many instructions as it has bytes.
const AT_MOST: [(&str, u64); 28] = [
    ("requests::an_anonymous_request", 31_300),
    ("requests::a_signed_in_request_from_memory", 47_900),
    ("requests::a_signed_in_request_from_sqlite", 112_000),
    ("requests::a_request_that_writes_its_session", 77_700),
    ("requests::a_request_behind_a_live_gate", 55_900),
    ("requests::a_websocket_upgrade", 57_600),
    (
        "requests::an_anonymous_request_under_the_csrf_check",
        51_400,
    ),
    ("requests::a_safe_request_under_the_csrf_check", 69_000),
    (
        "requests::a_state_changing_request_with_its_csrf_token",
        73_800,
    ),
    ("requests::a_login_without_its_password_hash", 245_200),
    (
        "device::a_request_of_a_session_bound_to_a_device_key",
        120_500,
    ),
    ("custom::a_read_with_64_kb_from_memory", 1_186_000),
    ("custom::a_read_with_1_kb_from_sqlite", 150_000),
    ("custom::a_read_with_16_kb_from_sqlite", 718_000),
    ("custom::a_read_with_64_kb_from_sqlite", 2_500_000),
    ("custom::a_write_with_1_kb_to_sqlite", 412_000),
    ("custom::a_write_with_16_kb_to_sqlite", 2_680_000),
    ("custom::a_write_with_64_kb_to_sqlite", 9_900_000),
    ("policies::a_decision_over_10_policies", 108_000),
    ("policies::a_decision_over_100_policies", 138_000),
    ("policies::a_decision_over_1000_policies", 357_000),
    (
        "policies::a_decision_over_1000_policies_of_one_action",
        8_000_000,
    ),
    (
        "policies::a_request_behind_a_gate_over_10_policies",
        184_000,
    ),
    (
        "policies::a_request_behind_a_gate_over_100_policies",
        213_000,
    ),
    (
        "policies::a_request_behind_a_gate_over_1000_policies",
        450_000,
    ),
    (
        "policies::a_request_behind_a_gate_over_1000_policies_of_one_action",
        8_000_000,
    ),
    ("tokens::a_token_check_with_a_warm_key_set", 2_622_000),
    ("tokens::a_bearer_check_with_a_warm_key_set", 2_672_000),
];

fn instructions_of(scenario: &str) -> u64 {
    let out = tempfile::NamedTempFile::new().expect("a file for the counts");
    let ran = Command::new("valgrind")
        .args([
            "--tool=callgrind",
            "--collect-atstart=no",
            "--toggle-collect=*counted_section*",
        ])
        .arg(format!("--callgrind-out-file={}", out.path().display()))
        .arg(std::env::current_exe().expect("this binary"))
        .args(["--exact", scenario, "--test-threads", "1"])
        .output()
        .expect("valgrind is installed");
    assert!(
        ran.status.success(),
        "{scenario}: {}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    let counts = std::fs::read_to_string(out.path()).expect("callgrind writes its counts");
    let total: u64 = counts
        .lines()
        .find_map(|line| line.strip_prefix("summary: "))
        .and_then(|total| total.trim().parse().ok())
        .expect("callgrind sums the instructions");
    total / RUNS
}

#[test]
#[ignore = "requires valgrind and a release build"]
fn the_instructions_of_each_scenario() {
    if cfg!(debug_assertions) {
        panic!("the bounds are those of a release build: run with `--release`");
    }
    let mut over = Vec::new();
    for (scenario, most) in AT_MOST {
        let count = instructions_of(scenario);
        println!("{scenario}: {count} instructions (at most {most})");
        assert!(count > 0, "{scenario}: nothing was counted");
        if count > most {
            over.push(format!("{scenario}: {count}, more than {most}"));
        }
    }
    assert!(over.is_empty(), "{}", over.join("\n"));
}
