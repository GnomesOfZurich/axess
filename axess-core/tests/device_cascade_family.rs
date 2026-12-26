#![cfg(all(feature = "testing", feature = "memory", feature = "device"))]
//! The family-compromise handler revokes the device and every refresh token
//! bound to it, whatever family the token is in.

use axess_core::testing::fixtures as common;

use axess_core::authn::ids::testing;
use axess_core::session::refresh::{
    IssueRequest, Refresh, RefreshError, RefreshTokenConfig, issue_refresh_token,
};
use axess_core::testing::{MemoryRefreshTokenStore, MockRng};
use axess_core::{
    Device, DeviceBinding, DeviceStore, DeviceTrustLevel, FingerprintHash, MemoryDeviceStore,
    cascade_revoke_by_refresh_family_and_tokens,
};
use std::sync::Arc;

#[tokio::test]
async fn compromise_of_one_family_ends_the_devices_other_families() {
    let tenant = testing::tenant("t1");
    let user = testing::user("u1");
    let device_id = testing::device("dev-1");
    let now = common::start();
    let rng = MockRng::new(4);
    let config = RefreshTokenConfig {
        rotation: true,
        ..Default::default()
    };
    let tokens = MemoryRefreshTokenStore::new().with_clock(Arc::new(common::test_clock()));
    let mut issued = Vec::new();
    for _ in 0..2 {
        issued.push(
            issue_refresh_token(
                IssueRequest {
                    user_id: &user,
                    tenant_id: &tenant,
                    device_info: None,
                    device_id: Some(device_id),
                    tenant_provider: None,
                },
                &config,
                &tokens,
                &rng,
                now,
            )
            .await
            .unwrap(),
        );
    }
    let compromised = issued[0].1.family_id.expect("a family").to_string();
    let other = issued[1].0.clone();

    let devices = MemoryDeviceStore::new();
    devices
        .save(
            &Device {
                id: device_id,
                tenant_id: tenant,
                user_id: Some(user),
                trust_level: DeviceTrustLevel::Trusted,
                fingerprint_hash: FingerprintHash::from_bytes([7; 32]),
                first_seen_at: now,
                last_seen_at: now,
                revoked_at: None,
                demoted_at: None,
                bindings: vec![DeviceBinding::Refresh {
                    family_id: compromised.clone(),
                    issued_at: now,
                    last_used_at: now,
                }],
            },
            now,
        )
        .await
        .unwrap();

    let revoked =
        cascade_revoke_by_refresh_family_and_tokens(&devices, &tokens, &tenant, &compromised, now)
            .await
            .unwrap();

    assert_eq!(revoked, 1, "the device was revoked");
    let stored = devices.load(&tenant, &device_id).await.unwrap().unwrap();
    assert_eq!(stored.trust_level, DeviceTrustLevel::Revoked);
    let outcome = Refresh::any_tenant(&other, |_| async { true })
        .without_device_check()
        .run(&tokens, &config, &rng, now)
        .await;
    assert!(
        matches!(outcome, Err(RefreshError::Revoked)),
        "the device's other family still refreshes: {outcome:?}"
    );
}

/// The library records no family on a device: a token names the device it was
/// issued to, and the lookup by family finds only a device the application
/// recorded the family on. An answer of no device then says so in the log.
#[tokio::test]
async fn a_family_recorded_on_no_device_is_named_in_the_log() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let (tenant, user) = (testing::tenant("t1"), testing::user("u1"));
    let device_id = testing::device("dev-1");
    let now = common::start();
    let tokens = MemoryRefreshTokenStore::new().with_clock(Arc::new(common::test_clock()));
    let (_, token) = issue_refresh_token(
        IssueRequest {
            user_id: &user,
            tenant_id: &tenant,
            device_info: None,
            device_id: Some(device_id),
            tenant_provider: None,
        },
        &RefreshTokenConfig::default(),
        &tokens,
        &MockRng::new(4),
        now,
    )
    .await
    .unwrap();
    let family = token.family_id.expect("a family").to_string();
    let devices = MemoryDeviceStore::new();

    let revoked =
        cascade_revoke_by_refresh_family_and_tokens(&devices, &tokens, &tenant, &family, now)
            .await
            .unwrap();

    assert_eq!(revoked, 0);
    assert!(
        capture
            .events()
            .iter()
            .any(|e| e.level == tracing::Level::WARN && e.message.contains("no device")),
        "{:?}",
        capture.events()
    );
}

/// The device module's documentation names the handler that also revokes
/// the tokens wherever it tells an integrator what to wire in; the
/// device-only entry point of earlier releases, which left the tokens of a
/// device's other families live, is removed and named nowhere.
#[test]
fn the_device_docs_steer_to_the_handler_that_revokes_the_tokens() {
    let sources = [
        ("lifecycle.rs", include_str!("../src/device/lifecycle.rs")),
        ("types.rs", include_str!("../src/device/types.rs")),
        ("cascade.rs", include_str!("../src/device/cascade.rs")),
        ("device.rs", include_str!("../src/device.rs")),
    ];
    let device_only = "cascade_revoke_by_refresh_family";
    let mut steered = Vec::new();
    for (file, source) in sources {
        for (n, line) in source.lines().enumerate() {
            let text = line.trim_start();
            if !(text.starts_with("///") || text.starts_with("//!")) {
                continue;
            }
            let mut rest = text;
            while let Some(at) = rest.find(device_only) {
                let after = &rest[at + device_only.len()..];
                if !after.starts_with('_') {
                    steered.push(format!("{file}:{}: {text}", n + 1));
                    break;
                }
                rest = after;
            }
        }
    }
    assert!(
        steered.is_empty(),
        "documentation names the device-only cascade as the handler:\n{}",
        steered.join("\n")
    );
}
