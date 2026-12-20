//! The facade names the curve a DPoP algorithm signs over, so an adopter
//! with the `oauth` feature alone can hold what `DpopAlgorithm::curve`
//! returns without a direct axess-factors dependency.

#![cfg(feature = "oauth")]

use axess::federation::oauth::{DpopAlgorithm, EcCurve};

#[test]
fn the_curve_of_a_dpop_algorithm_is_named_from_the_facade() {
    let curve: EcCurve = DpopAlgorithm::Es384.curve();
    assert_eq!(curve, EcCurve::P384);
    assert_eq!(DpopAlgorithm::Es256.curve(), EcCurve::P256);
}
