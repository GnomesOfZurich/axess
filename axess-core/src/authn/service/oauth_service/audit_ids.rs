//! The `request_id` an audited act draws when the request's audit context
//! carries none.
//!
//! An act that writes a request row before it acts and its outcome rows
//! after (a token revocation, an operator's hand-over of a client pair)
//! pairs them by `request_id`. A call made with no request id in its audit
//! context draws one here, from the service's RNG, and writes it on every
//! row; a context that has one replaces it on each row
//! ([`AuthEventBuilder::with_recorded_context`](crate::authn::event::AuthEventBuilder::with_recorded_context)),
//! so the rows carry the request's own id when there is one.

use axess_rng::SecureRng;

/// The label of a scoped OAuth token revocation's request id.
pub(crate) const REVOCATION: &str = "oauth-revocation";

/// The label of an operator's hand-over of a client's issuer and client id.
pub(crate) const PAIR_HAND_OVER: &str = "client-pair-hand-over";

/// `<label>-` and 32 hex digits, the 16 bytes behind them drawn from `rng`.
pub(crate) fn drawn_request_id(rng: &dyn SecureRng, label: &str) -> String {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{label}-{hex}")
}

#[cfg(test)]
mod tests {
    use super::{PAIR_HAND_OVER, REVOCATION, drawn_request_id};
    use axess_rng::testing::MockRng;

    #[test]
    fn a_drawn_request_id_is_its_label_and_32_hex_digits() {
        let rng = MockRng::new(7);
        for label in [REVOCATION, PAIR_HAND_OVER] {
            let id = drawn_request_id(&rng, label);
            let digits = id
                .strip_prefix(label)
                .and_then(|rest| rest.strip_prefix('-'))
                .expect("the label opens the id");
            assert_eq!(digits.len(), 32, "{id}");
            assert!(
                digits
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "{id}"
            );
        }
    }

    #[test]
    fn each_draw_is_another_id() {
        let rng = MockRng::new(7);
        assert_ne!(
            drawn_request_id(&rng, REVOCATION),
            drawn_request_id(&rng, REVOCATION)
        );
    }
}
