//! Passkey ceremonies against one fixture: who may enrol and delete a
//! passkey, what a registration and a deletion keep, the claim on a
//! credential id, the user handle a registration carries, the warning for a
//! passkey no login begins with, an attested
//! ceremony across a provider reload, and a step-up raced by another
//! request. A software authenticator answers the registrations that
//! `webauthn-rs` must verify.
//!
//! One binary, a module per topic, because the topics share the fixture:
//! each part of it is used by one of them at least, and the compiler
//! reports a part that none uses.

#![cfg(all(feature = "testing", feature = "fido2"))]

mod anchor_reload;
mod enrolment_rules;
mod factor_swap_contract;
mod fixture;
mod login_step_up_race;
mod passwordless_warning;
mod registration;
mod registration_claims;
mod soft_authenticator;
mod user_handle;
