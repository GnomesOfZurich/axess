//! What the blocks of the OAuth, FAPI and local IdP chapters leave out: the
//! servers they talk to, on loopback, the application a user signs in to and
//! an issuer with a key.

mod app;
mod aws_sts;
mod idp;

pub use app::{
    AppState, Failure, Tenants, linked_user, linked_user_of, login_routes, redirect, round_trip,
    serve, tenants, with_operator,
};
pub use aws_sts::aws_sts;
pub use idp::{CLIENT_ID, CLIENT_KEY, CLIENT_SECRET, Callback, Idp};

use axess::local_idp::{
    IssuanceError, LocalIdp, LocalIdpSigningKey, MemoryLocalIdpKeyStore,
    MemoryLocalIdpKeyStoreError,
};

/// Holds the `LocalIdpKeyStore` a chapter lists to the library's.
#[macro_export]
macro_rules! same_key_store {
    ($listed:ident) => {
        $crate::same_trait!(axess::local_idp::LocalIdpKeyStore => .. $listed {
            type Error;
            async fn load_all() -> Result<LoadedKeys, Self::Error>;
            async fn rotate(new_current: LocalIdpSigningKey) -> Result<(), Self::Error>;
            async fn retire(key_id: &str) -> Result<bool, Self::Error>;
        });
    };
}

/// An issuer, `https://idp.example.com`, that signs with the key `v1` it
/// holds in memory.
pub async fn local_idp()
-> Result<LocalIdp<MemoryLocalIdpKeyStore>, IssuanceError<MemoryLocalIdpKeyStoreError>> {
    let key = LocalIdpSigningKey::generate_es256().with_key_id("v1");
    let store = MemoryLocalIdpKeyStore::with_current(key);
    LocalIdp::from_key_store("https://idp.example.com", store).await
}
