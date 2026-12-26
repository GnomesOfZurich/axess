//! The store operations the credential-change paths need, behind trait
//! objects so the service does not take the stores' types as parameters.

/// A registry entry: whose it is, and the session's key.
type Entry = (crate::authn::ids::UserId, crate::session::id::SessionKey);

/// Deletes one stored session row, behind a trait object so the service does
/// not take the session store's type as a parameter.
pub(crate) trait SessionRowRemover: Send + Sync {
    /// Delete the row stored under `key`, and answer the entry its session
    /// stands on beside its own: that of an impersonation, under the
    /// administrator. The error is its text.
    fn delete_row<'a>(
        &'a self,
        key: &'a crate::session::id::SessionKey,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<Entry>, String>> + Send + 'a>,
    >;
}

pub(super) struct RowRemover<S>(pub(super) S);

impl<S: crate::session::store::SessionStore> SessionRowRemover for RowRemover<S> {
    fn delete_row<'a>(
        &'a self,
        key: &'a crate::session::id::SessionKey,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<Entry>, String>> + Send + 'a>,
    > {
        Box::pin(async move {
            // A row that cannot be read is deleted all the same.
            let row = self.0.load(key).await;
            self.0.delete(key).await.map_err(|e| e.to_string())?;
            let row = row.map_err(|e| e.to_string())?;
            let signed_in = row.as_ref().and_then(|row| row.auth_state.signed_in());
            Ok(signed_in.and_then(|session| {
                let impersonation = session.impersonator?;
                let anchor = impersonation.registry_anchor(session.user_id);
                Some((impersonation.admin, anchor))
            }))
        })
    }
}

/// The one refresh-token operation the credential-change paths need, behind a
/// trait object so the service does not take the store's type as a parameter.
pub(crate) trait UserTokenRevoker: Send + Sync {
    /// Revoke every refresh token of `user_id`. The error is its text.
    fn revoke_user_tokens<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>;
}

pub(super) struct RefreshStoreRevoker<R>(pub(super) R);

impl<R> UserTokenRevoker for RefreshStoreRevoker<R>
where
    R: crate::session::refresh::RefreshTokenStore + 'static,
{
    fn revoke_user_tokens<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.0
                .revoke_user_tokens(user_id)
                .await
                .map_err(|e| e.to_string())
        })
    }
}
