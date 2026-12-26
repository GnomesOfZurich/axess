//! A [`ReloadCoordinator`] on Valkey pub/sub.

use std::num::NonZeroUsize;

use fred::clients::SubscriberClient;
use fred::prelude::*;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tracing::warn;

use super::{CoordinationError, ReloadCoordinator, ReloadFuture, ReloadNotice, ReloadReceiver};
use crate::session::storage::valkey::quit_in_background;

/// Announces and receives policy reloads over Valkey (or Redis) pub/sub.
///
/// The channel is `{prefix}:authz-policy-reloaded`, a sibling of the
/// `{prefix}:authz-entities-invalidated:{principal}` channel the entity cache
/// documents. The payload is the digest, for logs; a receiver applies nothing
/// from it and re-reads its own source.
///
/// The subscription lives on its own connection (`SubscriberClient`) and is
/// re-established after a reconnect. Pub/sub is at most once; a notice sent
/// while a subscriber is disconnected is missed, and the follower's poll
/// covers it. The poll also covers a Valkey user that may not subscribe to
/// the channel: the server refuses it, and the client does not report that.
///
/// The coordinator owns that connection and closes it when it is dropped, or
/// when it could not be started. A clone of the client it was given is closed
/// with it, so give each coordinator a client of its own.
pub struct ValkeyReloadCoordinator {
    publisher: Client,
    channel: String,
    notices: broadcast::Sender<ReloadNotice>,
    bridge: JoinHandle<()>,
    /// The subscribed connection, and the task that subscribes again after it
    /// reconnects.
    subscriber: SubscriberClient,
    resubscribe: JoinHandle<()>,
}

impl ValkeyReloadCoordinator {
    /// Subscribe on `subscriber` and publish on `publisher`.
    ///
    /// Both clients must be built and `init()`ed by the caller (two clients,
    /// because a connection in subscriber mode cannot publish on every
    /// protocol). `capacity` bounds the unread notices per local subscriber
    /// before one lags.
    ///
    /// # Errors
    ///
    /// [`CoordinationError`] when the client cannot send the subscription.
    pub async fn start(
        publisher: Client,
        subscriber: SubscriberClient,
        prefix: &str,
        capacity: NonZeroUsize,
    ) -> Result<Self, CoordinationError> {
        Self::start_named(
            publisher,
            subscriber,
            prefix,
            "authz-policy-reloaded",
            capacity,
        )
        .await
    }

    /// As [`start`](Self::start), on the channel `{prefix}:{name}`.
    ///
    /// A second concern that reloads (the authentication providers use
    /// `provider-reloaded`) takes its own channel, so a notice for one is
    /// never read as a notice for the other.
    ///
    /// # Errors
    ///
    /// [`CoordinationError`] when the client cannot send the subscription.
    pub async fn start_named(
        publisher: Client,
        subscriber: SubscriberClient,
        prefix: &str,
        name: &str,
        capacity: NonZeroUsize,
    ) -> Result<Self, CoordinationError> {
        let channel = format!("{prefix}:{name}");
        let (notices, _) = broadcast::channel(capacity.get());
        let mut messages = subscriber.message_rx();
        let forward = notices.clone();
        let bridge = tokio::spawn(async move {
            loop {
                match messages.recv().await {
                    Ok(message) => {
                        let digest = message.value.as_string().unwrap_or_default();
                        let _ = forward.send(ReloadNotice { digest });
                    }
                    // Messages were dropped locally: tell the followers they
                    // missed something, which they treat as a notice.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        warn!(
                            target: "axess::reload",
                            "the Valkey subscription lagged; followers will re-read their source",
                        );
                        let _ = forward.send(ReloadNotice {
                            digest: String::new(),
                        });
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        // Made before it subscribes, so that a start that fails or is given
        // up closes the connection as a drop does.
        let coordinator = Self {
            publisher,
            channel,
            notices,
            bridge,
            resubscribe: subscriber.manage_subscriptions(),
            subscriber,
        };
        let channel = coordinator.channel.as_str();
        coordinator
            .subscriber
            .subscribe(channel)
            .await
            .map_err(|e| CoordinationError(format!("subscribe to {channel}: {e}")))?;
        Ok(coordinator)
    }
}

impl Drop for ValkeyReloadCoordinator {
    /// The client's own tasks hold its connection, so it stays open until the
    /// client is told to quit.
    fn drop(&mut self) {
        self.bridge.abort();
        self.resubscribe.abort();
        quit_in_background(self.subscriber.clone());
    }
}

impl ReloadCoordinator for ValkeyReloadCoordinator {
    fn announce<'a>(&'a self, digest: &'a str) -> ReloadFuture<'a, Result<(), CoordinationError>> {
        Box::pin(async move {
            self.publisher
                .publish::<i64, _, _>(self.channel.as_str(), digest)
                .await
                .map(|_| ())
                .map_err(|e| CoordinationError(format!("publish to {}: {e}", self.channel)))
        })
    }

    fn subscribe(&self) -> ReloadFuture<'_, Result<ReloadReceiver, CoordinationError>> {
        Box::pin(async move { Ok(self.notices.subscribe()) })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use fred::types::{ClusterHash, CustomCommand};

    use super::*;
    use crate::testing::valkey_server::AclUser;

    fn config() -> Config {
        let url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
        Config::from_url(&url).expect("url")
    }

    async fn connected(config: Config) -> Client {
        let client = Client::new(config, None, None, None);
        client.init().await.expect("connect");
        client
    }

    /// Wait until the server lists no connection of `user`.
    async fn all_closed(admin: &Client, user: &str) {
        let mark = format!(" user={user} ");
        let closed = async {
            loop {
                let command = CustomCommand::new_static("CLIENT", ClusterHash::FirstKey, false);
                let list: String = admin
                    .custom(command, vec!["LIST"])
                    .await
                    .expect("CLIENT LIST");
                if !list.contains(&mark) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), closed)
            .await
            .expect("the subscriber's connection is closed");
    }

    /// Dropping the coordinator ends its subscription: the local subscribers
    /// learn that no notice can come any more, and its connection is closed,
    /// so an application that builds a new coordinator does not collect the
    /// connections of the earlier ones.
    ///
    /// The subscriber signs in as a user of the test's own, whose connections
    /// the server lists by its name.
    #[tokio::test]
    #[ignore = "requires a running Valkey (VALKEY_URL)"]
    async fn valkey_a_dropped_coordinator_closes_its_connection() {
        let admin = connected(config()).await;
        let user = format!("reload-dropped-{}", uuid::Uuid::new_v4().simple());
        let rules = ["reset", "on", ">secret", "+@all", "allchannels"];
        let made = AclUser::make(&admin, &user, &rules).await;
        let mut signed_in = config();
        signed_in.username = Some(user.clone());
        signed_in.password = Some("secret".to_owned());
        let subscriber = SubscriberClient::new(signed_in, None, None, None);
        subscriber.init().await.expect("connect the subscriber");
        let capacity = NonZeroUsize::new(4).expect("not zero");
        let coordinator =
            ValkeyReloadCoordinator::start(admin.clone(), subscriber, &user, capacity)
                .await
                .expect("start");
        let mut notices = coordinator.subscribe().await.expect("subscribe");

        drop(coordinator);
        let ended = tokio::time::timeout(Duration::from_secs(30), notices.recv())
            .await
            .expect("the subscribers are told in time");
        assert!(ended.is_err(), "no notice was sent: {ended:?}");
        all_closed(&admin, &user).await;
        made.remove(&admin).await;
    }
}
