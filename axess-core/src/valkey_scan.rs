//! Reading the names of the keys a store wrote, on a single server and on
//! every primary of a cluster.

use fred::prelude::*;
use fred::types::cluster::ClusterRouting;
use fred::types::config::Server;
use fred::types::{ClusterHash, CustomCommand};

#[cfg(test)]
mod tests;

/// The hint `SCAN` is given for the number of keys it looks at in one step.
const COUNT: &str = "256";

/// Escape the characters SCAN MATCH reads as a glob (`*`, `?`, `[`, `]`,
/// `\`), so a prefix such as `app[1]` or a principal such as
/// `App::User::"a[1]"` matches its own key, and a tenant string of `*`
/// cannot name every tenant's entries.
pub(crate) fn glob_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A walk over every key whose name begins with a given stem.
///
/// `SCAN` names every key that is there from the start of the walk to its
/// end. It may name one twice, and may or may not name one that came or went
/// meanwhile.
///
/// On a cluster the servers walked are the primaries the cluster itself
/// names when the walk begins, not the ones the client happens to be
/// connected to: a client knows no primary that joined since it connected,
/// and none at all while it still connects. A key moves with its slot, from
/// a server not walked yet to one that was, so a walk under which a slot
/// moved ends with an error in place of `None`.
pub(crate) struct KeyWalk {
    client: Client,
    pattern: String,
    /// The servers not yet walked to the end, the one being walked last. A
    /// cluster's keys lie on all of its primaries, and `SCAN` answers for
    /// one server alone. `None` is the one server of a client that is not a
    /// cluster's.
    servers: Vec<Option<Server>>,
    cursor: String,
    /// The slots of the cluster when the walk began; `None` on one server,
    /// and once the walk has ended.
    slots: Option<ClusterRouting>,
}

impl KeyWalk {
    /// A walk over the keys that begin with `stem`, read literally.
    ///
    /// # Errors
    ///
    /// When the cluster does not say which primaries it has.
    pub(crate) async fn over(client: &Client, stem: &str) -> Result<Self, Error> {
        let slots = if client.is_clustered() {
            Some(current_slots(client).await?)
        } else {
            None
        };
        let servers = match &slots {
            Some(slots) => slots.unique_primary_nodes().into_iter().map(Some).collect(),
            None => vec![None],
        };
        Ok(Self {
            client: client.clone(),
            pattern: format!("{}*", glob_escape(stem)),
            servers,
            cursor: START.to_string(),
            slots,
        })
    }

    /// The next names, which may be none, or `None` at the end of the walk.
    ///
    /// # Errors
    ///
    /// When a server refuses a command, and at the end of a walk of a
    /// cluster whose slots moved meanwhile: the walk may have missed a key.
    pub(crate) async fn next_page(&mut self) -> Result<Option<Vec<String>>, Error> {
        let Some(server) = self.servers.last() else {
            if let Some(begun) = self.slots.take() {
                still_in_place(&self.client, &begun).await?;
            }
            return Ok(None);
        };
        let (cursor, names) = match server {
            Some(node) => {
                let node = self.client.with_cluster_node(node.clone());
                scan(&node, ClusterHash::FirstKey, &self.cursor, &self.pattern).await?
            }
            None => {
                scan(
                    &self.client,
                    ClusterHash::FirstKey,
                    &self.cursor,
                    &self.pattern,
                )
                .await?
            }
        };
        if cursor == START {
            self.servers.pop();
        }
        self.cursor = cursor;
        Ok(Some(names))
    }
}

/// The slots of the cluster and the primary of each, asked of the cluster
/// now. Waits for a client that is still connecting.
async fn current_slots(client: &Client) -> Result<ClusterRouting, Error> {
    client.sync_cluster().await?;
    client
        .cached_cluster_state()
        .filter(|slots| !slots.slots().is_empty())
        .ok_or_else(|| Error::new(ErrorKind::Cluster, "the cluster names no primary"))
}

/// Refuse a walk under which a slot changed its primary, or is changing it.
///
/// The table of slots alone does not show a move still under way: its keys
/// cross one by one, and the table changes after the last. Each of the two
/// servers marks such a slot in its own line of `CLUSTER NODES`.
async fn still_in_place(client: &Client, begun: &ClusterRouting) -> Result<(), Error> {
    let now = current_slots(client).await?;
    let mut moved = begun.slots() != now.slots();
    for node in now.unique_primary_nodes() {
        let nodes: String = client
            .with_cluster_node(node)
            .custom(
                CustomCommand::new_static("CLUSTER", ClusterHash::FirstKey, false),
                vec!["NODES"],
            )
            .await?;
        moved |= names_a_moving_slot(&nodes);
    }
    if moved {
        return Err(Error::new(
            ErrorKind::Cluster,
            "the cluster's slots moved during the walk, which may have missed a key: run it again \
             once they are in place",
        ));
    }
    Ok(())
}

/// Whether an answer to `CLUSTER NODES` marks a slot as leaving the server
/// that gave it (`[93->-<node>]`) or arriving there (`[93-<-<node>]`).
fn names_a_moving_slot(nodes: &str) -> bool {
    nodes
        .split_ascii_whitespace()
        .any(|word| word.starts_with('[') && (word.contains("->-") || word.contains("-<-")))
}

/// The cursor a walk of one server starts from, and the one that ends it.
const START: &str = "0";

/// One `SCAN` on the server behind `client`; behind a cluster's client that
/// names no node, on the node of the slot `slot` names.
pub(crate) async fn scan<C: ClientLike>(
    client: &C,
    slot: ClusterHash,
    cursor: &str,
    pattern: &str,
) -> Result<(String, Vec<String>), Error> {
    client
        .custom(
            CustomCommand::new_static("SCAN", slot, false),
            vec![cursor, "MATCH", pattern, "COUNT", COUNT],
        )
        .await
}
