"""The names 0.22.0 removes: with those of scripts/lib/removed_in_0_21.py,
the REMOVED_RECENTLY set of scripts/check-doc-identifiers.sh, which answers
each only on a page under `docs/production/migrating/` and reports it on any
other page and in a doc comment of a library crate's production source
(scripts/lib/removed_names.py says how an entry is matched). A commit that
removes a name adds it here, under the change that removed it.

Run with `python3 -I`; the caller puts this directory on sys.path.
"""

NAMES = {
    # The deprecated aliases 0.21.0 kept for one release: the replay store's
    # `new` asks the server, and the opt-out from earlier Argon2 costs is
    # `without_previous_argon2_costs`. The third, `ScreenedClient`, is in the
    # set of the release that renamed it.
    "ValkeyJtiReplayStore::checked",
    "AuthnServiceBuilder::without_previous_argon2_cost",
    "without_previous_argon2_cost",
    # The prune of the `sid` map asks the session registry before it drops a
    # mapping, so a store answers what is old (`mappings_before`) and removes
    # nothing.
    "SidStore::evict_inserted_before",
    "SidMap::evict_inserted_before",
    "evict_inserted_before",
    # A stored DPoP key names its curve: the reader of the bare P-256 seed
    # 0.20 stored went, and `DpopKey::tag_stored_seed` carries one over.
    "DpopKey::from_seed",
    # A check that could not be made is no denial: a provider returns
    # `ProviderError`, and the registry handle is asked for the liveness, which
    # says when the registry did not answer.
    "AuthzError::Provider",
    "AuthzError::provider",
    "SessionRegistryHandle::is_valid",
}
