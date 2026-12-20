// A `DpopKey` exports through `to_bytes`, which names the key's curve; no
// method exports the bare 32-byte scalar, which a P-384 key does not have.
use axess_factors::oauth::DpopKey;

fn export(key: &DpopKey) -> [u8; 32] {
    *key.to_seed_bytes()
}

fn main() {
    let _ = export;
}
