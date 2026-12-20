// The documented origin function: the request's own host, when the
// deployment serves it, at the port it serves it on.
use axess::device_key::{DeviceKeyConfig, KeyOrigin};
use std::collections::HashSet;
use std::sync::Arc;

fn main() {
    let served: Arc<HashSet<String>> = Arc::new(HashSet::from(["acme.example".to_string()]));
    let _ = DeviceKeyConfig::new("https://acme.example").with_origin_fn(move |head| {
        head.host()
            .filter(|host| matches!(host.port(), None | Some(443)) && served.contains(host.name()))
            .map(|host| KeyOrigin::https(&host))
    });
}
