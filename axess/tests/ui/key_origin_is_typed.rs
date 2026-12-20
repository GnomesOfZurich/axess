// An origin function answers a `KeyOrigin`, which only a `RequestHost`
// makes: a string, a literal and a parse do not compile.
use axess::device_key::{DeviceKeyConfig, KeyOrigin};

fn main() {
    let _ = DeviceKeyConfig::new("https://acme.example")
        .with_origin_fn(|head| Some(format!("https://{}", head.host()?.name())));
    let _ = DeviceKeyConfig::new("https://acme.example").with_origin_fn(|head| match head.host() {
        Some(_) => Some("https://acme.example".to_string()),
        None => None,
    });
    let _ = KeyOrigin {
        text: "https://acme.example".into(),
        https: true,
    };
    let _ = KeyOrigin::from("https://acme.example");
    let _ = "https://acme.example".parse::<KeyOrigin>();
}
