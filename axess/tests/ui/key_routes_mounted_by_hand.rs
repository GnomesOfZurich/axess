// The device-key routes are mounted by a session assembly, which holds its
// sessions to the key service and asks for a limiter in front of the routes:
// the key service hands out no router to merge by hand, and `Sessions` takes
// no key service of its own.
use axess::client_address::TrustedProxies;
use axess::csrf::CsrfConfig;
use axess::device::{MemoryDeviceStore, NoopDeviceResolver};
use axess::device_key::DeviceKeyService;
use axess::{AuthStack, Edge, Guarded, MemorySessionStore, SessionPrincipals, Stacked};
use axum::Router;

fn sessions() -> axess::Sessions<MemorySessionStore> {
    unimplemented!()
}

fn keys() -> DeviceKeyService<MemoryDeviceStore> {
    unimplemented!()
}

fn csrf() -> CsrfConfig {
    unimplemented!()
}

fn main() {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));
    let routes: Router<Stacked<Guarded>> = Router::new().merge(keys().router());
    let _ = stack.guarded(routes).csrf(csrf()).sessions(
        sessions()
            .with_device_resolver(NoopDeviceResolver)
            .with_device_keys(keys()),
        SessionPrincipals::session(),
    );
}
