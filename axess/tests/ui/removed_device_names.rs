// The session layer hands a device resolver what it may read through the
// context it builds, never through the request's extensions: the person at
// the browser, the session's tenant and device and the cookie slot it put
// there are gone, and the check of the device keys a request proved is the
// layer's own, read through the context alone.
use axum::http::Request;

fn read(request: &Request<()>) {
    let _ = request.extensions().get::<axess::device::SessionUser>();
    let _ = request.extensions().get::<axess::device_key::KeyCheck>();
}

fn main() {
    let _: Option<axess_core::device::SessionTenant> = None;
    let _: Option<axess_core::device::SessionDevice> = None;
    let _: Option<axess_core::device::DeviceCookieSlot> = None;
    let _ = read;
}
