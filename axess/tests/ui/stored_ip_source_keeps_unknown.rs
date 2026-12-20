// The stored source keeps its unknown, its default and its names: a row
// that attributes no client says so, and the live source converts to it.
use axess::authn::{AuditContext, IpSource};
use axess::client_address::Source;

fn main() {
    assert_eq!(IpSource::default(), IpSource::Unknown);
    assert_eq!(AuditContext::default().ip_source, IpSource::Unknown);
    assert_eq!(IpSource::from(Source::Peer), IpSource::Peer);
}
