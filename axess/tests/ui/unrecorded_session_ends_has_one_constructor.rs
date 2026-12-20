// The sink that records no ending is built by name: `insecure()`, which
// says so in the log. It has a private field and no `Default`, so it is
// not written out, wrapped by hand or defaulted.
use axess::session::{SessionEndAudit, UnrecordedSessionEnds};
use std::sync::Arc;

fn main() {
    let _ = UnrecordedSessionEnds;
    let _: Arc<dyn SessionEndAudit> = Arc::new(UnrecordedSessionEnds);
    let _ = UnrecordedSessionEnds::default();
}
