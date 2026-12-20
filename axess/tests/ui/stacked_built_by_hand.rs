// The stack's state has no constructor outside axess: a `Stacked`, a level's
// marker and a gate's state cannot be written out by hand, so no router
// state claims layers that are not outside it.
fn main() {
    let _ = axess::level::Sessionless(());
    let _: Option<axess::stack::gate::ctx::GateCtx<axess::Sessionless, axess::Edge, ()>> = None;
}
