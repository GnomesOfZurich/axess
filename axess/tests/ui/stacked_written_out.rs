// A `Stacked` has private fields, so a router state cannot be written out
// by hand.
use std::marker::PhantomData;

use axess::{Sessionless, Stacked};

fn main() {
    let _ = Stacked::<Sessionless> {
        app: (),
        seal: PhantomData,
    };
}
