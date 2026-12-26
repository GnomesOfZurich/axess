//! What the blocks of the identity chapters leave out, a module for each
//! chapter, and the macro that holds a listed trait to the library's.

pub mod delegated_obo;
pub mod device;
pub mod store;

/// Holds a trait a chapter lists to the library's trait: every type that
/// implements the library's implements the listed one, by calls that compile
/// only while the listed methods take and answer what the library's do.
///
/// With a wrapper named after `as` the listing is every required method:
/// the wrapper of a type that implements the listed trait implements the
/// library's, so a method the library requires and the listing leaves out
/// does not compile either. With `..` before the name the listing is part of
/// the trait.
///
/// The signatures are written once more in the macro's body, an `async fn`
/// for a method that answers a future. The types in them are the caller's.
///
/// ```
/// mod library {
///     pub trait Greeter: Send + Sync + 'static {
///         fn greet(&self, name: &str) -> impl Future<Output = String> + Send;
///     }
/// }
///
/// pub trait Greeter: Send + Sync + 'static {
///     fn greet(&self, name: &str) -> impl Future<Output = String> + Send;
/// }
///
/// struct Held<S>(S);
/// axess_check_book::same_trait!(library::Greeter => Greeter as Held {
///     async fn greet(name: &str) -> String;
/// });
/// ```
#[macro_export]
macro_rules! same_trait {
    ($library:path => .. $listed:path {
        $(type $assoc:ident;)?
        $(fn $plain:ident($($parg:ident: $pty:ty),* $(,)?) -> $pout:ty;)*
        $(async fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty;)*
    }) => {
        impl<S: $library> $listed for S {
            $(type $assoc = <S as $library>::$assoc;)?
            $(fn $plain(&self, $($parg: $pty),*) -> $pout {
                <S as $library>::$plain(self, $($parg),*)
            })*
            $(async fn $name(&self, $($arg: $ty),*) -> $out {
                <S as $library>::$name(self, $($arg),*).await
            })*
        }
    };
    ($library:path => $listed:path as $held:ident {
        $(type $assoc:ident;)?
        $(fn $plain:ident($($parg:ident: $pty:ty),* $(,)?) -> $pout:ty;)*
        $(async fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty;)*
    }) => {
        $crate::same_trait!($library => .. $listed {
            $(type $assoc;)?
            $(fn $plain($($parg: $pty),*) -> $pout;)*
            $(async fn $name($($arg: $ty),*) -> $out;)*
        });
        impl<S: $listed> $library for $held<S> {
            $(type $assoc = <S as $listed>::$assoc;)?
            $(fn $plain(&self, $($parg: $pty),*) -> $pout {
                <S as $listed>::$plain(&self.0, $($parg),*)
            })*
            $(async fn $name(&self, $($arg: $ty),*) -> $out {
                <S as $listed>::$name(&self.0, $($arg),*).await
            })*
        }
    };
}
