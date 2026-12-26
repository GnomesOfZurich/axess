//! Where the record of a move leads a session asked for by a former key.

/// The live member the move record under a key leads to, by `record` (the
/// record's target now) and `is_live` (whether that member is held).
///
/// The two are separate reads, and a move between them takes the target away
/// and points the record at the next one. So a target found gone is believed
/// only when the record still names it: a session that is rotating must not
/// read as ended, since a caller may end it for good on that answer.
pub(super) async fn moved_to<E, R, L>(
    record: impl Fn() -> R,
    is_live: impl Fn(String) -> L,
) -> Result<Option<String>, E>
where
    R: Future<Output = Result<Option<String>, E>>,
    L: Future<Output = Result<bool, E>>,
{
    let mut gone = None;
    loop {
        let target = record().await?;
        if target == gone {
            return Ok(None);
        }
        let Some(target) = target else {
            return Ok(None);
        };
        if is_live(target.clone()).await? {
            return Ok(Some(target));
        }
        gone = Some(target);
    }
}
