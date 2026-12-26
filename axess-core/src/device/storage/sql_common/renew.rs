//! The re-seal of every device row of a SQL store, written once over the
//! statements each engine supplies.

use sqlx::Pool;

use super::ops::DeviceSql;
use super::{BindingsCodec, Renewal, Reseal, SqlDeviceStoreError};
use crate::session::storage::row_reseal::{RowResealReport, RowTurn};

/// How many rows are read at a time.
pub(crate) const PAGE: i64 = 200;

/// A row as the re-seal reads it: the tenant, the device id and the bindings
/// column.
pub(crate) type StoredBindings = (String, String, String);

/// Write back, in the current form, every bindings column that is not in it.
///
/// The rows of all tenants are read in the order of their primary key, a
/// page at a time, and each is written by one conditional statement of its
/// own, so the run holds no transaction, can be stopped at any row and never
/// overwrites a bindings write.
pub(crate) async fn renew_all_rows<D: DeviceSql>(
    pool: &Pool<D::Db>,
    codec: &BindingsCodec,
) -> Result<RowResealReport, SqlDeviceStoreError> {
    let mut report = RowResealReport::default();
    let (mut tenant, mut id) = (String::new(), String::new());
    loop {
        let rows = D::bindings_page(pool, &tenant, &id).await?;
        let Some((last_tenant, last_id, _)) = rows.last() else {
            break;
        };
        tenant.clone_from(last_tenant);
        id.clone_from(last_id);
        for row in rows {
            report.count(renew_row::<D>(pool, codec, row).await?);
        }
    }
    report.log("devices");
    Ok(report)
}

/// One row's turn in [`renew_all_rows`].
async fn renew_row<D: DeviceSql>(
    pool: &Pool<D::Db>,
    codec: &BindingsCodec,
    (tenant, id, stored): StoredBindings,
) -> Result<RowTurn, SqlDeviceStoreError> {
    match codec.renew(&tenant, &id, &stored) {
        Ok(Renewal::Current) => Ok(RowTurn::Current),
        Ok(Renewal::Legacy) => Ok(RowTurn::Legacy),
        Ok(Renewal::Due(blob)) => {
            let written = D::reseal(
                pool,
                &Reseal {
                    tenant,
                    id,
                    stored,
                    blob,
                },
            )
            .await?;
            Ok(match written {
                0 => RowTurn::Changed,
                _ => RowTurn::Resealed,
            })
        }
        Err(error) => {
            tracing::warn!(tenant_id = %tenant, device_id = %id, %error, "a stored device could not be read and was not re-sealed");
            Ok(RowTurn::Refused)
        }
    }
}

#[cfg(test)]
pub(crate) mod contract;
