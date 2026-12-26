//! Axum handlers, one per authorization API:
//!
//! - `require()`: a 403 on denial, a 503 when the check could not be made,
//!   for mutations;
//! - `is_permitted()`: a boolean, for UI capability hints;
//! - `batch_check()`: several checks in one call, for list views.
//!
//! Every handler begins its authorization session with a request context
//! (`AuthzStore::for_user_id_with_context`). The delete rule reads
//! `context`, so `AuthzStore::for_user_id` would answer
//! `AuthzError::ContextRequired` on every route: the policy set, not the
//! route, decides that a context is needed.
//!
//! The user id in each path and the `mfa` query flag are demo inputs the
//! caller chooses. A real handler builds the session with
//! `AuthzStore::for_session`, which refuses a session that is not fully
//! authenticated, and reads the MFA fact from the session's verified factors.

use crate::AppState;
use axess::authorization::{
    AuthzDecision, AuthzError, AuthzRefusal, AuthzUndecided, StandardRequestContext,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse},
};
use serde::{Deserialize, Serialize};

// ── GET /; clickable index of demo URLs ─────────────────────────────────────

/// Browser-friendly landing page. The example is a JSON/curl demo;
/// without this, hitting `/` in a browser just 404s to a blank page.
pub async fn index() -> Html<&'static str> {
    Html(
        r#"<!doctype html>
<html><head><title>axess-example-authz</title>
<style>
body{font-family:system-ui,sans-serif;max-width:780px;margin:2em auto;padding:0 1em;color:#222}
code,kbd{background:#f4f4f4;padding:.1em .35em;border-radius:3px}
table{border-collapse:collapse;margin:.5em 0 1.5em}
th,td{border:1px solid #ddd;padding:.4em .8em;text-align:left}
th{background:#f8f8f8}
li{margin:.3em 0}
section{margin-bottom:1.6em}
.method{display:inline-block;min-width:3.5em;font-weight:600;color:#0a5}
.method.post{color:#a50}
.method.delete{color:#c33}
</style></head><body>
<h1>axess-example-authz</h1>
<p>Cedar Policy authorization demo. No auth, no DB; three seeded users, three seeded documents,
and a handful of routes showing RBAC, ReBAC (ownership), and ABAC (MFA) policy checks.</p>

<section>
<p><strong>Demo only.</strong> The user in the URL and the <code>?mfa=</code> flag are chosen by the
caller, so anyone can act as <code>alice</code> with MFA. In a real service the principal comes from
the authenticated session (<code>AuthzStore::for_session</code>, which refuses a session that is not
fully authenticated) and MFA from that session's verified factors, never from the request.</p>
</section>

<section>
<h2>Seeded data</h2>
<table>
  <tr><th>User</th><th>Role</th><th>Note</th></tr>
  <tr><td><code>alice</code></td><td>admin</td><td>can do everything</td></tr>
  <tr><td><code>bob</code></td><td>viewer</td><td>view-only</td></tr>
  <tr><td><code>carol</code></td><td>editor</td><td>view + edit; owns <code>doc-1</code></td></tr>
</table>
<table>
  <tr><th>Document</th><th>Owner</th><th>Title</th></tr>
  <tr><td><code>doc-1</code></td><td>carol</td><td>Q4 Financial Report</td></tr>
  <tr><td><code>doc-2</code></td><td>alice</td><td>Board Minutes</td></tr>
  <tr><td><code>doc-3</code></td><td>bob</td><td>Public Handbook</td></tr>
</table>
</section>

<section>
<h2>GET endpoints (clickable in a browser)</h2>
<ul>
  <li><span class="method">GET</span> <a href="/users/bob/documents/doc-1">/users/bob/documents/doc-1</a>; bob can view</li>
  <li><span class="method">GET</span> <a href="/users/bob/documents/doc-3/permissions">/users/bob/documents/doc-3/permissions</a>; what bob can do with doc-3</li>
  <li><span class="method">GET</span> <a href="/users/bob/capabilities">/users/bob/capabilities</a>; bob's capabilities across all docs</li>
  <li><span class="method">GET</span> <a href="/users/carol/capabilities">/users/carol/capabilities</a>; carol's capabilities (editor + owns doc-1)</li>
  <li><span class="method">GET</span> <a href="/users/alice/capabilities">/users/alice/capabilities</a>; alice's capabilities (admin)</li>
</ul>
</section>

<section>
<h2>Mutating endpoints (curl only)</h2>
<pre><code># Bob cannot edit (viewer role):
curl -X POST http://localhost:3000/users/bob/documents/doc-1/edit
# → 403

# Carol can edit doc-1 (she owns it):
curl -X POST http://localhost:3000/users/carol/documents/doc-1/edit

# Alice can delete, but only with MFA:
curl -X DELETE "http://localhost:3000/users/alice/documents/doc-1?mfa=false"   # → 403
curl -X DELETE "http://localhost:3000/users/alice/documents/doc-1?mfa=true"    # → 200
</code></pre>
</section>

</body></html>"#,
    )
}

// ── The request context ─────────────────────────────────────────────────────

/// The facts of a request that the policies read as `context`.
///
/// The `mfa` query parameter simulates MFA status for this example, which
/// makes it caller-controlled: do not copy it. In a real app MFA status comes
/// from the authenticated session, never from the request.
#[derive(Deserialize)]
pub struct RequestFacts {
    pub mfa: Option<bool>,
}

impl RequestFacts {
    /// The Cedar context of this request: MFA not verified unless the
    /// request says so.
    fn context(&self) -> StandardRequestContext {
        StandardRequestContext::new(self.mfa.unwrap_or(false), None)
    }
}

// ── GET /users/:user_id/documents/:doc_id; require ViewDocument ─────────────

/// View a single document. Returns 403 if the user lacks permission.
///
/// Demonstrates `authz_session.require("ViewDocument", &doc_id)`.
pub async fn view_document(
    State(state): State<AppState>,
    Path((user_id, doc_id)): Path<(String, String)>,
    Query(facts): Query<RequestFacts>,
) -> Result<Json<DocumentResponse>, AppError> {
    let authz = state
        .authz
        .for_user_id_with_context(&user_id, facts.context())?;
    authz.require("ViewDocument", &doc_id).await?;

    let doc = state
        .data
        .documents
        .get(&doc_id)
        .ok_or(AppError::NotFound)?;

    Ok(Json(DocumentResponse {
        id: doc.id.clone(),
        title: doc.title.clone(),
        owner: doc.owner_id.clone(),
    }))
}

// ── POST /users/:user_id/documents/:doc_id/edit; require EditDocument ───────

/// Edit a document. Returns 403 if the user lacks permission.
pub async fn edit_document(
    State(state): State<AppState>,
    Path((user_id, doc_id)): Path<(String, String)>,
    Query(facts): Query<RequestFacts>,
) -> Result<Json<serde_json::Value>, AppError> {
    let authz = state
        .authz
        .for_user_id_with_context(&user_id, facts.context())?;
    authz.require("EditDocument", &doc_id).await?;

    Ok(Json(serde_json::json!({
        "status": "ok",
        "message": format!("Document {doc_id} edited by {user_id}")
    })))
}

// ── DELETE /users/:user_id/documents/:doc_id; require DeleteDocument + MFA ──

/// Delete a document. Requires MFA verification (ABAC policy), which the
/// rule reads from the request context ([`RequestFacts`]).
pub async fn delete_document(
    State(state): State<AppState>,
    Path((user_id, doc_id)): Path<(String, String)>,
    Query(facts): Query<RequestFacts>,
) -> Result<Json<serde_json::Value>, AppError> {
    let authz = state
        .authz
        .for_user_id_with_context(&user_id, facts.context())?;
    authz.require("DeleteDocument", &doc_id).await?;

    Ok(Json(serde_json::json!({
        "status": "ok",
        "message": format!("Document {doc_id} deleted by {user_id}")
    })))
}

// ── GET /users/:user_id/documents/:doc_id/permissions; capability hints ─────

/// Check what the user can do with a document. Returns a capability map.
///
/// Demonstrates `is_permitted()` for UI capability hints.
pub async fn document_permissions(
    State(state): State<AppState>,
    Path((user_id, doc_id)): Path<(String, String)>,
    Query(facts): Query<RequestFacts>,
) -> Result<Json<PermissionsResponse>, AppError> {
    let authz = state
        .authz
        .for_user_id_with_context(&user_id, facts.context())?;

    Ok(Json(PermissionsResponse {
        document_id: doc_id.clone(),
        can_view: authz.is_permitted("ViewDocument", &doc_id).await?,
        can_edit: authz.is_permitted("EditDocument", &doc_id).await?,
        can_delete: authz.is_permitted("DeleteDocument", &doc_id).await?,
    }))
}

// ── GET /users/:user_id/capabilities; batch_check across documents ──────────

/// Check a user's permissions across all documents in one call.
///
/// Demonstrates `batch_check()` for computing per-resource capability sets.
pub async fn user_capabilities(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    Query(facts): Query<RequestFacts>,
) -> Result<Json<Vec<CapabilityEntry>>, AppError> {
    let authz = state
        .authz
        .for_user_id_with_context(&user_id, facts.context())?;

    let mut results = Vec::new();
    for doc in state.data.documents.values() {
        let checks: Vec<(&str, &String)> =
            vec![("ViewDocument", &doc.id), ("EditDocument", &doc.id)];
        let decisions = authz.batch_check(&checks).await;

        results.push(CapabilityEntry {
            document_id: doc.id.clone(),
            document_title: doc.title.clone(),
            permissions: decisions
                .into_iter()
                .map(|(action, decision)| {
                    decision.map(|decision| PermissionEntry {
                        action,
                        allowed: decision == AuthzDecision::Allow,
                    })
                })
                .collect::<Result<Vec<_>, AuthzUndecided>>()?,
        });
    }

    Ok(Json(results))
}

// ── Response types ───────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct DocumentResponse {
    pub id: String,
    pub title: String,
    pub owner: String,
}

#[derive(Serialize)]
pub struct PermissionsResponse {
    pub document_id: String,
    pub can_view: bool,
    pub can_edit: bool,
    pub can_delete: bool,
}

#[derive(Serialize)]
pub struct CapabilityEntry {
    pub document_id: String,
    pub document_title: String,
    pub permissions: Vec<PermissionEntry>,
}

#[derive(Serialize)]
pub struct PermissionEntry {
    pub action: String,
    pub allowed: bool,
}

// ── Error type ───────────────────────────────────────────────────────────────

pub enum AppError {
    NotFound,
    Authz(AuthzError),
    /// The policies deny, or the check could not be made.
    Refused(AuthzRefusal),
}

impl From<AuthzRefusal> for AppError {
    fn from(refusal: AuthzRefusal) -> Self {
        AppError::Refused(refusal)
    }
}

impl From<AuthzUndecided> for AppError {
    fn from(undecided: AuthzUndecided) -> Self {
        AppError::Refused(undecided.into())
    }
}

impl From<AuthzError> for AppError {
    fn from(e: AuthzError) -> Self {
        AppError::Authz(e)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        match self {
            AppError::NotFound => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "not found"})),
            )
                .into_response(),
            // 403 for a denial, 503 with a `Retry-After` for a check that
            // could not be made: the two are not the same answer.
            AppError::Refused(refusal) => refusal.into_response(),
            AppError::Authz(e) => {
                tracing::error!(error = %e, "authorization infrastructure error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "internal error"})),
                )
                    .into_response()
            }
        }
    }
}
