//! Periodic tenant-state retention. Each sweep uses the existing least-privilege tenant pools.

use std::sync::Arc;
use std::time::Duration;

use crate::state::AppState;

/// One tenant's cleanup is bounded by both the store's per-statement budgets and this visit cap.
const VISIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Start immediately so old installations begin reclaiming expired rows after the first restart.
/// Each sweep resumes after a minute. Independent database transactions keep multiple instances
/// safe, while a stuck tenant cannot block visits to the remaining tenants.
pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            sweep(&state).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

async fn sweep(state: &Arc<AppState>) {
    let tenants = match state.store.tenants().await {
        Ok(tenants) => tenants,
        Err(err) => {
            tracing::warn!(%err, "retention could not list tenants");
            return;
        }
    };
    for tenant in tenants {
        if !matches!(tenant.state.as_str(), "active" | "suspended") {
            continue;
        }
        let result = tokio::time::timeout(
            VISIT_TIMEOUT,
            state.store.prune_tenant_state(
                &tenant,
                state.config.delivery_retention_days,
                crate::mailer::MAX_ATTEMPTS,
            ),
        )
        .await;
        match result {
            Ok(Ok(removed)) if removed > 0 => {
                tracing::info!(tenant = %tenant.slug, removed, "expired tenant state reclaimed");
            }
            Ok(Ok(_)) => {}
            Ok(Err(err)) => tracing::warn!(tenant = %tenant.slug, %err, "tenant retention failed"),
            Err(_) => tracing::warn!(tenant = %tenant.slug, "tenant retention visit timed out"),
        }
    }
}
