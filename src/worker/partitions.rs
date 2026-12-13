// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Stat
// SPDX-License-Identifier: Apache-2.0

//! Partition maintenance (stat DESIGN.md, cross-cutting: Partition
//! maintenance).
//!
//! `stat.events` is range-partitioned by day; every insert requires a
//! partition covering the row's timestamp. The init SQL seeds a week of
//! schema-qualified partitions; this worker keeps the horizon extended
//! once the fleet outlives that seed - `stat.ensure_events_partitions_ahead`
//! runs at boot and then hourly, so a long-running process re-extends the
//! horizon without a restart and ingest never hits a missing partition.

use std::time::Duration;

/// Default maintenance horizon passed to the SQL function when the
/// `stat_maintenance.stat_events_ahead_days` row is absent or unreadable.
const DEFAULT_PARTITIONS_AHEAD: i32 = 3;
/// Maintenance cadence: the horizon is re-extended hourly.
const PARTITION_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(3600);

/// Extend the daily-partition horizon for `stat.events` by one pass.
///
/// Calls `stat.ensure_events_partitions_ahead(days)`, creating every
/// missing daily partition for `today + 0 .. today + days` in the `stat`
/// schema. Idempotent: existing partitions are left untouched, so the
/// hourly tick is a no-op until the calendar catches up with the horizon.
async fn ensure_partitions_ahead(pool: &sqlx::PgPool, days: i32) -> anyhow::Result<i32> {
    // The function RETURNS INTEGER (INT4) - decode as i32.
    let row: (i32,) = sqlx::query_as(
        "SELECT * FROM stat.ensure_events_partitions_ahead($1)",
    )
    .bind(days)
    .fetch_one(pool)
    .await?;
    Ok(row.0)
}

/// Boot-time ensure + hourly maintenance loop.
///
/// Runs as its own worker task (shared capped pool). A failed pass never
/// stops the loop: the next tick retries, and ingest failures surface
/// their own per-frame warnings meanwhile.
pub async fn run_partition_maintenance(pool: sqlx::PgPool) {
    // Boot: ensure today + the configured horizon exists before the
    // ingest workers get to work.
    let horizon = match sqlx::query_scalar::<_, String>(
        "SELECT value FROM stat.stat_maintenance WHERE key = 'stat_events_ahead_days'",
    )
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(raw)) => raw.trim().parse::<i32>().unwrap_or(DEFAULT_PARTITIONS_AHEAD),
        _ => DEFAULT_PARTITIONS_AHEAD,
    };

    match ensure_partitions_ahead(&pool, horizon).await {
        Ok(created) => {
            if created > 0 {
                tracing::info!(created, horizon, "stat: partitions ensured");
            } else {
                tracing::debug!(horizon, "stat: partitions already cover the horizon");
            }
        }
        Err(e) => {
            // Fail LOUD at boot: a missing-partition ingest is silent data
            // loss (STATPART-1), so this is an error, not a warning.
            tracing::error!(error = %e, "stat: partition ensure failed at boot");
        }
    }

    let mut interval = tokio::time::interval(PARTITION_MAINTENANCE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        // Re-read the horizon each pass so an operator can retune it
        // without a restart.
        let horizon = match sqlx::query_scalar::<_, String>(
            "SELECT value FROM stat.stat_maintenance WHERE key = 'stat_events_ahead_days'",
        )
        .fetch_optional(&pool)
        .await
        {
            Ok(Some(raw)) => {
                raw.trim().parse::<i32>().unwrap_or(DEFAULT_PARTITIONS_AHEAD)
            }
            _ => DEFAULT_PARTITIONS_AHEAD,
        };
        if let Err(e) = ensure_partitions_ahead(&pool, horizon).await {
            tracing::warn!(error = %e, "stat: partition maintenance pass failed");
        }
    }
}

/// Spawn the maintenance task. Called once alongside the other workers -
/// the task runs until process shutdown and shares the service's capped
/// pool.
pub fn spawn(pool: sqlx::PgPool) {
    tokio::spawn(run_partition_maintenance(pool));
}
