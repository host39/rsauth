//! `SqlxReplayRepository`: each ID token is taken once across connections, a released or ended
//! record can be taken again, and the purge drops ended records.

use std::sync::Arc;

use rsauth_core::{ReplayRepository, TokenHash};
use rsauth_postgres::SqlxReplayRepository;
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::support::at;

fn hash(seed: u8) -> TokenHash {
    TokenHash::new([seed; TokenHash::LEN])
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn takes_each_token_once_until_its_record_ends(pool: PgPool) {
    let replays = SqlxReplayRepository::new(pool);
    assert!(replays.take(&hash(1), at(12), at(0)).await.expect("taken"));
    assert!(!replays.take(&hash(1), at(12), at(1)).await.expect("held"));
    assert!(!replays.take(&hash(1), at(30), at(11)).await.expect("held"));
    assert!(replays.take(&hash(2), at(12), at(1)).await.expect("other"));
    // A released token may be tried again.
    replays.release(&hash(2)).await.expect("released");
    assert!(replays.take(&hash(2), at(13), at(1)).await.expect("again"));
    // An ended record is taken over (the purge may not have run yet).
    assert!(replays.take(&hash(1), at(24), at(12)).await.expect("ended"));
    assert!(!replays.take(&hash(1), at(36), at(13)).await.expect("held"));
    // The purge drops records that ended before the time given.
    assert_eq!(replays.purge(at(14)).await.expect("purged"), 1);
    assert_eq!(replays.purge(at(25)).await.expect("purged"), 1);
    assert_eq!(replays.purge(at(25)).await.expect("purged"), 0);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn concurrent_takes_let_one_through(pool: PgPool) {
    let replays = Arc::new(SqlxReplayRepository::new(pool));
    let mut tasks = JoinSet::new();
    for _ in 0..16 {
        let replays = replays.clone();
        tasks.spawn(async move { replays.take(&hash(7), at(12), at(0)).await });
    }
    let mut taken = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("answered") {
            taken += 1;
        }
    }
    assert_eq!(taken, 1);
}
