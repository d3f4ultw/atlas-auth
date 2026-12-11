use sqlx::{postgres::PgPoolOptions, PgPool, Postgres, Transaction};
use std::{env, time::Duration};

pub async fn connect(url_key: &str, name_key: &str) -> PgPool {
    assert_eq!(env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    let expected = env::var(name_key).expect("explicit isolated database name required");
    assert!(expected.starts_with("aa_rbac_") && expected.len() > 16);
    let url = env::var(url_key).expect("explicit isolated database URL required");
    let options: sqlx::postgres::PgConnectOptions = url.parse().expect("invalid isolated URL");
    assert_eq!(options.get_database(), Some(expected.as_str()));
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET statement_timeout = '10s'")
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SET lock_timeout = '3s'")
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .expect("isolated database unavailable");
    let actual: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(actual, expected);
    pool
}

pub async fn rejected(transaction: &mut Transaction<'_, Postgres>, sql: &str, code: &str) {
    sqlx::query("SAVEPOINT rejection_check")
        .execute(&mut **transaction)
        .await
        .unwrap();
    let error = sqlx::raw_sql(sql)
        .execute(&mut **transaction)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some(code)
    );
    sqlx::query("ROLLBACK TO SAVEPOINT rejection_check")
        .execute(&mut **transaction)
        .await
        .unwrap();
}
