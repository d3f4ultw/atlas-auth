//! Optional Redis client module.
//!
//! Provides connection initialization (only when `REDIS_ENABLED=true`),
//! a health ping helper, and utility functions prepared for future phases
//! (rate limiting, OTP, OAuth state, Turnstile storage, etc.).
//! Nothing in this module is consumed by auth flows today.

use std::time::Duration;

use redis::AsyncCommands;

/// Wraps `redis::aio::MultiplexedConnection` with manual `Debug` and
/// `Clone` impls so the client can live inside `AppState` (which
/// derives `Debug + Clone`) without leaking connection internals.
#[derive(Clone)]
pub struct RedisClient {
    inner: redis::aio::MultiplexedConnection,
}

impl std::fmt::Debug for RedisClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisClient").finish_non_exhaustive()
    }
}

impl std::ops::Deref for RedisClient {
    type Target = redis::aio::MultiplexedConnection;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for RedisClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl RedisClient {
    pub fn new(inner: redis::aio::MultiplexedConnection) -> Self {
        Self { inner }
    }
}
/// Initializes a new Redis multiplexed connection with the configured
/// connection timeout. Fails fast if the server is unreachable.
pub async fn init_redis_client(
    url: &str,
    connect_timeout_ms: u64,
) -> Result<RedisClient, redis::RedisError> {
    let client = redis::Client::open(url)?;
    let config = redis::AsyncConnectionConfig::new()
        .set_connection_timeout(Duration::from_millis(connect_timeout_ms));
    let conn = client
        .get_multiplexed_async_connection_with_config(&config)
        .await?;
    Ok(RedisClient::new(conn))
}

/// Ping the Redis server. Returns `Ok(())` on PONG; `Err` otherwise.
pub async fn ping(client: &mut RedisClient) -> Result<(), redis::RedisError> {
    redis::cmd("PING")
        .query_async::<String>(&mut client.inner)
        .await?;
    Ok(())
}

/// Set a string key with a TTL in seconds.
pub async fn set_ex(
    client: &mut RedisClient,
    key: &str,
    value: &str,
    ttl_seconds: u64,
) -> Result<(), redis::RedisError> {
    client.set_ex(key, value, ttl_seconds).await
}

/// Get a string value by key. Returns `None` if the key does not exist.
pub async fn get(client: &mut RedisClient, key: &str) -> Result<Option<String>, redis::RedisError> {
    client.get(key).await
}

/// Delete a key. Returns `true` if the key existed and was deleted.
pub async fn del(client: &mut RedisClient, key: &str) -> Result<bool, redis::RedisError> {
    client.del(key).await
}

/// Increment a key by 1. Returns the new value.
pub async fn incr(client: &mut RedisClient, key: &str) -> Result<i64, redis::RedisError> {
    client.incr(key, 1).await
}

/// Set a TTL (in seconds) on an existing key. Returns `true` if the
/// timeout was set, `false` if the key does not exist.
pub async fn expire(
    client: &mut RedisClient,
    key: &str,
    ttl_seconds: i64,
) -> Result<bool, redis::RedisError> {
    client.expire(key, ttl_seconds).await
}
