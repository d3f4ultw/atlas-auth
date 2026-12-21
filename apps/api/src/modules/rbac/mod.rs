pub(crate) mod admin_http;
pub(crate) mod admin_read;
pub(crate) mod confirmation;
pub(crate) mod email_worker;
pub(crate) mod lifecycle_repository;
pub(crate) mod operation;
pub(crate) mod policy;
pub(crate) mod projections;
pub(crate) mod repository;
pub(crate) mod service;
pub(crate) mod transaction;

#[cfg(test)]
mod service_tests;
#[cfg(test)]
mod transaction_tests;

#[cfg(test)]
mod s04_tests;
