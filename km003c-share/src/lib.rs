//! A web service that stores `.km003c` captures and serves them by
//! unguessable link.
//!
//! An upload is parsed and summarized ([`summary`]), stored once per
//! distinct content ([`storage`]) and recorded in Postgres ([`captures`])
//! under a random id ([`id`]). [`server`] serves the HTTP API and the link
//! pages ([`page`]); the `km003c-share` binary runs it and the admin
//! commands. See the crate README for the API and the deployment.

pub mod captures;
pub mod client;
pub mod config;
pub mod id;
pub mod page;
pub mod server;
pub mod storage;
pub mod summary;
