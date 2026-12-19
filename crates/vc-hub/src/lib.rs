//! `vigilant-canine-hub`: the household's receiver (`docs/architecture.md`, "vigilant-canine-hub"). One machine of the
//! household runs it beside its own broker. It takes reports from enrolled hosts over mutual TLS (`server`), keeps
//! every host's alerts in its own store (`store`, owned by one thread, `service`), and raises an alert of its own when a
//! host goes quiet (`silence`). Hosts are enrolled by `enrol`, with the household CA kept in `ca_file`.
//!
//! The hub cannot command hosts. Nothing it sends changes what a host does, so whoever takes it over learns the
//! household's alerts and can enrol a new host, but gains nothing on any existing one.

pub mod ca_file;
pub mod config;
pub mod door;
pub mod enrol;
pub mod server;
pub mod service;
pub mod silence;
pub mod store;
