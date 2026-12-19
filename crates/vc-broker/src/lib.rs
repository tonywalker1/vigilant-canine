//! The broker, `vigilant-canine-broker`: the unprivileged process that turns what the sensor observes into stored
//! alerts (`docs/architecture.md`, "Components"). Its inputs run on threads of their own and reach the one thread that
//! owns the store through channels (decided 2026-12-07).
//!
//! Tests marked `#[ignore]` need root and the real kernel: `scripts/vm-test.sh` runs them inside a virtme-ng VM.

pub mod alert;
pub mod config;
pub mod dbus;
pub mod health;
pub mod hub_link;
pub mod sensor_link;
pub mod service;
pub mod store;
