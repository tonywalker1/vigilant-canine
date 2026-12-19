//! The root sensor, `vigilant-canined`. It collects from the kernel and does nothing else; rules, storage and every
//! parser of attacker-influenced text live in the unprivileged broker (`docs/architecture.md`, "Components").
//!
//! Tests marked `#[ignore]` in this workspace need root and the real kernel: `scripts/vm-test.sh` runs them inside a
//! virtme-ng VM.

pub mod broker_link;
pub mod config;
pub mod cover;
pub mod dirs;
pub mod fanotify;
pub mod filter;
pub mod sensor;
pub mod watch;
