//! Messages between the sensor and the broker, and the channel that carries them; the alert's closed sets and
//! the host's health; and the messages between the broker and the hub (`hub`).
//!
//! `docs/architecture.md`, "The sensor–broker channel" (decided 2026-12-07): a Unix `SOCK_SEQPACKET` socket, so the
//! kernel keeps each message's boundaries and root parses no framing; `postcard`-encoded versioned enums; paths as
//! bytes, checked when decoded, so an invalid path from the other side is refused at the boundary.

pub mod alert;
pub mod channel;
pub mod health;
pub mod hub;
pub mod message;
pub mod path;

pub use alert::{Category, Severity, Source};
pub use channel::{Channel, ChannelError, Listener, Peer};
pub use health::{Coverage, Gap, Health};
pub use message::{
    BrokerCommand, EntryChange, EventPath, FileChange, MAX_MESSAGE, Object, PROTOCOL_VERSION, PULSE, SensorMessage,
};
pub use path::{Component, PathError, RawPath};
