//! Messages between the sensor and the broker, and the channel that carries them.
//!
//! `docs/architecture.md`, "The sensor–broker channel" (decided 2026-12-07): a Unix `SOCK_SEQPACKET` socket, so the
//! kernel keeps each message's boundaries and root parses no framing; `postcard`-encoded versioned enums; paths as
//! bytes, checked when decoded, so an invalid path from the other side is refused at the boundary.

pub mod channel;
pub mod message;
pub mod path;

pub use channel::{Channel, ChannelError, Listener, Peer};
pub use message::{
    BrokerCommand, EntryChange, EventPath, FileChange, MAX_MESSAGE, Object, PROTOCOL_VERSION, SensorMessage,
};
pub use path::{Component, PathError, RawPath};
