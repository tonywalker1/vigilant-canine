//! What the sensor and the broker say to each other. Each side's first message is `Hello` with its protocol version;
//! a mismatch ends the connection. The broker's side is deliberately tiny, because it is the one thing root parses
//! from a less trusted process.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

use crate::health::Coverage;
use crate::path::{Component, RawPath};

/// Bumped whenever either enum below changes shape; postcard is not self-describing, so both ends must agree.
/// Both are in one package, so unlike the hub link (`hub`) this one speaks exactly one version.
pub const PROTOCOL_VERSION: u16 = 2;

/// The sensor says its `Coverage` at least this often, changed or not, so that a sensor that has hung is told from one
/// with nothing to report.
pub const PULSE: Duration = Duration::from_secs(60);

/// The largest encoded message either side sends or accepts. A change with two paths of `PATH_MAX` fits.
pub const MAX_MESSAGE: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Object {
    File,
    Directory,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum EntryChange {
    Created,
    Modified,
    /// A file opened for writing was closed: the point at which its content is worth checking.
    Written,
    AttributesChanged,
    Deleted,
}

/// Where a change happened. A change inside a directory that was removed before the sensor could resolve it carries
/// only the entry's name.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum EventPath {
    Resolved(RawPath),
    Unresolved { name: Component },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum FileChange {
    Entry {
        change: EntryChange,
        object: Object,
        path: EventPath,
    },
    Renamed {
        object: Object,
        from: EventPath,
        to: EventPath,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SensorMessage {
    Hello {
        version: u16,
    },
    Change(FileChange),
    /// The kernel lost events: everything watched must be re-verified.
    Overflow,
    /// What is watched and what is not: right after `Hello`, whenever it changes, and every [`PULSE`].
    Coverage(Coverage),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum BrokerCommand {
    Hello {
        version: u16,
    },
    /// Verify everything watched now, as after an overflow.
    Rescan,
    /// Re-read the configuration.
    Reload,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CodecError {
    TooLarge(usize),
    /// The bytes do not decode as the expected message, or a value in them breaks its type's invariant.
    Malformed(String),
    /// A message decoded with bytes left over: the two ends disagree about its shape.
    TrailingBytes(usize),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for CodecError {}

pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, CodecError> {
    encode_bounded(msg, MAX_MESSAGE)
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    decode_bounded(bytes, MAX_MESSAGE)
}

/// `encode` for a link whose messages may be up to `max` bytes.
pub fn encode_bounded<T: Serialize>(msg: &T, max: usize) -> Result<Vec<u8>, CodecError> {
    let bytes = postcard::to_allocvec(msg).map_err(|e| CodecError::Malformed(e.to_string()))?;
    if bytes.len() > max {
        return Err(CodecError::TooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// `decode` for a link whose messages may be up to `max` bytes.
pub fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, CodecError> {
    if bytes.len() > max {
        return Err(CodecError::TooLarge(bytes.len()));
    }
    let (msg, rest) = postcard::take_from_bytes(bytes).map_err(|e| CodecError::Malformed(e.to_string()))?;
    if !rest.is_empty() {
        return Err(CodecError::TrailingBytes(rest.len()));
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change() -> SensorMessage {
        SensorMessage::Change(FileChange::Renamed {
            object: Object::File,
            from: EventPath::Resolved(RawPath::new(b"/etc/a".to_vec()).unwrap()),
            to: EventPath::Unresolved {
                name: Component::new(b"b".to_vec()).unwrap(),
            },
        })
    }

    #[test]
    fn messages_round_trip() {
        for msg in [
            SensorMessage::Hello {
                version: PROTOCOL_VERSION,
            },
            change(),
            SensorMessage::Overflow,
            SensorMessage::Coverage(Coverage::new(3, Vec::new())),
        ] {
            assert_eq!(decode::<SensorMessage>(&encode(&msg).unwrap()).unwrap(), msg);
        }
        for cmd in [
            BrokerCommand::Hello { version: 1 },
            BrokerCommand::Rescan,
            BrokerCommand::Reload,
        ] {
            assert_eq!(decode::<BrokerCommand>(&encode(&cmd).unwrap()).unwrap(), cmd);
        }
    }

    /// The same shape as `SensorMessage`'s first variants, with the path left unchecked, to put bytes on the wire that
    /// the real type would never produce.
    #[derive(Serialize)]
    enum Forged {
        #[allow(dead_code)]
        Hello {
            version: u16,
        },
        Change(ForgedChange),
    }
    #[derive(Serialize)]
    enum ForgedChange {
        Entry {
            change: EntryChange,
            object: Object,
            path: ForgedPath,
        },
    }
    #[derive(Serialize)]
    enum ForgedPath {
        Resolved(Vec<u8>),
    }

    #[test]
    fn an_invalid_path_is_refused_when_decoded() {
        for bad in [b"relative".to_vec(), b"/with\0nul".to_vec(), Vec::new()] {
            let forged = Forged::Change(ForgedChange::Entry {
                change: EntryChange::Created,
                object: Object::File,
                path: ForgedPath::Resolved(bad.clone()),
            });
            let bytes = postcard::to_allocvec(&forged).unwrap();
            let got = decode::<SensorMessage>(&bytes);
            assert!(
                matches!(got, Err(CodecError::Malformed(_))),
                "{bad:?} decoded as {got:?}"
            );
        }
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut bytes = encode(&BrokerCommand::Rescan).unwrap();
        bytes.push(0);
        assert_eq!(decode::<BrokerCommand>(&bytes), Err(CodecError::TrailingBytes(1)));
    }

    #[test]
    fn an_unknown_command_is_refused() {
        assert!(matches!(decode::<BrokerCommand>(&[9]), Err(CodecError::Malformed(_))));
    }

    #[test]
    fn oversized_messages_are_refused_both_ways() {
        let big = vec![0u8; MAX_MESSAGE + 1];
        assert_eq!(
            decode::<BrokerCommand>(&big),
            Err(CodecError::TooLarge(MAX_MESSAGE + 1))
        );
        let msg = SensorMessage::Change(FileChange::Entry {
            change: EntryChange::Created,
            object: Object::File,
            path: EventPath::Unresolved {
                name: Component::new(vec![b'x'; MAX_MESSAGE]).unwrap(),
            },
        });
        assert!(matches!(encode(&msg), Err(CodecError::TooLarge(_))));
    }
}
