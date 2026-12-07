//! The sensor's end of the channel to the broker (`docs/architecture.md`, "The sensor–broker channel"). Only the
//! broker's user may connect, checked with `SO_PEERCRED` before a byte is read; then each side says `Hello` with its
//! protocol version, within a time limit, so a client that connects and says nothing cannot hold the sensor.

use std::fmt;
use std::io;
use std::time::Duration;

use vc_proto::{BrokerCommand, Channel, ChannelError, Listener, PROTOCOL_VERSION, Peer, SensorMessage};

/// The one user allowed to connect: the broker's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BrokerUid(pub u32);

#[derive(Debug)]
pub enum LinkError {
    Io(io::Error),
    /// Someone other than the broker's user connected; the connection was closed unread.
    Rejected(Peer),
    /// The broker's user connected but did not complete the handshake.
    Handshake(Handshake),
}

#[derive(Debug)]
pub enum Handshake {
    Closed,
    TimedOut,
    Version { theirs: u16, ours: u16 },
    NotHello(BrokerCommand),
    Channel(ChannelError),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for LinkError {}

impl From<io::Error> for LinkError {
    fn from(e: io::Error) -> Self {
        LinkError::Io(e)
    }
}

/// Accepts the next connection, and returns it only if it is the broker and the handshake completes.
pub fn accept_broker(listener: &Listener, broker: BrokerUid, handshake_within: Duration) -> Result<Channel, LinkError> {
    let channel = listener.accept()?;
    let peer = channel.peer()?;
    if peer.uid != broker.0 {
        return Err(LinkError::Rejected(peer));
    }
    channel.set_recv_timeout(Some(handshake_within))?;
    let hello = match channel.recv::<BrokerCommand>() {
        Ok(Some(cmd)) => cmd,
        Ok(None) => return Err(LinkError::Handshake(Handshake::Closed)),
        Err(ChannelError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {
            return Err(LinkError::Handshake(Handshake::TimedOut));
        }
        Err(e) => return Err(LinkError::Handshake(Handshake::Channel(e))),
    };
    match hello {
        BrokerCommand::Hello { version } if version == PROTOCOL_VERSION => {}
        BrokerCommand::Hello { version } => {
            return Err(LinkError::Handshake(Handshake::Version {
                theirs: version,
                ours: PROTOCOL_VERSION,
            }));
        }
        other => return Err(LinkError::Handshake(Handshake::NotHello(other))),
    }
    channel
        .send(&SensorMessage::Hello {
            version: PROTOCOL_VERSION,
        })
        .map_err(|e| LinkError::Handshake(Handshake::Channel(e)))?;
    channel.set_recv_timeout(None)?;
    Ok(channel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::thread;

    struct Socket {
        dir: PathBuf,
        listener: Listener,
    }

    impl Socket {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("vc-sensor-{test}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let listener = Listener::bind(&dir.join("sensor.sock"), 0o600).unwrap();
            Socket { dir, listener }
        }

        /// Connects from another thread, sends `first` if any, and returns what the sensor said back.
        fn client(&self, first: Option<BrokerCommand>) -> thread::JoinHandle<Option<SensorMessage>> {
            let path = self.listener.path().to_owned();
            thread::spawn(move || {
                let ch = Channel::connect(&path).unwrap();
                if let Some(cmd) = first {
                    ch.send(&cmd).unwrap();
                }
                ch.set_recv_timeout(Some(Duration::from_secs(2))).unwrap();
                ch.recv::<SensorMessage>().ok().flatten()
            })
        }
    }

    impl Drop for Socket {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn me() -> BrokerUid {
        BrokerUid(my_uid())
    }

    fn my_uid() -> u32 {
        // SAFETY: getuid has no preconditions and cannot fail.
        unsafe { libc::getuid() }
    }

    const QUICK: Duration = Duration::from_millis(300);

    #[test]
    fn the_broker_is_accepted_and_greeted() {
        let s = Socket::new("accept");
        let client = s.client(Some(BrokerCommand::Hello {
            version: PROTOCOL_VERSION,
        }));
        assert!(accept_broker(&s.listener, me(), QUICK).is_ok());
        assert_eq!(
            client.join().unwrap(),
            Some(SensorMessage::Hello {
                version: PROTOCOL_VERSION
            })
        );
    }

    #[test]
    fn anyone_else_is_closed_unread() {
        let s = Socket::new("reject");
        let client = s.client(Some(BrokerCommand::Hello {
            version: PROTOCOL_VERSION,
        }));
        let someone_else = BrokerUid(my_uid() + 1);
        assert!(
            matches!(accept_broker(&s.listener, someone_else, QUICK), Err(LinkError::Rejected(p)) if p.uid == my_uid())
        );
        assert_eq!(client.join().unwrap(), None, "the client sees only the close");
    }

    #[test]
    fn a_version_mismatch_ends_the_handshake() {
        let s = Socket::new("version");
        let _client = s.client(Some(BrokerCommand::Hello {
            version: PROTOCOL_VERSION + 1,
        }));
        assert!(matches!(
            accept_broker(&s.listener, me(), QUICK),
            Err(LinkError::Handshake(Handshake::Version { theirs, ours })) if theirs == PROTOCOL_VERSION + 1 && ours == PROTOCOL_VERSION
        ));
    }

    #[test]
    fn a_command_before_hello_ends_the_handshake() {
        let s = Socket::new("not-hello");
        let _client = s.client(Some(BrokerCommand::Rescan));
        assert!(matches!(
            accept_broker(&s.listener, me(), QUICK),
            Err(LinkError::Handshake(Handshake::NotHello(BrokerCommand::Rescan)))
        ));
    }

    #[test]
    fn a_silent_client_times_out() {
        let s = Socket::new("silent");
        let _client = s.client(None);
        let started = std::time::Instant::now();
        assert!(matches!(
            accept_broker(&s.listener, me(), QUICK),
            Err(LinkError::Handshake(Handshake::TimedOut))
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
