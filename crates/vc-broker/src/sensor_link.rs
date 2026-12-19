//! The broker's end of the channel to the sensor (`docs/architecture.md`, "The sensor–broker channel"). The broker
//! connects; the sensor listens. A connection is used only if the process holding the socket is the sensor's user
//! (root), so a socket left by something else at that path is never believed. The sensor restarting, or not having
//! started yet, is normal: the link reconnects with a backoff and says so once, not on every attempt.
//!
//! The service is told when the connection ends. A sensor that has hung keeps its connection open, so one that has
//! not said its coverage for three of the pulses it promises (`vc_proto::PULSE`) is given up as lost.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::Duration;

use vc_log::log;
use vc_proto::{BrokerCommand, Channel, ChannelError, PROTOCOL_VERSION, PULSE, Peer, SensorMessage};

use crate::service::Input;

/// The user the sensor runs as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SensorUid(pub u32);

/// How long the sensor has to answer `Hello`.
const HANDSHAKE_WITHIN: Duration = Duration::from_secs(5);
/// How long a connected sensor may say nothing at all.
pub const PATIENCE: Duration = PULSE.saturating_mul(3);
const FIRST_RETRY: Duration = Duration::from_millis(500);
const LAST_RETRY: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum LinkError {
    Connect(io::Error),
    NotTheSensor(Peer),
    Closed,
    TimedOut,
    Version(u16),
    NotHello(Box<SensorMessage>),
    HelloTwice,
    /// Connected, and saying nothing, not even its coverage.
    Hung,
    Channel(ChannelError),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::Connect(e) => write!(f, "cannot connect: {e}"),
            LinkError::NotTheSensor(p) => {
                write!(f, "the socket is held by uid {} (pid {}), not the sensor", p.uid, p.pid)
            }
            LinkError::Closed => write!(f, "the sensor closed the connection"),
            LinkError::TimedOut => write!(f, "the sensor did not answer Hello"),
            LinkError::Version(v) => write!(f, "the sensor speaks protocol {v}, this broker {PROTOCOL_VERSION}"),
            LinkError::NotHello(m) => write!(f, "the sensor's first message was {m:?}, not Hello"),
            LinkError::Hung => write!(f, "the sensor has stopped saying anything"),
            LinkError::HelloTwice => write!(f, "the sensor said Hello again"),
            LinkError::Channel(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LinkError {}

/// Connects, checks who is listening, and completes the handshake.
pub fn connect(socket: &Path, sensor: SensorUid) -> Result<Channel, LinkError> {
    let channel = Channel::connect(socket).map_err(LinkError::Connect)?;
    let peer = channel.peer().map_err(LinkError::Connect)?;
    if peer.uid != sensor.0 {
        return Err(LinkError::NotTheSensor(peer));
    }
    channel
        .send(&BrokerCommand::Hello {
            version: PROTOCOL_VERSION,
        })
        .map_err(LinkError::Channel)?;
    channel
        .set_recv_timeout(Some(HANDSHAKE_WITHIN))
        .map_err(LinkError::Connect)?;
    match channel.recv::<SensorMessage>() {
        Ok(Some(SensorMessage::Hello { version })) if version == PROTOCOL_VERSION => {}
        Ok(Some(SensorMessage::Hello { version })) => return Err(LinkError::Version(version)),
        Ok(Some(other)) => return Err(LinkError::NotHello(Box::new(other))),
        Ok(None) => return Err(LinkError::Closed),
        Err(ChannelError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => return Err(LinkError::TimedOut),
        Err(e) => return Err(LinkError::Channel(e)),
    }
    channel.set_recv_timeout(None).map_err(LinkError::Connect)?;
    Ok(channel)
}

/// Passes on what the sensor sends until the connection ends, and says why it ended; `None` if the receiver of
/// `out` has gone, which means the broker is shutting down.
fn relay(channel: &Channel, patience: Duration, out: &Sender<Input>) -> Option<LinkError> {
    if let Err(e) = channel.set_recv_timeout(Some(patience)) {
        return Some(LinkError::Connect(e));
    }
    loop {
        let msg = match channel.recv::<SensorMessage>() {
            Ok(Some(SensorMessage::Hello { .. })) => return Some(LinkError::HelloTwice),
            Ok(Some(msg)) => msg,
            Ok(None) => return Some(LinkError::Closed),
            Err(ChannelError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => return Some(LinkError::Hung),
            Err(e) => return Some(LinkError::Channel(e)),
        };
        out.send(Input::Sensor(msg)).ok()?;
    }
}

/// Keeps a connection to the sensor for as long as `out` has a receiver, reconnecting whenever it is lost.
/// `patience` is how long a connected sensor may say nothing ([`PATIENCE`]).
pub fn run(socket: &Path, sensor: SensorUid, patience: Duration, out: &Sender<Input>) {
    let mut retry = FIRST_RETRY;
    let mut reported = false;
    loop {
        match connect(socket, sensor) {
            Ok(channel) => {
                log!(Info, "connected to the sensor at {}", socket.display());
                // The broker is to verify everything watched on every connect, since changes made while it was away
                // were not reported; there is no verification yet.
                log!(Notice, "verification on connect is not implemented yet");
                retry = FIRST_RETRY;
                reported = false;
                let Some(why) = relay(&channel, patience, out) else {
                    return;
                };
                log!(Warning, "lost the sensor: {why}");
                if out.send(Input::SensorLost).is_err() {
                    return;
                }
            }
            Err(e) => {
                if !reported {
                    let what = if matches!(e, LinkError::Connect(_)) {
                        "waiting for"
                    } else {
                        "refused"
                    };
                    log!(Warning, "{what} the sensor at {}: {e}; retrying", socket.display());
                    reported = true;
                }
                std::thread::sleep(retry);
                retry = (retry * 2).min(LAST_RETRY);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::thread;
    use vc_proto::{EventPath, FileChange, Listener, Object, RawPath};

    fn me() -> SensorUid {
        SensorUid(rustix::process::getuid().as_raw())
    }

    fn socket(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vc-broker-link-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("sensor.sock")
    }

    fn change(p: &str) -> SensorMessage {
        SensorMessage::Change(FileChange::Entry {
            change: vc_proto::EntryChange::Written,
            object: Object::File,
            path: EventPath::Resolved(RawPath::new(p.as_bytes().to_vec()).unwrap()),
        })
    }

    fn next(rx: &mpsc::Receiver<Input>) -> SensorMessage {
        match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            Input::Sensor(m) => m,
            other => panic!("not from the sensor: {other:?}"),
        }
    }

    /// The sensor's side of one connection: expects Hello, answers with `version`, then sends `then`.
    fn serve(listener: &Listener, version: u16, then: &[SensorMessage]) -> Channel {
        let ch = listener.accept().unwrap();
        assert_eq!(
            ch.recv::<BrokerCommand>().unwrap(),
            Some(BrokerCommand::Hello {
                version: PROTOCOL_VERSION
            })
        );
        ch.send(&SensorMessage::Hello { version }).unwrap();
        for m in then {
            ch.send(m).unwrap();
        }
        ch
    }

    #[test]
    fn a_connection_to_the_sensor_completes_the_handshake() {
        let path = socket("handshake");
        let listener = Listener::bind(&path, 0o600).unwrap();
        let sensor = thread::spawn(move || serve(&listener, PROTOCOL_VERSION, &[change("/etc/a")]));
        let ch = connect(&path, me()).unwrap();
        let _keep = sensor.join().unwrap();
        assert_eq!(ch.recv::<SensorMessage>().unwrap(), Some(change("/etc/a")));
    }

    #[test]
    fn a_socket_held_by_another_user_is_not_believed() {
        let path = socket("other-user");
        let _listener = Listener::bind(&path, 0o600).unwrap();
        let err = connect(&path, SensorUid(me().0 + 1)).unwrap_err();
        assert!(matches!(err, LinkError::NotTheSensor(p) if p.uid == me().0), "{err}");
    }

    #[test]
    fn a_sensor_speaking_another_version_is_refused() {
        let path = socket("version");
        let listener = Listener::bind(&path, 0o600).unwrap();
        let sensor = thread::spawn(move || serve(&listener, PROTOCOL_VERSION + 1, &[]));
        let err = connect(&path, me()).unwrap_err();
        let _keep = sensor.join().unwrap();
        assert!(
            matches!(err, LinkError::Version(v) if v == PROTOCOL_VERSION + 1),
            "{err}"
        );
    }

    #[test]
    fn the_link_waits_for_the_sensor_and_reconnects_when_it_restarts() {
        let path = socket("reconnect");
        let (tx, rx) = mpsc::channel();
        let link_path = path.clone();
        thread::spawn(move || run(&link_path, me(), PATIENCE, &tx));
        thread::sleep(Duration::from_millis(200)); // the link is retrying: nothing listens yet

        let listener = Listener::bind(&path, 0o600).unwrap();
        let first = serve(&listener, PROTOCOL_VERSION, &[change("/etc/one")]);
        assert_eq!(next(&rx), change("/etc/one"));
        drop(first);
        drop(listener); // the sensor stops ...
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            Input::SensorLost
        ));

        let listener = Listener::bind(&path, 0o600).unwrap(); // ... and starts again
        let _second = serve(&listener, PROTOCOL_VERSION, &[change("/etc/two")]);
        assert_eq!(next(&rx), change("/etc/two"));
    }

    #[test]
    fn a_sensor_that_hangs_is_given_up_as_lost() {
        let path = socket("hung");
        let listener = Listener::bind(&path, 0o600).unwrap();
        let (tx, rx) = mpsc::channel();
        let link_path = path.clone();
        thread::spawn(move || run(&link_path, me(), Duration::from_millis(200), &tx));
        let _open = serve(&listener, PROTOCOL_VERSION, &[change("/etc/one")]);
        assert_eq!(next(&rx), change("/etc/one"));
        // The connection stays open, and nothing more is said on it.
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            Input::SensorLost
        ));
    }
}
