//! The report listener: mutual TLS on the hub's port, one thread per connection (decided 2026-12-15).
//!
//! The TLS handshake admits only a certificate from the household CA. The store then decides whether that certificate
//! still belongs to an enrolled host, by its fingerprint, so a removed host is refused at its next connection, and
//! whatever it sends on one still open is not kept. Nothing from a host is parsed before both checks pass, beyond the
//! handshake itself, which rustls parses.
//!
//! Connections that have not proved themselves are limited in number and in time, apart from those of enrolled hosts
//! (`door`), so that nothing on the LAN can keep a host from reporting.
//!
//! The connection carries only what `vc_proto::hub` defines. The hub answers each alert once it is committed and sends
//! nothing that could change what a host does.

use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection, StreamOwned};
use vc_link::frame::{FrameError, Framed};
use vc_link::pki::fingerprint;
use vc_link::timed::Timed;
use vc_log::log;
use vc_proto::hub::{HostMessage, HubMessage, MAX_MESSAGE, OLDEST_VERSION, PROTOCOL_VERSION, agree};

use crate::door::{Door, Pass};
use crate::service::{Input, Peer};
use crate::store::Recorded;

/// A broker sends at least a heartbeat this often (`vc_proto::hub`), so a connection quiet for longer is dead.
pub const IDLE: Duration = Duration::from_secs(15 * 60);

/// How long a connection has, in all, to finish its handshake and say hello.
pub const HELLO: Duration = Duration::from_secs(10);

/// The pause after a connection could not be accepted.
const ACCEPT_AGAIN: Duration = Duration::from_millis(200);

/// Accepts connections for ever, each on a thread of its own.
pub fn serve(listener: TcpListener, tls: Arc<ServerConfig>, input: Sender<Input>) -> ! {
    let door = Door::default();
    loop {
        let entered = listener
            .accept()
            .and_then(|(s, from)| Ok((door.enter(&s, from.ip())?, s, from)));
        let (pass, stream, from) = match entered {
            Ok(e) => e,
            // The other end gave up first. No reason to pause, and a pause would be one that anyone could cause.
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionAborted | ErrorKind::Interrupted) => continue,
            Err(e) => {
                log!(Warning, "accepting a connection: {e}");
                // Out of descriptors, say: the next attempt would fail at once too.
                std::thread::sleep(ACCEPT_AGAIN);
                continue;
            }
        };
        let (tls, input) = (tls.clone(), input.clone());
        let spawned = std::thread::Builder::new().name("host".into()).spawn(move || {
            if let Err(e) = connection(stream, &pass, tls, &input) {
                log!(Info, "connection from {from}: {e}");
            }
        });
        if let Err(e) = spawned {
            log!(Error, "starting a connection's thread: {e}");
        }
    }
}

#[derive(Debug)]
enum Ended {
    Frame(FrameError),
    Refused(String),
    StoreFailed,
}

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ended::Frame(e) => write!(f, "{e}"),
            Ended::Refused(why) => f.write_str(why),
            Ended::StoreFailed => f.write_str("the store could not answer"),
        }
    }
}

impl From<FrameError> for Ended {
    fn from(e: FrameError) -> Self {
        Ended::Frame(e)
    }
}

/// Asks the store thread and waits for its answer.
fn ask<T>(
    input: &Sender<Input>,
    make: impl FnOnce(mpsc::Sender<Result<T, crate::service::Failed>>) -> Input,
) -> Result<T, Ended> {
    let (reply, answer) = mpsc::channel();
    input.send(make(reply)).map_err(|_| Ended::StoreFailed)?;
    answer
        .recv()
        .map_err(|_| Ended::StoreFailed)?
        .map_err(|_| Ended::StoreFailed)
}

fn connection(stream: TcpStream, pass: &Pass, tls: Arc<ServerConfig>, input: &Sender<Input>) -> Result<(), Ended> {
    let stream = Timed::until(stream, Instant::now() + HELLO);
    let conn = ServerConnection::new(tls).map_err(|e| Ended::Refused(e.to_string()))?;
    let mut link = Framed::new(StreamOwned::new(conn, stream), MAX_MESSAGE);

    // The handshake completes on the first read; until the host is known, it gets nothing but that.
    let hello: HostMessage = link.expect()?;
    let certificate = link
        .get_ref()
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(fingerprint)
        .ok_or_else(|| Ended::Refused("no client certificate".into()))?;
    let Some(peer) = ask(input, |reply| Input::Identify { certificate, reply })? else {
        return Err(Ended::Refused(
            "a certificate the store does not know, or a removed host's".into(),
        ));
    };
    let HostMessage::Hello { oldest, newest } = hello else {
        return Err(Ended::Refused(format!("{} began with {hello:?}", peer.name)));
    };
    let Some(version) = agree((OLDEST_VERSION, PROTOCOL_VERSION), (oldest, newest)) else {
        link.send(&HubMessage::Incompatible {
            oldest: OLDEST_VERSION,
            newest: PROTOCOL_VERSION,
        })?;
        // Not only in the log of a refused stranger: one of the household's hosts cannot report.
        log!(
            Warning,
            "{} speaks versions {oldest} to {newest}, and this hub {OLDEST_VERSION} to {PROTOCOL_VERSION}: the older \
             of the two needs an upgrade before it can report",
            peer.name
        );
        return Err(Ended::Refused(format!("{} speaks no version this hub does", peer.name)));
    };
    if !pass.admit(peer.id) {
        return Err(Ended::Refused("closed to make room".into()));
    }
    link.send(&HubMessage::Hello { version })?;
    link.get_mut().sock.allow_each(IDLE);
    log!(Info, "{} connected", peer.name);
    input
        .send(Input::HeardFrom {
            host: peer.id,
            health: None,
        })
        .map_err(|_| Ended::StoreFailed)?;
    let ended = converse(&mut link, &peer, input);
    log!(
        Info,
        "{} disconnected: {}",
        peer.name,
        ended.as_ref().err().map_or("closed".to_owned(), |e| e.to_string())
    );
    ended
}

fn converse<S: std::io::Read + std::io::Write>(
    link: &mut Framed<S>,
    peer: &Peer,
    input: &Sender<Input>,
) -> Result<(), Ended> {
    while let Some(msg) = link.recv::<HostMessage>()? {
        match msg {
            HostMessage::Alert(alert) => {
                let id = alert.id;
                match ask(input, |reply| Input::Forwarded {
                    host: peer.id,
                    alert: Box::new(alert),
                    reply,
                })? {
                    Recorded::New(_) | Recorded::Duplicate => link.send(&HubMessage::Stored { id })?,
                    Recorded::Forged => {
                        return Err(Ended::Refused(format!("{} sent an alert in the hub's name", peer.name)));
                    }
                    Recorded::HostRemoved => return Err(Ended::Refused(format!("{} has been removed", peer.name))),
                }
            }
            HostMessage::Heartbeat { health } => input
                .send(Input::HeardFrom { host: peer.id, health })
                .map_err(|_| Ended::StoreFailed)?,
            HostMessage::Hello { .. } => return Err(Ended::Refused(format!("{} said hello twice", peer.name))),
        }
    }
    Ok(())
}
