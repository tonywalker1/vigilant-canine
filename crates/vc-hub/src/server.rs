//! The report listener: mutual TLS on the hub's port, one thread per connection (decided 2026-12-15).
//!
//! The TLS handshake admits only a certificate from the household CA. The store then decides whether that certificate
//! still belongs to an enrolled host, by its fingerprint, so a removed host is refused at its next connection, and
//! whatever it sends on one still open is not kept. Nothing from a host is parsed before both checks pass, beyond the
//! handshake itself, which rustls parses.
//!
//! The connection carries only what `vc_proto::hub` defines. The hub answers each alert once it is committed and sends
//! nothing that could change what a host does.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection, StreamOwned};
use vc_link::frame::{FrameError, Framed};
use vc_link::pki::fingerprint;
use vc_log::log;
use vc_proto::hub::{HostMessage, HubMessage, MAX_MESSAGE, PROTOCOL_VERSION};

use crate::service::{Input, Peer};
use crate::store::Recorded;

/// A household has a handful of hosts; anything past this is not one of them reconnecting.
pub const MAX_CONNECTIONS: usize = 64;

/// A broker sends at least a heartbeat this often (`vc_proto::hub`), so a connection quiet for longer is dead.
pub const IDLE: Duration = Duration::from_secs(15 * 60);

/// How long a host has to finish its handshake and say hello.
const HELLO: Duration = Duration::from_secs(30);

/// Accepts connections for ever, each on a thread of its own.
pub fn serve(listener: TcpListener, tls: Arc<ServerConfig>, input: Sender<Input>) -> std::io::Result<()> {
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                log!(Warning, "accepting a connection: {e}");
                continue;
            }
        };
        if open.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
            log!(Warning, "refused a connection: {MAX_CONNECTIONS} already open");
            continue;
        }
        open.fetch_add(1, Ordering::Relaxed);
        let (tls, input, open) = (tls.clone(), input.clone(), open.clone());
        let spawned = std::thread::Builder::new().name("host".into()).spawn(move || {
            let peer = stream.peer_addr().ok();
            if let Err(e) = connection(stream, tls, &input) {
                log!(Info, "connection from {}: {e}", show(peer));
            }
            open.fetch_sub(1, Ordering::Relaxed);
        });
        if let Err(e) = spawned {
            log!(Error, "starting a connection's thread: {e}");
        }
    }
    Ok(())
}

fn show(addr: Option<SocketAddr>) -> String {
    addr.map_or_else(|| "an unknown address".into(), |a| a.to_string())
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

fn connection(stream: TcpStream, tls: Arc<ServerConfig>, input: &Sender<Input>) -> Result<(), Ended> {
    stream.set_read_timeout(Some(HELLO)).map_err(FrameError::Io)?;
    stream.set_write_timeout(Some(HELLO)).map_err(FrameError::Io)?;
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
    match hello {
        HostMessage::Hello { version } if version == PROTOCOL_VERSION => {}
        HostMessage::Hello { version } => {
            return Err(Ended::Refused(format!("{} speaks hub protocol {version}", peer.name)));
        }
        other => return Err(Ended::Refused(format!("{} began with {other:?}", peer.name))),
    }
    link.send(&HubMessage::Hello {
        version: PROTOCOL_VERSION,
    })?;
    link.get_ref()
        .sock
        .set_read_timeout(Some(IDLE))
        .map_err(FrameError::Io)?;
    log!(Info, "{} connected", peer.name);
    input
        .send(Input::HeardFrom { host: peer.id })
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
                    Recorded::HostRemoved => return Err(Ended::Refused(format!("{} has been removed", peer.name))),
                }
            }
            HostMessage::Heartbeat => input
                .send(Input::HeardFrom { host: peer.id })
                .map_err(|_| Ended::StoreFailed)?,
            HostMessage::Hello { .. } => return Err(Ended::Refused(format!("{} said hello twice", peer.name))),
        }
    }
    Ok(())
}
