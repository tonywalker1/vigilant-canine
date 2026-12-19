//! Enrolment: a new host and the hub, which share only a short code a person carried from one to the other, end up
//! with the host holding the household CA's certificate and a certificate of its own (`docs/architecture.md`,
//! "Enrolment"; the PAKE decided 2026-12-15).
//!
//! It runs inside TLS. The host cannot check the hub's certificate yet, so TLS alone gives secrecy but not
//! authentication. SPAKE2 (RustCrypto `spake2`, the variant magic-wormhole uses) supplies that: both ends derive a key
//! from the code, and each proves it has the key with an HMAC over the TLS session's exporter secret. A machine in the
//! middle holds two TLS sessions with two exporters, so neither proof can pass through it. Someone without the code
//! gets one guess per run, learns nothing from a wrong one, and cannot test guesses offline.
//!
//! ```text
//!   host                                              hub
//!   Start { version, spake2 A }           ──▶          the code is spent from here, whatever follows
//!                                         ◀──          Answer { spake2 B, HMAC(K, "hub" ‖ exporter) }
//!   checks the hub's proof
//!   Request { HMAC(K, "host" ‖ exporter),
//!             name, public key }          ──▶          checks the host's proof, issues the certificate
//!                                         ◀──          Issued { CA, certificate, report port } or Refused
//! ```
//!
//! The hub's proof comes first, so a host that reached the wrong machine stops before it sends anything about itself.
//! The host's private key never leaves the host; the hub sees only the public key.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use spake2::{Ed25519Group, Identity, Password, Spake2};

use crate::code::Code;
use crate::frame::{FrameError, Framed};
use crate::pki::{Key, PublicKey};
use crate::policy;
use crate::timed::Timed;

/// Bumped whenever a message below changes shape.
pub const PROTOCOL_VERSION: u16 = 1;

/// The default port an enrolling hub listens on, only while a code is live (decided 2026-12-15). Unassigned by IANA.
pub const DEFAULT_PORT: u16 = 47461;

/// Long enough for a person to walk to the other machine and type two words.
pub const CODE_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// How long either side waits for the other's next message.
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a connection to an enrolling hub has to offer its PAKE message. They are taken one at a time, so this is
/// how long a stranger's holds up the host that has the code.
const START_WITHIN: Duration = Duration::from_secs(5);

const MAX_MESSAGE: usize = 16 * 1024;
const EXPORTER_LABEL: &[u8] = b"EXPORTER-vigilant-canine-enrol";
const ID_HOST: &[u8] = b"vigilant-canine host";
const ID_HUB: &[u8] = b"vigilant-canine hub";
const PROOF_HUB: &[u8] = b"vigilant-canine enrol: hub";
const PROOF_HOST: &[u8] = b"vigilant-canine enrol: host";

#[derive(Serialize, Deserialize, Debug)]
enum FromHost {
    Start {
        version: u16,
        pake: Vec<u8>,
    },
    Request {
        proof: [u8; 32],
        name: String,
        public_key: [u8; 32],
    },
}

#[derive(Serialize, Deserialize, Debug)]
enum FromHub {
    Answer {
        pake: Vec<u8>,
        proof: [u8; 32],
    },
    Issued {
        ca: Vec<u8>,
        certificate: Vec<u8>,
        report_port: u16,
    },
    Refused {
        reason: String,
    },
}

/// What the host asks for once both sides have proved the code.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    pub name: String,
    pub public_key: PublicKey,
}

/// What the hub gives a host it has enrolled.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Issued {
    pub ca: CertificateDer<'static>,
    pub certificate: CertificateDer<'static>,
    /// The port the hub takes reports on, at the address the host enrolled through.
    pub report_port: u16,
}

#[derive(Debug)]
pub enum EnrolError {
    /// The connection failed or timed out.
    Io(io::Error),
    Tls(rustls::Error),
    /// The other side sent something that is not a message of this protocol.
    Malformed(String),
    Version(u16),
    /// The proofs did not match: the code was wrong, or something sat between the two machines.
    Proof,
    /// The hub declined, after both sides proved the code.
    Refused(String),
    /// No host completed an enrolment before the code lapsed.
    Expired,
}

impl std::fmt::Display for EnrolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrolError::Io(e) => write!(f, "{e}"),
            EnrolError::Tls(e) => write!(f, "TLS: {e}"),
            EnrolError::Malformed(e) => write!(f, "not an enrolment message: {e}"),
            EnrolError::Version(v) => write!(f, "the other side speaks enrolment version {v}, not {PROTOCOL_VERSION}"),
            EnrolError::Proof => f.write_str(
                "the code did not match: it was mistyped, or another machine is between this one and the other",
            ),
            EnrolError::Refused(why) => write!(f, "the hub refused: {why}"),
            EnrolError::Expired => f.write_str("the code lapsed before any host used it"),
        }
    }
}

impl std::error::Error for EnrolError {}

impl From<io::Error> for EnrolError {
    fn from(e: io::Error) -> Self {
        EnrolError::Io(e)
    }
}

impl From<rustls::Error> for EnrolError {
    fn from(e: rustls::Error) -> Self {
        EnrolError::Tls(e)
    }
}

impl From<FrameError> for EnrolError {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::Io(e) => match e.into_inner() {
                // rustls reports its own errors through io::Error.
                Some(inner) => match inner.downcast::<rustls::Error>() {
                    Ok(tls) => EnrolError::Tls(*tls),
                    Err(other) => EnrolError::Io(io::Error::other(other)),
                },
                None => EnrolError::Io(io::Error::other("the connection failed")),
            },
            FrameError::Codec(e) => EnrolError::Malformed(e.to_string()),
        }
    }
}

/// A TLS session whose exporter can bind the PAKE to it.
pub trait Session: Read + Write {
    fn exporter(&self) -> Result<[u8; 32], rustls::Error>;
}

impl<S: Read + Write> Session for StreamOwned<ServerConnection, S> {
    fn exporter(&self) -> Result<[u8; 32], rustls::Error> {
        self.conn.export_keying_material([0u8; 32], EXPORTER_LABEL, None)
    }
}

impl<S: Read + Write> Session for StreamOwned<ClientConnection, S> {
    fn exporter(&self) -> Result<[u8; 32], rustls::Error> {
        self.conn.export_keying_material([0u8; 32], EXPORTER_LABEL, None)
    }
}

fn proof(key: &[u8], label: &[u8], exporter: &[u8; 32]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, &[label, exporter].concat());
    tag.as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

/// Compares in constant time, so a wrong proof reveals nothing by how quickly it is refused.
fn proved(key: &[u8], label: &[u8], exporter: &[u8; 32], claimed: &[u8; 32]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&key, &[label, exporter].concat(), claimed).is_ok()
}

fn password(code: &Code) -> Password {
    Password::new(code.as_str().as_bytes())
}

/// The host's side, over a session already connected to the hub.
pub fn host<S: Session>(session: S, code: &Code, name: &str, key: &Key) -> Result<Issued, EnrolError> {
    let mut link = Framed::new(session, MAX_MESSAGE);
    let (pake, start) =
        Spake2::<Ed25519Group>::start_a(&password(code), &Identity::new(ID_HOST), &Identity::new(ID_HUB));
    link.send(&FromHost::Start {
        version: PROTOCOL_VERSION,
        pake: start,
    })?;
    let (theirs, hub_proof) = match link.expect::<FromHub>()? {
        FromHub::Answer { pake, proof } => (pake, proof),
        FromHub::Refused { reason } => return Err(EnrolError::Refused(reason)),
        other => return Err(EnrolError::Malformed(format!("{other:?} where an answer belongs"))),
    };
    let shared = pake
        .finish(&theirs)
        .map_err(|e| EnrolError::Malformed(format!("{e:?}")))?;
    let exporter = link.get_ref().exporter()?;
    if !proved(&shared, PROOF_HUB, &exporter, &hub_proof) {
        return Err(EnrolError::Proof);
    }
    link.send(&FromHost::Request {
        proof: proof(&shared, PROOF_HOST, &exporter),
        name: name.to_owned(),
        public_key: key.public().0,
    })?;
    match link.expect::<FromHub>()? {
        FromHub::Issued {
            ca,
            certificate,
            report_port,
        } => Ok(Issued {
            ca: CertificateDer::from(ca),
            certificate: CertificateDer::from(certificate),
            report_port,
        }),
        FromHub::Refused { reason } => Err(EnrolError::Refused(reason)),
        other => Err(EnrolError::Malformed(format!("{other:?} where a certificate belongs"))),
    }
}

/// Waits for a host's first message. Until it arrives the code is unspent: a connection that fails or sends anything
/// else (a port scan, a failed handshake) has made no guess.
fn receive_start<S: Session>(link: &mut Framed<S>) -> Result<(u16, Vec<u8>), EnrolError> {
    match link.expect::<FromHost>()? {
        FromHost::Start { version, pake } => Ok((version, pake)),
        other => Err(EnrolError::Malformed(format!("{other:?} where a start belongs"))),
    }
}

/// The hub's side from a host's first message on. `issue` decides whether to enrol the host and makes its certificate.
fn hub_after_start<S: Session>(
    link: &mut Framed<S>,
    code: &Code,
    version: u16,
    theirs: &[u8],
    issue: impl FnOnce(&Request) -> Result<Issued, String>,
) -> Result<Request, EnrolError> {
    if version != PROTOCOL_VERSION {
        let _ = link.send(&FromHub::Refused {
            reason: format!("this hub speaks enrolment version {PROTOCOL_VERSION}"),
        });
        return Err(EnrolError::Version(version));
    }
    let (pake, answer) =
        Spake2::<Ed25519Group>::start_b(&password(code), &Identity::new(ID_HOST), &Identity::new(ID_HUB));
    let shared = pake
        .finish(theirs)
        .map_err(|e| EnrolError::Malformed(format!("{e:?}")))?;
    let exporter = link.get_ref().exporter()?;
    link.send(&FromHub::Answer {
        pake: answer,
        proof: proof(&shared, PROOF_HUB, &exporter),
    })?;
    let (host_proof, name, public_key) = match link.expect::<FromHost>()? {
        FromHost::Request {
            proof,
            name,
            public_key,
        } => (proof, name, public_key),
        other => return Err(EnrolError::Malformed(format!("{other:?} where a request belongs"))),
    };
    if !proved(&shared, PROOF_HOST, &exporter, &host_proof) {
        return Err(EnrolError::Proof);
    }
    let request = Request {
        name,
        public_key: PublicKey(public_key),
    };
    match issue(&request) {
        Ok(issued) => {
            link.send(&FromHub::Issued {
                ca: issued.ca.to_vec(),
                certificate: issued.certificate.to_vec(),
                report_port: issued.report_port,
            })?;
            Ok(request)
        }
        Err(reason) => {
            let _ = link.send(&FromHub::Refused { reason: reason.clone() });
            Err(EnrolError::Refused(reason))
        }
    }
}

/// Runs the hub's side of one enrolment on `listener` until a host makes its guess or `deadline` passes, one
/// connection at a time. A connection that never offers a PAKE message costs nothing; the first that does spends the
/// code, whatever its outcome, so an attacker gets one guess and a person who mistypes must ask for a new code.
pub fn serve(
    listener: &TcpListener,
    deadline: Instant,
    code: &Code,
    tls: Arc<ServerConfig>,
    issue: impl FnOnce(&Request) -> Result<Issued, String>,
    mut rejected: impl FnMut(&EnrolError),
) -> Result<Request, EnrolError> {
    listener.set_nonblocking(true)?;
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(EnrolError::Expired);
                }
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let mut link = match server_session(stream, tls.clone()) {
            Ok(session) => Framed::new(session, MAX_MESSAGE),
            Err(e) => {
                rejected(&e);
                continue;
            }
        };
        match receive_start(&mut link) {
            Ok((version, theirs)) => {
                link.get_mut().sock.extend_to(Instant::now() + STEP_TIMEOUT);
                return hub_after_start(&mut link, code, version, &theirs, issue);
            }
            Err(e) => rejected(&e),
        }
    }
}

fn server_session(
    stream: TcpStream,
    tls: Arc<ServerConfig>,
) -> Result<StreamOwned<ServerConnection, Timed>, EnrolError> {
    stream.set_nonblocking(false)?;
    let stream = Timed::until(stream, Instant::now() + START_WITHIN);
    Ok(StreamOwned::new(ServerConnection::new(tls)?, stream))
}

/// Connects to an enrolling hub at `address` and runs the host's side.
pub fn connect(address: impl ToSocketAddrs, code: &Code, name: &str, key: &Key) -> Result<Issued, EnrolError> {
    let addr = address
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the hub's address resolves to nothing"))?;
    let stream = TcpStream::connect_timeout(&addr, STEP_TIMEOUT)?;
    stream.set_read_timeout(Some(STEP_TIMEOUT))?;
    stream.set_write_timeout(Some(STEP_TIMEOUT))?;
    let conn = ClientConnection::new(policy::enrol_host_config()?, policy::hub_name())?;
    host(StreamOwned::new(conn, stream), code, name, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::Ca;

    /// A host that guesses a code and then ignores the hub's proof, sending its own proof anyway, as an attacker
    /// would. Returns what the hub answered.
    fn rogue_host(address: std::net::SocketAddr, guess: &Code) -> Result<FromHub, EnrolError> {
        let stream = TcpStream::connect(address)?;
        let conn = ClientConnection::new(policy::enrol_host_config()?, policy::hub_name())?;
        let mut link = Framed::new(StreamOwned::new(conn, stream), MAX_MESSAGE);
        let (pake, start) =
            Spake2::<Ed25519Group>::start_a(&password(guess), &Identity::new(ID_HOST), &Identity::new(ID_HUB));
        link.send(&FromHost::Start {
            version: PROTOCOL_VERSION,
            pake: start,
        })?;
        let FromHub::Answer { pake: theirs, .. } = link.expect::<FromHub>()? else {
            panic!("no answer")
        };
        let shared = pake.finish(&theirs).unwrap();
        let exporter = link.get_ref().exporter()?;
        link.send(&FromHost::Request {
            proof: proof(&shared, PROOF_HOST, &exporter),
            name: "rogue".into(),
            public_key: [7; 32],
        })?;
        Ok(link.expect::<FromHub>()?)
    }

    #[test]
    fn the_hub_refuses_a_host_whose_proof_is_from_the_wrong_code() {
        let ca = Ca::create().unwrap();
        let (cert, key) = ca.issue_hub().unwrap();
        let tls = policy::enrol_hub_config(cert, key.private_key_der()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let code = Code::parse("action zoo").unwrap();
        let hub = std::thread::spawn(move || {
            serve(
                &listener,
                Instant::now() + Duration::from_secs(30),
                &code,
                tls,
                |_| panic!("nothing may be issued"),
                |_| {},
            )
        });
        let answer = rogue_host(address, &Code::parse("action zone").unwrap());
        let outcome = hub.join().unwrap();
        assert!(matches!(outcome, Err(EnrolError::Proof)), "{outcome:?}");
        assert!(!matches!(answer, Ok(FromHub::Issued { .. })), "{answer:?}");
    }
}
