//! The broker's end of the hub link (`docs/architecture.md`, "The report link"): enrolment, the file that keeps what
//! enrolment gave, and the thread that forwards alerts.
//!
//! The thread asks the store thread for the oldest alerts the hub has not stored, sends them one at a time, and has
//! each marked only once the hub answers `Stored` for it. A link that fails mid-alert therefore sends that alert
//! again on the next connection, and the hub, which knows alerts by their `uid`, stores it once. With nothing to send
//! it says `Heartbeat` every few minutes, which is what keeps the hub from reporting the host as silent. A heartbeat
//! says too whether this host is being watched, since the broker goes on whether or not its sensor does; a change in
//! that is said at once.
//!
//! A broker not yet enrolled looks for the file once a minute, so enrolling needs no restart.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use vc_link::code::Code;
use vc_link::enrol::{self as link_enrol, EnrolError};
use vc_link::frame::{FrameError, Framed};
use vc_link::pki::Key;
use vc_link::policy;
use vc_log::log;
use vc_proto::Health;
use vc_proto::hub::{self, ForwardedAlert, HostMessage, HubMessage, MAX_MESSAGE};
use vc_proto::message::{decode_bounded, encode_bounded};
use vc_proto::path::RawPath;

use crate::service::{Input, Query, Reply};
use crate::store::StoredAlert;

/// The file in the broker's state directory that holds what enrolment gave.
pub const FILE: &str = "hub";
const MAGIC: &[u8] = b"VC-HUB-1\n";
const MAX_FILE: usize = 64 * 1024;
/// How many alerts to take from the store at a time.
const BATCH: u32 = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the hub has to answer.
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// What enrolment gave this host: where its hub is, the household CA, and the host's own certificate and key.
pub struct Enrolment {
    /// The hub's name or address as it was given to `enrol`, looked up again at every connection.
    pub hub: String,
    pub report_port: u16,
    pub ca: CertificateDer<'static>,
    pub certificate: CertificateDer<'static>,
    pub key: Key,
}

impl std::fmt::Debug for Enrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Enrolment({}:{})", self.hub, self.report_port)
    }
}

#[derive(Serialize, Deserialize)]
struct Saved {
    hub: String,
    report_port: u16,
    ca: Vec<u8>,
    certificate: Vec<u8>,
    key: Vec<u8>,
}

impl Enrolment {
    fn encode(&self) -> Vec<u8> {
        let saved = Saved {
            hub: self.hub.clone(),
            report_port: self.report_port,
            ca: self.ca.to_vec(),
            certificate: self.certificate.to_vec(),
            key: self.key.pkcs8(),
        };
        let body = encode_bounded(&saved, MAX_FILE).expect("an enrolment is far smaller than its bound");
        [MAGIC, &body].concat()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let saved: Saved = decode_bounded(bytes.strip_prefix(MAGIC)?, MAX_FILE).ok()?;
        Some(Enrolment {
            hub: saved.hub,
            report_port: saved.report_port,
            ca: CertificateDer::from(saved.ca),
            certificate: CertificateDer::from(saved.certificate),
            key: Key::from_pkcs8(&saved.key).ok()?,
        })
    }
}

/// Keeps `enrolment` in `dir`, readable only by the broker's user. Without `replace`, an existing enrolment is
/// refused with `AlreadyExists`; with it, the new one takes its place in one step.
pub fn save(dir: &Path, enrolment: &Enrolment, replace: bool) -> io::Result<()> {
    let staged = dir.join(format!(".{FILE}.{}", std::process::id()));
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)?;
        f.write_all(&enrolment.encode())?;
        f.sync_all()?;
        let target = dir.join(FILE);
        match replace {
            true => fs::rename(&staged, target),
            false => fs::hard_link(&staged, target),
        }
    })();
    let _ = fs::remove_file(&staged);
    written?;
    File::open(dir)?.sync_all()
}

/// The enrolment kept in `dir`, or `None` if this host is not enrolled. A file its group or others can reach is
/// refused: it holds the host's key.
pub fn load(dir: &Path) -> io::Result<Option<Enrolment>> {
    let path = dir.join(FILE);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mode = fs::metadata(&path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is mode {:o}; it holds this host's key and must be 0600",
                path.display(),
                mode & 0o777
            ),
        ));
    }
    Enrolment::decode(&bytes).map(Some).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not an enrolment file", path.display()),
        )
    })
}

/// Splits what was typed for the hub into a host and a port: `name`, `name:port`, an address, `[v6]:port`.
pub fn hub_address(typed: &str) -> Option<(String, u16)> {
    if let Ok(addr) = typed.parse::<std::net::SocketAddr>() {
        return Some((addr.ip().to_string(), addr.port()));
    }
    if typed.parse::<std::net::IpAddr>().is_ok() {
        return Some((typed.to_owned(), link_enrol::DEFAULT_PORT));
    }
    let (host, port) = match typed.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (typed, link_enrol::DEFAULT_PORT),
    };
    (!host.is_empty() && !host.contains(':')).then(|| (host.to_owned(), port))
}

#[derive(Debug)]
pub enum EnrolFailed {
    Address(String),
    Name(String),
    Code(String),
    Already(std::path::PathBuf),
    Link(EnrolError),
    Save(io::Error),
}

impl std::fmt::Display for EnrolFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrolFailed::Address(a) => write!(
                f,
                "{a:?} is not a hub address: give a name or address, and a port if not 47461"
            ),
            EnrolFailed::Name(n) => {
                write!(
                    f,
                    "{n:?} cannot name a host: one lower-case label of letters, digits and hyphens; give --name"
                )
            }
            EnrolFailed::Code(e) => write!(f, "the code: {e}"),
            EnrolFailed::Already(p) => {
                write!(
                    f,
                    "this host is already enrolled ({}); give --replace to enrol it again",
                    p.display()
                )
            }
            EnrolFailed::Link(e) => write!(f, "{e}"),
            EnrolFailed::Save(e) => write!(f, "keeping the enrolment: {e}"),
        }
    }
}

impl std::error::Error for EnrolFailed {}

/// Enrols this host as `name` with the hub at `hub`, using the code shown there, and keeps the result in `dir`.
/// Returns the enrolment kept.
pub fn enrol(dir: &Path, hub: &str, code: &str, name: &str, replace: bool) -> Result<Enrolment, EnrolFailed> {
    let (host, port) = hub_address(hub).ok_or_else(|| EnrolFailed::Address(hub.to_owned()))?;
    if !vc_link::pki::valid_host_name(name) {
        return Err(EnrolFailed::Name(name.to_owned()));
    }
    let code = Code::parse(code).map_err(|e| EnrolFailed::Code(e.to_string()))?;
    // Checked before the code is spent: a code is good for one attempt only.
    if !dir.is_dir() {
        return Err(EnrolFailed::Save(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} does not exist; has the broker run on this host yet?", dir.display()),
        )));
    }
    if !replace && dir.join(FILE).exists() {
        return Err(EnrolFailed::Already(dir.join(FILE)));
    }
    let key = Key::generate().map_err(|e| EnrolFailed::Link(EnrolError::Malformed(e.to_string())))?;
    let issued = link_enrol::connect((host.as_str(), port), &code, name, &key).map_err(EnrolFailed::Link)?;
    let enrolment = Enrolment {
        hub: host,
        report_port: issued.report_port,
        ca: issued.ca,
        certificate: issued.certificate,
        key,
    };
    save(dir, &enrolment, replace).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => EnrolFailed::Already(dir.join(FILE)),
        _ => EnrolFailed::Save(e),
    })?;
    Ok(enrolment)
}

/// How often the thread does what it does; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// The longest the link stays quiet: below the hub's idle limit, and far below any silence allowance.
    pub heartbeat: Duration,
    /// How often a broker that is not enrolled looks again.
    pub not_enrolled: Duration,
    /// The wait after a failed connection, doubled at each failure up to the longest.
    pub first_retry: Duration,
    pub longest_retry: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            heartbeat: Duration::from_secs(5 * 60),
            not_enrolled: Duration::from_secs(60),
            first_retry: Duration::from_secs(5),
            longest_retry: Duration::from_secs(5 * 60),
        }
    }
}

enum Ended {
    /// The broker is stopping: the store thread or the wake channel has gone.
    Stopping,
    Failed(String),
}

impl From<FrameError> for Ended {
    fn from(e: FrameError) -> Self {
        Ended::Failed(e.to_string())
    }
}

impl From<io::Error> for Ended {
    fn from(e: io::Error) -> Self {
        Ended::Failed(e.to_string())
    }
}

/// Runs the hub link until the broker stops. `wake` is sent to when an alert is stored; `input` is the store
/// thread's channel.
pub fn run(dir: &Path, input: &Sender<Input>, wake: &Receiver<()>, timing: Timing) {
    let mut retry = timing.first_retry;
    let mut said_not_enrolled = false;
    loop {
        let enrolment = match load(dir) {
            Ok(Some(e)) => e,
            Ok(None) => {
                if !std::mem::replace(&mut said_not_enrolled, true) {
                    log!(Info, "not enrolled with a hub; alerts stay on this host until it is");
                }
                match pause(wake, timing.not_enrolled) {
                    true => continue,
                    false => return,
                }
            }
            Err(e) => {
                log!(Error, "the hub link: {e}");
                match pause(wake, timing.not_enrolled) {
                    true => continue,
                    false => return,
                }
            }
        };
        let mut reached = false;
        match session(&enrolment, input, wake, timing, &mut reached) {
            Ended::Stopping => return,
            Ended::Failed(why) => log!(Warning, "the hub at {}: {why}", enrolment.hub),
        }
        retry = match reached {
            true => timing.first_retry,
            false => (retry * 2).min(timing.longest_retry),
        };
        if !pause(wake, retry) {
            return;
        }
    }
}

/// Waits for `d`, ignoring wakes; false if the broker is stopping.
fn pause(wake: &Receiver<()>, d: Duration) -> bool {
    let until = Instant::now() + d;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        if let Err(RecvTimeoutError::Disconnected) = wake.recv_timeout(left) {
            return false;
        }
    }
}

fn connect(enrolment: &Enrolment) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    for addr in (enrolment.hub.as_str(), enrolment.report_port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn session(
    enrolment: &Enrolment,
    input: &Sender<Input>,
    wake: &Receiver<()>,
    timing: Timing,
    reached: &mut bool,
) -> Ended {
    let tls = match policy::host_config(
        &enrolment.ca,
        enrolment.certificate.clone(),
        enrolment.key.private_key_der(),
    ) {
        Ok(t) => t,
        Err(e) => return Ended::Failed(format!("TLS: {e}")),
    };
    let result = (|| -> Result<(), Ended> {
        let stream = connect(enrolment)?;
        stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
        stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
        let conn = ClientConnection::new(tls, policy::hub_name()).map_err(|e| Ended::Failed(e.to_string()))?;
        let mut link = Framed::new(StreamOwned::new(conn, stream), MAX_MESSAGE);
        link.send(&hub::hello())?;
        match link.expect::<HubMessage>()? {
            HubMessage::Hello { version } if (hub::OLDEST_VERSION..=hub::PROTOCOL_VERSION).contains(&version) => {}
            HubMessage::Incompatible { oldest, newest } => {
                return Err(Ended::Failed(format!(
                    "it speaks versions {oldest} to {newest} and this host {} to {}; the older of the two needs an \
                     upgrade, and alerts wait here until then",
                    hub::OLDEST_VERSION,
                    hub::PROTOCOL_VERSION
                )));
            }
            other => return Err(Ended::Failed(format!("answered hello with {other:?}"))),
        }
        *reached = true;
        log!(Info, "reporting to the hub at {}", enrolment.hub);
        let mut told = None;
        loop {
            forward_all(&mut link, input)?;
            let health = settled(input)?;
            if health.is_some() && health != told {
                link.send(&HostMessage::Heartbeat { health })?;
                told = health;
            }
            match wake.recv_timeout(timing.heartbeat) {
                Ok(()) => {}
                Err(RecvTimeoutError::Timeout) => link.send(&HostMessage::Heartbeat { health })?,
                Err(RecvTimeoutError::Disconnected) => return Err(Ended::Stopping),
            }
        }
    })();
    match result {
        Ok(()) => Ended::Stopping,
        Err(e) => e,
    }
}

/// Puts a query to the store thread and waits for the answer.
fn ask<T>(input: &Sender<Input>, query: impl FnOnce(Reply<T>) -> Query) -> Result<T, Ended> {
    let (reply, answer) = mpsc::channel();
    input.send(Input::Query(query(reply))).map_err(|_| Ended::Stopping)?;
    answer
        .recv()
        .map_err(|_| Ended::Stopping)?
        .map_err(|_| Ended::Failed("the store could not answer".into()))
}

fn settled(input: &Sender<Input>) -> Result<Option<Health>, Ended> {
    ask(input, |reply| Query::Settled { reply })
}

/// Sends every alert the hub has not stored, oldest first, and has each marked as the hub stores it.
fn forward_all<S: io::Read + io::Write>(link: &mut Framed<S>, input: &Sender<Input>) -> Result<(), Ended> {
    loop {
        let batch = ask(input, |reply| Query::Unforwarded { limit: BATCH, reply })?;
        if batch.is_empty() {
            return Ok(());
        }
        for alert in batch {
            let id = alert.id;
            link.send(&HostMessage::Alert(forwarded(alert)))?;
            match link.expect::<HubMessage>()? {
                HubMessage::Stored { id: stored } if stored == id => {}
                other => return Err(Ended::Failed(format!("answered alert {id} with {other:?}"))),
            }
            input.send(Input::Forwarded(id)).map_err(|_| Ended::Stopping)?;
        }
    }
}

fn forwarded(stored: StoredAlert) -> ForwardedAlert {
    let alert = stored.alert;
    ForwardedAlert {
        uid: stored.uid,
        id: stored.id,
        severity: alert.severity,
        category: alert.category.into(),
        source: alert.source.into(),
        // Every stored path came from a RawPath; one that no longer is one is sent without it, the summary intact.
        path: alert.path.and_then(|p| RawPath::new(p).ok()),
        summary: alert.summary,
        created_at: stored.created_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vc-broker-hub-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn enrolment(hub: &str) -> Enrolment {
        let ca = vc_link::pki::Ca::create().unwrap();
        let key = Key::generate().unwrap();
        Enrolment {
            hub: hub.into(),
            report_port: 47460,
            ca: ca.cert().clone(),
            certificate: ca.issue_host("laptop", &key.public()).unwrap(),
            key,
        }
    }

    #[test]
    fn an_enrolment_is_kept_private_and_read_back() {
        let d = dir("kept");
        assert!(load(&d).unwrap().is_none());
        let e = enrolment("hub.lan");
        save(&d, &e, false).unwrap();
        assert_eq!(fs::metadata(d.join(FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        let back = load(&d).unwrap().unwrap();
        assert_eq!((back.hub.as_str(), back.report_port), ("hub.lan", 47460));
        assert_eq!((&back.ca, &back.certificate), (&e.ca, &e.certificate));
        assert_eq!(back.key.pkcs8(), e.key.pkcs8());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_second_enrolment_needs_replace() {
        let d = dir("again");
        save(&d, &enrolment("one"), false).unwrap();
        let err = save(&d, &enrolment("two"), false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(load(&d).unwrap().unwrap().hub, "one");
        save(&d, &enrolment("two"), true).unwrap();
        assert_eq!(load(&d).unwrap().unwrap().hub, "two");
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1, "no staged file left behind");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_file_its_group_or_others_can_reach_or_a_damaged_one_is_refused() {
        let d = dir("refused");
        save(&d, &enrolment("hub"), false).unwrap();
        for mode in [0o640, 0o604] {
            fs::set_permissions(d.join(FILE), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                load(&d).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "{mode:o}"
            );
        }
        fs::set_permissions(d.join(FILE), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(d.join(FILE), b"VC-HUB-1\nshort").unwrap();
        assert_eq!(load(&d).unwrap_err().kind(), io::ErrorKind::InvalidData);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_hub_is_given_by_name_or_address_with_or_without_a_port() {
        let p = link_enrol::DEFAULT_PORT;
        let cases: &[(&str, Option<(&str, u16)>)] = &[
            ("hub", Some(("hub", p))),
            ("hub.lan:5000", Some(("hub.lan", 5000))),
            ("192.168.1.2", Some(("192.168.1.2", p))),
            ("192.168.1.2:5000", Some(("192.168.1.2", 5000))),
            ("fd00::2", Some(("fd00::2", p))),
            ("[fd00::2]:5000", Some(("fd00::2", 5000))),
            ("hub:port", None),
            (":5000", None),
            ("", None),
        ];
        for (typed, want) in cases {
            let got = hub_address(typed);
            assert_eq!(got.as_ref().map(|(h, p)| (h.as_str(), *p)), *want, "{typed:?}");
        }
    }
}
