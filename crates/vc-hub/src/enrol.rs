//! `vigilant-canine-hub enrol`: shows a code, opens the enrolment port for as long as the code is live, and enrols the
//! first host that proves it (`vc_link::enrol`). It runs in a process of its own, beside the daemon, as the hub's user:
//! it reads the CA and writes the new host into the store, and the daemon admits the host at its next connection
//! without being told, since every connection asks the store.

use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use vc_link::code::Code;
use vc_link::enrol::{self, EnrolError, Issued, Request};
use vc_link::pki::{Ca, fingerprint, valid_host_name};
use vc_link::policy;

use crate::store::{Kind, Store};

/// What the person at the hub is shown, and when.
pub trait Show {
    /// The code is live and the port is open.
    fn code(&mut self, code: &Code, listening: SocketAddr, lifetime: Duration);
    /// A connection was turned away without spending the code.
    fn turned_away(&mut self, why: &EnrolError);
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Runs one enrolment: the host that proves the code is enrolled as a `kind`, under the name it gives, and reports on
/// `report_port`. Returns that name.
pub fn run(
    ca: &Ca,
    database: &Path,
    listen: SocketAddr,
    report_port: u16,
    kind: Kind,
    lifetime: Duration,
    show: &mut impl Show,
) -> Result<String, Box<dyn std::error::Error>> {
    let store = Store::open(database)?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("listening on {listen}: {e}"))?;
    let (cert, key) = ca.issue_hub()?;
    let tls = policy::enrol_hub_config(cert, key.private_key_der())?;
    let code = Code::generate();
    show.code(&code, listener.local_addr()?, lifetime);
    let issue = |req: &Request| -> Result<Issued, String> {
        if !valid_host_name(&req.name) {
            return Err(format!(
                "{:?} cannot name a host: one lower-case label of letters, digits and hyphens",
                req.name
            ));
        }
        let certificate = ca.issue_host(&req.name, &req.public_key).map_err(|e| e.to_string())?;
        store
            .enrol(&req.name, kind, &fingerprint(&certificate), now())
            .map_err(|e| e.to_string())?;
        Ok(Issued {
            ca: ca.cert().clone(),
            certificate,
            report_port,
        })
    };
    let request = enrol::serve(&listener, Instant::now() + lifetime, &code, tls, issue, |e| {
        show.turned_away(e)
    })?;
    Ok(request.name)
}
