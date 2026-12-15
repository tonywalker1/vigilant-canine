//! Enrolment and the report link's TLS over real TCP on the loopback interface: what each side accepts, and what it
//! refuses.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use vc_link::code::Code;
use vc_link::enrol::{self, EnrolError, Issued, Request};
use vc_link::frame::Framed;
use vc_link::pki::{Ca, Key, fingerprint};
use vc_link::policy;

const MAX: usize = 1024;

/// What an enrolling hub's `serve` returned, and how many connections it turned away without spending the code.
type HubOutcome = (Result<Request, EnrolError>, usize);

/// What a TLS server and its client each saw of one connection: the fingerprint of the client's certificate, if it
/// presented one, or why the handshake failed.
type Seen = (Result<Option<[u8; 32]>, String>, Result<(), String>);

fn listener() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}

/// An enrolling hub on its own thread: returns its address and a handle that yields what `serve` returned and how many
/// connections it turned away without spending the code.
fn enrolling_hub(ca: Arc<Ca>, code: Code, lifetime: Duration) -> (SocketAddr, thread::JoinHandle<HubOutcome>) {
    let (l, addr) = listener();
    let (cert, key) = ca.issue_hub().unwrap();
    let tls = policy::enrol_hub_config(cert, key.private_key_der()).unwrap();
    let handle = thread::spawn(move || {
        let mut turned_away = 0;
        let outcome = enrol::serve(
            &l,
            Instant::now() + lifetime,
            &code,
            tls,
            |req| {
                Ok(Issued {
                    ca: ca.cert().clone(),
                    certificate: ca.issue_host(&req.name, &req.public_key).map_err(|e| e.to_string())?,
                    report_port: 47460,
                })
            },
            |_| turned_away += 1,
        );
        (outcome, turned_away)
    });
    (addr, handle)
}

/// One TLS connection between `server` and `client`: the server reads one message and reports the fingerprint of the
/// client's certificate, if it presented one. Returns what each side saw.
fn handshake(server: Arc<ServerConfig>, client: Arc<ClientConfig>) -> Seen {
    let (l, addr) = listener();
    let server_side = thread::spawn(move || {
        let (stream, _) = l.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut link = Framed::new(StreamOwned::new(ServerConnection::new(server).unwrap(), stream), MAX);
        let got: u8 = link.expect().map_err(|e| e.to_string())?;
        assert_eq!(got, 42);
        Ok(link
            .get_ref()
            .conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(fingerprint))
    });
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let conn = ClientConnection::new(client, policy::hub_name()).unwrap();
    let mut link = Framed::new(StreamOwned::new(conn, stream), MAX);
    let sent = link.send(&42u8).map_err(|e| e.to_string());
    // The client learns of a refusal by its certificate only when it next reads.
    let client_result = sent.and_then(|()| match link.recv::<u8>() {
        Ok(_) => Ok(()),
        Err(e) => Err(e.to_string()),
    });
    drop(link);
    (server_side.join().unwrap(), client_result)
}

fn hub_server(ca: &Ca) -> Arc<ServerConfig> {
    let (cert, key) = ca.issue_hub().unwrap();
    policy::hub_config(ca.cert(), cert, key.private_key_der()).unwrap()
}

fn enrolled_host(ca: &Ca, name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = Key::generate().unwrap();
    (ca.issue_host(name, &key.public()).unwrap(), key.private_key_der())
}

#[test]
fn an_enrolled_host_reports_over_mutual_tls_with_what_it_was_issued() {
    let ca = Arc::new(Ca::create().unwrap());
    let code = Code::generate();
    let (addr, hub) = enrolling_hub(ca.clone(), code.clone(), Duration::from_secs(30));

    let key = Key::generate().unwrap();
    let issued = enrol::connect(addr, &code, "laptop", &key).unwrap();
    let (outcome, turned_away) = hub.join().unwrap();
    let request = outcome.unwrap();
    assert_eq!((request.name.as_str(), request.public_key), ("laptop", key.public()));
    assert_eq!(turned_away, 0);
    assert_eq!(&issued.ca, ca.cert());
    assert_eq!(issued.report_port, 47460);

    let client = policy::host_config(&issued.ca, issued.certificate.clone(), key.private_key_der()).unwrap();
    let (server, client) = handshake(hub_server(&ca), client);
    client.unwrap();
    assert_eq!(
        server.unwrap(),
        Some(fingerprint(&issued.certificate)),
        "the hub knows the host by its certificate"
    );
}

#[test]
fn a_wrong_code_fails_and_spends_the_code() {
    let ca = Arc::new(Ca::create().unwrap());
    let code = Code::parse("action zoo").unwrap();
    let (addr, hub) = enrolling_hub(ca, code, Duration::from_secs(30));

    let wrong = Code::parse("action zone").unwrap();
    let err = enrol::connect(addr, &wrong, "laptop", &Key::generate().unwrap()).unwrap_err();
    assert!(matches!(err, EnrolError::Proof), "{err}");
    let (outcome, _) = hub.join().unwrap();
    assert!(outcome.is_err(), "the hub enrolled nobody");
    // The hub's thread has returned: the code is spent, and nothing is listening for a second guess.
}

/// A relay that terminates the host's TLS with a certificate of its own, opens its own TLS to the hub, and passes every
/// message through unchanged. It holds two sessions with two exporters.
fn relay(hub: SocketAddr) -> SocketAddr {
    let (l, addr) = listener();
    let ca = Ca::create().unwrap();
    let (cert, key) = ca.issue_hub().unwrap();
    let tls = policy::enrol_hub_config(cert, key.private_key_der()).unwrap();
    thread::spawn(move || {
        let (host_stream, _) = l.accept().unwrap();
        let mut from_host = StreamOwned::new(ServerConnection::new(tls).unwrap(), host_stream);
        let hub_stream = TcpStream::connect(hub).unwrap();
        let conn = ClientConnection::new(policy::enrol_host_config().unwrap(), policy::hub_name()).unwrap();
        let mut to_hub = StreamOwned::new(conn, hub_stream);
        // Whole frames, byte for byte: the relay neither understands nor alters a message.
        while copy_frame(&mut from_host, &mut to_hub) && copy_frame(&mut to_hub, &mut from_host) {}
    });
    addr
}

/// Copies one length-prefixed frame from `from` to `to`; false once either side has gone.
fn copy_frame(from: &mut impl Read, to: &mut impl Write) -> bool {
    let mut len = [0u8; 4];
    if from.read_exact(&mut len).is_err() {
        return false;
    }
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    from.read_exact(&mut body).is_ok()
        && to.write_all(&len).is_ok()
        && to.write_all(&body).is_ok()
        && to.flush().is_ok()
}

#[test]
fn a_machine_in_the_middle_fails_even_with_the_right_code() {
    let ca = Arc::new(Ca::create().unwrap());
    let code = Code::generate();
    let (hub_addr, hub) = enrolling_hub(ca, code.clone(), Duration::from_secs(30));
    let middle = relay(hub_addr);

    // The host has the right code, but its TLS session ends at the relay.
    let err = enrol::connect(middle, &code, "laptop", &Key::generate().unwrap()).unwrap_err();
    assert!(matches!(err, EnrolError::Proof), "{err}");
    let (outcome, _) = hub.join().unwrap();
    assert!(outcome.is_err(), "the hub enrolled nobody");
}

#[test]
fn a_connection_that_makes_no_guess_leaves_the_code_live() {
    let ca = Arc::new(Ca::create().unwrap());
    let code = Code::generate();
    let (addr, hub) = enrolling_hub(ca, code.clone(), Duration::from_secs(30));

    // A port scan: connect and leave. Then something that is not TLS at all.
    drop(TcpStream::connect(addr).unwrap());
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    }
    enrol::connect(addr, &code, "laptop", &Key::generate().unwrap()).unwrap();
    let (outcome, turned_away) = hub.join().unwrap();
    outcome.unwrap();
    assert_eq!(turned_away, 2);
}

#[test]
fn an_unused_code_lapses() {
    let ca = Arc::new(Ca::create().unwrap());
    let (_, hub) = enrolling_hub(ca, Code::generate(), Duration::from_millis(200));
    assert!(matches!(hub.join().unwrap().0, Err(EnrolError::Expired)));
}

#[test]
fn a_host_certificate_cannot_pass_as_the_hub() {
    let ca = Ca::create().unwrap();
    let (cert, key) = enrolled_host(&ca, "rogue");
    // A server presenting a host's certificate, which lacks both the hub's name and the server-auth purpose.
    let server = policy::enrol_hub_config(cert, key).unwrap();
    let (me, my_key) = enrolled_host(&ca, "laptop");
    let (_, client) = handshake(server, policy::host_config(ca.cert(), me, my_key).unwrap());
    let err = client.unwrap_err();
    assert!(err.contains("certificate"), "{err}");
}

#[test]
fn the_hubs_certificate_cannot_pass_as_a_host() {
    let ca = Ca::create().unwrap();
    let (cert, key) = ca.issue_hub().unwrap();
    let client = policy::host_config(ca.cert(), cert, key.private_key_der()).unwrap();
    let (server, _) = handshake(hub_server(&ca), client);
    let err = server.unwrap_err();
    assert!(err.contains("certificate"), "{err}");
}

#[test]
fn a_host_of_another_household_is_refused() {
    let ca = Ca::create().unwrap();
    let other = Ca::create().unwrap();
    let (cert, key) = enrolled_host(&other, "stranger");
    let client = policy::host_config(ca.cert(), cert, key).unwrap();
    let (server, _) = handshake(hub_server(&ca), client);
    let err = server.unwrap_err();
    assert!(err.contains("certificate"), "{err}");
}

#[test]
fn a_client_without_the_post_quantum_key_exchange_is_refused() {
    let ca = Ca::create().unwrap();
    let (cert, key) = enrolled_host(&ca, "old");
    let classical = Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert().clone()).unwrap();
    let client = ClientConfig::builder_with_provider(classical)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert], key)
        .unwrap();
    let (server, client) = handshake(hub_server(&ca), Arc::new(client));
    assert!(server.is_err() && client.is_err(), "{server:?} {client:?}");
}
