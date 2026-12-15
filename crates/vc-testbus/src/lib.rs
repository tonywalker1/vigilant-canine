//! For tests only: a private `dbus-daemon` that anyone may use, and a stand-in for polkit that answers from a list
//! and records what it was asked. Needs `dbus-daemon` and no root, so tests built on it run in the ordinary
//! `cargo test`.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};

use zbus::connection::Builder;
use zbus::{Connection, OwnedVariant, fdo, interface};

/// A `dbus-daemon` of its own, killed and its directory removed when dropped.
#[derive(Debug)]
pub struct PrivateBus {
    daemon: Child,
    dir: PathBuf,
    pub address: String,
}

impl PrivateBus {
    /// `name` keeps the directories of tests running in parallel apart.
    pub fn start(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("vc-testbus-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("bus.conf");
        // A bus that lets every connection send, receive and own anything: the policy under test is the service's
        // own (polkit, sender checks), not the bus's.
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                dir.display()
            ),
        )
        .unwrap();
        let mut daemon = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon is installed");
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        PrivateBus {
            daemon,
            dir,
            address: address.trim().to_owned(),
        }
    }

    /// A new client connection.
    pub async fn connect(&self) -> Connection {
        Builder::address(self.address.as_str()).build().await.unwrap()
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// One question polkit was asked: the subject's bus name, the action and the flags.
pub type Asked = (String, String, u32);

struct FakeAuthority {
    granted: HashSet<String>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl FakeAuthority {
    fn check_authorization(
        &self,
        subject: (String, HashMap<String, OwnedVariant>),
        action_id: String,
        _details: HashMap<String, String>,
        flags: u32,
        _cancellation_id: String,
    ) -> fdo::Result<(bool, bool, HashMap<String, String>)> {
        assert_eq!(subject.0, "system-bus-name");
        let name = subject.1["name"].downcast_ref::<&str>().unwrap().to_owned();
        self.asked.lock().unwrap().push((name, action_id.clone(), flags));
        Ok((self.granted.contains(&action_id), false, HashMap::new()))
    }
}

/// A stand-in polkit on `bus`, granting exactly the actions in `granted`, served from a thread of its own until the
/// bus goes away.
#[derive(Debug)]
pub struct Polkit {
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl Polkit {
    pub fn serve(bus: &PrivateBus, granted: &[&str]) -> Self {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let authority = FakeAuthority {
            granted: granted.iter().map(|s| s.to_string()).collect(),
            asked: asked.clone(),
        };
        let (ready, up) = mpsc::channel();
        let address = bus.address.clone();
        std::thread::spawn(move || {
            zbus::block_on(async move {
                let conn = Builder::address(address.as_str())
                    .name("org.freedesktop.PolicyKit1")
                    .serve_at("/org/freedesktop/PolicyKit1/Authority", authority)
                    .build()
                    .await
                    .unwrap();
                ready.send(()).unwrap();
                std::future::pending::<()>().await;
                drop(conn);
            })
        });
        up.recv().unwrap();
        Polkit { asked }
    }

    /// Every question asked so far, in order.
    pub fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }
}
