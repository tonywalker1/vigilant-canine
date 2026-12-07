//! The broker link against a real second user. Needs root, to run a copy of this test binary as `nobody`, so it is
//! `#[ignore]`d and `scripts/vm-test.sh` runs it inside the VM.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

use vc_proto::{BrokerCommand, Channel, Listener, PROTOCOL_VERSION, SensorMessage};
use vc_sensor::broker_link::{BrokerUid, LinkError, accept_broker};

const NOBODY: u32 = 65534;
const CONNECT: &str = "VC_TEST_CONNECT_TO";

/// Run twice: once by the harness, as root, to listen; once by itself, as `nobody`, to connect (`CONNECT` set).
#[test]
#[ignore = "needs root and the VM: scripts/vm-test.sh"]
fn another_user_is_rejected_by_peer_credentials() {
    if let Some(path) = std::env::var_os(CONNECT) {
        let ch = Channel::connect(path.as_ref()).expect("socket and directory are open to everyone");
        ch.send(&BrokerCommand::Hello {
            version: PROTOCOL_VERSION,
        })
        .unwrap();
        ch.set_recv_timeout(Some(Duration::from_secs(2))).unwrap();
        let reply = ch.recv::<SensorMessage>();
        println!(
            "CLIENT-SAW {}",
            if matches!(reply, Ok(None) | Err(_)) {
                "close"
            } else {
                "reply"
            }
        );
        return;
    }

    // Everything nobody needs is in a directory open to everyone, the binary included: the build tree is under a
    // home directory nobody cannot enter. Only SO_PEERCRED stands between nobody and the sensor here.
    let dir = std::env::temp_dir().join(format!("vc-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let exe = dir.join("test-bin");
    std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sock = dir.join("sensor.sock");
    let listener = Listener::bind(&sock, 0o666).unwrap();

    let child = Command::new(&exe)
        .args([
            "--exact",
            "another_user_is_rejected_by_peer_credentials",
            "--ignored",
            "--nocapture",
        ])
        .env(CONNECT, &sock)
        .uid(NOBODY)
        .gid(NOBODY)
        .output_spawned();

    let result = accept_broker(&listener, BrokerUid(0), Duration::from_secs(2));
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    std::fs::remove_dir_all(&dir).unwrap();

    assert!(
        matches!(result, Err(LinkError::Rejected(peer)) if peer.uid == NOBODY),
        "{result:?}"
    );
    assert!(
        stdout.contains("CLIENT-SAW close"),
        "child output: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

trait SpawnCaptured {
    fn output_spawned(&mut self) -> std::process::Child;
}

impl SpawnCaptured for Command {
    fn output_spawned(&mut self) -> std::process::Child {
        self.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    }
}
