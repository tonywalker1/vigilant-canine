//! The sensor binary run for a test in the VM, with the test as its broker.
#![allow(dead_code)] // each test binary that includes this uses a part of it

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};
use vc_proto::{BrokerCommand, Channel, Coverage, PROTOCOL_VERSION, SensorMessage};

/// A fixture filesystem made by `scripts/vm-guest.sh`, by its variable's name.
pub fn fixture(var: &str) -> PathBuf {
    let path = std::env::var_os(var).unwrap_or_else(|| panic!("{var} is set by scripts/vm-guest.sh"));
    fs::canonicalize(path).unwrap()
}

/// An empty directory on the ext4 fixture.
pub fn scratch(test: &str) -> PathBuf {
    let root = fixture("VC_VM_EXT4").join(test);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}

/// Connects to the sensor and completes the handshake.
fn connect(socket: &Path) -> Channel {
    let deadline = Instant::now() + Duration::from_secs(5);
    let broker = loop {
        match Channel::connect(socket) {
            Ok(ch) => break ch,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("the sensor never listened at {}: {e}", socket.display()),
        }
    };
    let version = PROTOCOL_VERSION;
    broker.send(&BrokerCommand::Hello { version }).unwrap();
    broker.set_recv_timeout(Some(Duration::from_secs(20))).unwrap();
    assert_eq!(
        broker.recv::<SensorMessage>().unwrap(),
        Some(SensorMessage::Hello { version })
    );
    broker
}

/// The sensor process and the connection to it; killed when the test ends however it ends.
pub struct Sensor {
    process: Child,
    pub broker: Channel,
    run: PathBuf,
}

impl Drop for Sensor {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = fs::remove_dir_all(&self.run);
    }
}

impl Sensor {
    /// Starts the sensor on `watch` and completes the handshake. The next message is its coverage.
    pub fn start(test: &str, watch: &[&Path]) -> Self {
        let run = std::env::temp_dir().join(format!("vc-sensor-{test}-{}", std::process::id()));
        fs::create_dir_all(&run).unwrap();
        let (socket, config) = (run.join("sensor.sock"), run.join("config.toml"));
        let watch: Vec<String> = watch.iter().map(|w| w.display().to_string()).collect();
        fs::write(
            &config,
            format!("[sensor]\nwatch = {watch:?}\nbroker_user = \"root\"\nsocket = {socket:?}\n"),
        )
        .unwrap();
        let process = Command::new(env!("CARGO_BIN_EXE_vigilant-canined"))
            .arg("--config")
            .arg(&config)
            .spawn()
            .unwrap();
        let broker = connect(&socket);
        Sensor { process, broker, run }
    }

    /// Leaves the sensor without a broker while `meanwhile` runs, then connects again. As after `start`, the next
    /// message is its coverage.
    pub fn without_a_broker(mut self, meanwhile: impl FnOnce()) -> Self {
        // Closing the connection, and time for the sensor to see it closed.
        self.broker = Channel::pair().unwrap().0;
        std::thread::sleep(Duration::from_millis(500));
        meanwhile();
        std::thread::sleep(Duration::from_millis(500));
        self.broker = connect(&self.run.join("sensor.sock"));
        self
    }

    /// Stops the process while `meanwhile` runs, so that all it causes waits in the kernel's queue.
    pub fn stopped(&self, meanwhile: impl FnOnce()) {
        let pid = Pid::from_child(&self.process);
        kill_process(pid, Signal::STOP).unwrap();
        meanwhile();
        kill_process(pid, Signal::CONT).unwrap();
    }

    pub fn next(&self) -> SensorMessage {
        self.broker.recv().unwrap().expect("the sensor closed the connection")
    }

    /// The next coverage it says, passing over any changes before it.
    pub fn coverage(&self) -> Coverage {
        loop {
            if let SensorMessage::Coverage(c) = self.next() {
                return c;
            }
        }
    }

    /// Everything the sensor says up to the creation of `marker`, which this creates and the sensor must watch.
    pub fn until(&self, marker: &Path) -> Vec<SensorMessage> {
        fs::create_dir(marker).unwrap();
        let name = format!("{marker:?}");
        let mut got = Vec::new();
        loop {
            let msg = self.next();
            if format!("{msg:?}").contains(&name) {
                return got;
            }
            got.push(msg);
        }
    }
}
