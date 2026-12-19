//! The sensor's one loop: fanotify events in, filtered changes out to the broker, commands back.
//!
//! One thread, blocking in `poll` on the fanotify group, the listening socket, the mount table and the broker's
//! connection. Changes that arrive while no broker is connected are read and dropped. The verification that is to make
//! that safe, every time a broker connects, is not built yet, so today such a change goes unreported.
//!
//! The broker is told what is watched and what is not ([`Coverage`]) when it connects, when that changes, and every
//! [`PULSE`], which is also how it knows the sensor has not hung.

use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use vc_proto::{BrokerCommand, Channel, Coverage, Listener, PULSE, SensorMessage};

use crate::broker_link::{BrokerUid, LinkError, accept_broker};
use crate::config::Config;
use crate::cover::{Mounts, cover};
use crate::fanotify::{EventBuffer, Group, Resolver, changes};
use crate::filter::Filter;
use crate::watch::ConfiguredPath;
use vc_log::log;

/// How long a connecting broker has to say `Hello`. Events queue in the kernel meanwhile.
const HANDSHAKE_WITHIN: Duration = Duration::from_secs(2);

/// How long a send may wait for the broker to read. Past it the broker is dropped as stalled rather than left to
/// stall the sensor.
const SEND_WITHIN: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum StartError {
    Group(io::Error),
    Mounts(io::Error),
    Socket(std::path::PathBuf, io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Group(e) => write!(f, "fanotify_init: {e}"),
            StartError::Mounts(e) => write!(f, "/proc/self/mountinfo: {e}"),
            StartError::Socket(p, e) => write!(f, "socket {}: {e}", p.display()),
        }
    }
}

impl std::error::Error for StartError {}

#[derive(Debug)]
pub struct Sensor {
    configured: Vec<ConfiguredPath>,
    group: Group,
    filter: Filter<Resolver>,
    coverage: Coverage,
    mounts: Mounts,
    listener: Listener,
    broker_uid: BrokerUid,
    broker: Option<Channel>,
    buf: EventBuffer,
}

impl Sensor {
    /// Watches what it can of the configured paths and listens for the broker. Marks are in place before the socket
    /// exists, so a broker that has connected misses nothing that happens after.
    pub fn start(config: &Config, broker_uid: BrokerUid) -> Result<Self, StartError> {
        let group = Group::new().map_err(StartError::Group)?;
        // Opened before the first look at the mounts, so a change during it is seen as one after it.
        let mounts = Mounts::open().map_err(StartError::Mounts)?;
        let mut filter = Filter::default();
        let coverage = cover(&group, &mut filter, &config.watch);
        tell(&coverage);
        let socket_err = |e| StartError::Socket(config.socket.clone(), e);
        let listener = Listener::bind(&config.socket, 0o600).map_err(socket_err)?;
        // Only the broker's user may connect, and SO_PEERCRED says so again on accept; owning the socket to that user
        // keeps everyone else from reaching accept at all.
        rustix::fs::chown(&config.socket, Some(rustix::process::Uid::from_raw(broker_uid.0)), None)
            .map_err(|e| socket_err(e.into()))?;
        Ok(Sensor {
            configured: config.watch.clone(),
            group,
            filter,
            coverage,
            mounts,
            listener,
            broker_uid,
            broker: None,
            buf: EventBuffer::default(),
        })
    }

    /// Runs until an unrecoverable error. Nothing the broker does ends it.
    pub fn run(&mut self) -> io::Result<()> {
        let mut pulse = Instant::now() + PULSE;
        loop {
            let (events, connecting, mounts, broker) = {
                let mut fds = vec![
                    PollFd::new(&self.group, PollFlags::IN),
                    PollFd::new(&self.listener, PollFlags::IN),
                    PollFd::new(&self.mounts, PollFlags::PRI),
                ];
                if let Some(b) = &self.broker {
                    fds.push(PollFd::new(b, PollFlags::IN));
                }
                let left = pulse.saturating_duration_since(Instant::now());
                let left = Timespec::try_from(left).expect("PULSE is far below the limit of a timespec");
                match poll(&mut fds, Some(&left)) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
                let ready = |i: usize| fds.get(i).is_some_and(|f| !f.revents().is_empty());
                (ready(0), ready(1), ready(2), ready(3))
            };
            // The mounts first, so that events from a filesystem only now marked find it watched.
            let due = Instant::now() >= pulse;
            if mounts || due {
                self.cover(due);
            }
            if due {
                pulse = Instant::now() + PULSE;
            }
            if connecting {
                self.accept();
            }
            if broker {
                self.command();
            }
            if events {
                self.events()?;
            }
        }
    }

    /// Looks again at what can be watched, and tells the broker if that changed, or anyway if `always`.
    fn cover(&mut self, always: bool) {
        let coverage = cover(&self.group, &mut self.filter, &self.configured);
        let changed = coverage != self.coverage;
        if changed {
            tell(&coverage);
            self.coverage = coverage;
        }
        if changed || always {
            self.send_coverage();
        }
    }

    fn send_coverage(&mut self) {
        if let Some(channel) = &self.broker
            && let Err(e) = channel.send(&SensorMessage::Coverage(self.coverage.clone()))
        {
            self.drop_broker(&format!("could not be sent to ({e})"));
        }
    }

    fn accept(&mut self) {
        match accept_broker(&self.listener, self.broker_uid, HANDSHAKE_WITHIN) {
            Ok(channel) => {
                if let Err(e) = channel.set_send_timeout(Some(SEND_WITHIN)) {
                    log!(Error, "broker connection: {e}");
                    return;
                }
                let pid = channel.peer().map(|p| p.pid).unwrap_or(0);
                if self.broker.replace(channel).is_some() {
                    log!(
                        Notice,
                        "broker reconnected (pid {pid}); the earlier connection is closed"
                    );
                } else {
                    log!(Info, "broker connected (pid {pid})");
                }
                self.send_coverage();
            }
            Err(LinkError::Rejected(peer)) => {
                log!(
                    Warning,
                    "refused a connection from uid {} pid {}: not the broker",
                    peer.uid,
                    peer.pid
                )
            }
            Err(e) => log!(Warning, "broker connection failed: {e}"),
        }
    }

    fn command(&mut self) {
        let Some(broker) = &self.broker else { return };
        match broker.recv::<BrokerCommand>() {
            Ok(Some(BrokerCommand::Rescan)) => log!(Notice, "rescan requested; not implemented yet"),
            Ok(Some(BrokerCommand::Reload)) => log!(Notice, "reload requested; not implemented yet"),
            Ok(Some(BrokerCommand::Hello { .. })) => self.drop_broker("said Hello twice"),
            Ok(None) => self.drop_broker("closed the connection"),
            Err(e) => self.drop_broker(&format!("sent something unreadable: {e}")),
        }
    }

    fn drop_broker(&mut self, why: &str) {
        drop_broker(&mut self.broker, why);
    }

    fn events(&mut self) -> io::Result<()> {
        let Sensor {
            group,
            filter,
            broker,
            buf,
            ..
        } = self;
        let events = group.read(buf)?;
        if broker.is_none() {
            return Ok(());
        }
        for event in events {
            let event = match event {
                Ok(e) => e,
                Err(e) => {
                    log!(Warning, "unparseable fanotify event: {e}");
                    continue;
                }
            };
            let changes = match changes(&event) {
                Ok(c) => c,
                Err(e) => {
                    log!(Warning, "fanotify event without a usable record: {e:?}");
                    continue;
                }
            };
            for change in changes {
                let Some(msg) = filter.message(&change) else { continue };
                let Some(channel) = broker else { return Ok(()) };
                if let Err(e) = channel.send(&msg) {
                    drop_broker(broker, &format!("could not be sent to ({e})"));
                }
            }
        }
        Ok(())
    }
}

fn drop_broker(broker: &mut Option<Channel>, why: &str) {
    *broker = None;
    log!(Notice, "broker {why}; dropping changes until it reconnects");
}

/// Says in the log what is watched, and each place that is not.
fn tell(coverage: &Coverage) {
    log!(
        Info,
        "watching {} of {} places",
        coverage.places - coverage.unwatched,
        coverage.places
    );
    for gap in &coverage.gaps {
        log!(Warning, "not watching {:?}: {}", gap.path, gap.reason);
    }
}
