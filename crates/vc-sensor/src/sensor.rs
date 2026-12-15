//! The sensor's one loop: fanotify events in, filtered changes out to the broker, commands back.
//!
//! One thread, blocking in `poll` on the fanotify group, the listening socket and the broker's connection. Changes
//! that arrive while no broker is connected are read and dropped: the broker verifies everything watched whenever it
//! connects, so what happened meanwhile is not lost, only not reported one by one.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};
use vc_proto::{BrokerCommand, Channel, Listener};

use crate::broker_link::{BrokerUid, LinkError, accept_broker};
use crate::config::Config;
use crate::fanotify::{EventBuffer, Group, MarkError, Resolver, changes, fsid_of};
use crate::filter::Filter;
use vc_log::log;

/// How long a connecting broker has to say `Hello`. Events queue in the kernel meanwhile.
const HANDSHAKE_WITHIN: Duration = Duration::from_secs(2);

/// How long a send may wait for the broker to read. Past it the broker is dropped as stalled rather than left to
/// stall the sensor; it rescans when it reconnects.
const SEND_WITHIN: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum StartError {
    Group(io::Error),
    Mark(MarkError),
    Resolver(std::path::PathBuf, io::Error),
    Socket(std::path::PathBuf, io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Group(e) => write!(f, "fanotify_init: {e}"),
            StartError::Mark(e) if e.error.raw_os_error() == Some(libc::EXDEV) => write!(
                f,
                "{e}: {} is in a btrfs subvolume, which takes no filesystem mark; the sensor will mount the top \
                 level itself (docs/architecture.md, \"File integrity\"), but does not yet",
                e.path.display()
            ),
            StartError::Mark(e) => write!(f, "{e}"),
            StartError::Resolver(p, e) => write!(f, "opening {} to resolve handles: {e}", p.display()),
            StartError::Socket(p, e) => write!(f, "socket {}: {e}", p.display()),
        }
    }
}

impl std::error::Error for StartError {}

#[derive(Debug)]
pub struct Sensor {
    group: Group,
    filter: Filter<Resolver>,
    listener: Listener,
    broker_uid: BrokerUid,
    broker: Option<Channel>,
    buf: EventBuffer,
}

impl Sensor {
    /// Marks every watched path's filesystem and listens for the broker. Marks are in place before the socket
    /// exists, so a broker that has connected misses nothing that happens after.
    pub fn start(config: &Config, broker_uid: BrokerUid) -> Result<Self, StartError> {
        let group = Group::new().map_err(StartError::Group)?;
        let mut resolvers = HashMap::new();
        for w in config.watch.iter() {
            let at = w.existing();
            group.mark_filesystem(at).map_err(StartError::Mark)?;
            let fsid = fsid_of(at).map_err(|e| StartError::Resolver(at.to_owned(), e))?;
            if let std::collections::hash_map::Entry::Vacant(slot) = resolvers.entry(fsid) {
                // A watched path may be a file; the resolver needs a directory on the same filesystem.
                let dir = if at.is_dir() { at } else { at.parent().unwrap_or(at) };
                slot.insert(Resolver::open(dir).map_err(|e| StartError::Resolver(dir.to_owned(), e))?);
            }
        }
        let socket_err = |e| StartError::Socket(config.socket.clone(), e);
        let listener = Listener::bind(&config.socket, 0o600).map_err(socket_err)?;
        // Only the broker's user may connect, and SO_PEERCRED says so again on accept; owning the socket to that user
        // keeps everyone else from reaching accept at all.
        rustix::fs::chown(&config.socket, Some(rustix::process::Uid::from_raw(broker_uid.0)), None)
            .map_err(|e| socket_err(e.into()))?;
        Ok(Sensor {
            group,
            filter: Filter::new(config.watch.clone(), resolvers),
            listener,
            broker_uid,
            broker: None,
            buf: EventBuffer::default(),
        })
    }

    /// Runs until an unrecoverable error. Nothing the broker does ends it.
    pub fn run(&mut self) -> io::Result<()> {
        loop {
            let (events, connecting, broker) = {
                let mut fds = vec![
                    PollFd::new(&self.group, PollFlags::IN),
                    PollFd::new(&self.listener, PollFlags::IN),
                ];
                if let Some(b) = &self.broker {
                    fds.push(PollFd::new(b, PollFlags::IN));
                }
                match poll(&mut fds, None) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
                let ready = |i: usize| fds.get(i).is_some_and(|f| !f.revents().is_empty());
                (ready(0), ready(1), ready(2))
            };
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
