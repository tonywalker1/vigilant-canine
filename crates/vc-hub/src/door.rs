//! Who may hold a connection to the report port, and how many.
//!
//! Anyone on the LAN can connect; only an enrolled host can prove itself. The first hub counted both against one limit,
//! so any device in the house could fill it with connections that never said a word and keep every host from reporting
//! (found in the review of 2026-12-18). Here the two are apart:
//!
//! - **Not yet proved**: at most [`PENDING`], and at most [`PENDING_EACH`] from one address. When a new connection would
//!   pass a limit, the oldest one under it is closed instead of the new one being refused, so a stranger's connections
//!   push out each other, and a host, which proves itself in milliseconds, finds room. Each also has a deadline
//!   (`server::HELLO`).
//! - **Admitted**: one for each enrolled host. A host that connects again has lost its earlier connection, whether or
//!   not the hub has noticed, so that one is closed. The number is therefore bounded by the number of hosts.

use std::collections::HashMap;
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};

pub const PENDING: usize = 32;
pub const PENDING_EACH: usize = 8;

#[derive(Debug)]
struct Pending {
    ticket: u64,
    from: IpAddr,
    stream: TcpStream,
}

#[derive(Debug, Default)]
struct Inside {
    next: u64,
    /// Oldest first.
    pending: Vec<Pending>,
    /// By the host's id in the store.
    admitted: HashMap<i64, (u64, TcpStream)>,
}

#[derive(Clone, Debug, Default)]
pub struct Door(Arc<Mutex<Inside>>);

/// One connection's place; it gives the place up when dropped, however its thread ends.
#[derive(Debug)]
pub struct Pass {
    door: Door,
    ticket: u64,
}

fn close(stream: &TcpStream) {
    // The thread serving it sees its next read or write fail. One already closed is what was wanted.
    let _ = stream.shutdown(Shutdown::Both);
}

impl Door {
    fn inside(&self) -> MutexGuard<'_, Inside> {
        // Nothing that holds the lock can panic halfway through a change.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lets in a new connection, not yet proved, closing an older one if there are too many.
    pub fn enter(&self, stream: &TcpStream, from: IpAddr) -> std::io::Result<Pass> {
        let stream = stream.try_clone()?;
        let mut inside = self.inside();
        let same = inside.pending.iter().filter(|p| p.from == from).count();
        let out = if same >= PENDING_EACH {
            inside.pending.iter().position(|p| p.from == from)
        } else {
            (inside.pending.len() >= PENDING).then_some(0)
        };
        if let Some(oldest) = out {
            close(&inside.pending.remove(oldest).stream);
        }
        let ticket = inside.next;
        inside.next += 1;
        inside.pending.push(Pending { ticket, from, stream });
        Ok(Pass {
            door: self.clone(),
            ticket,
        })
    }

    #[cfg(test)]
    fn counts(&self) -> (usize, usize) {
        let inside = self.inside();
        (inside.pending.len(), inside.admitted.len())
    }
}

impl Pass {
    /// The connection has proved to be `host`'s. Closes the host's earlier connection, if it has one. False if this
    /// one was closed to make room before it got here.
    pub fn admit(&self, host: i64) -> bool {
        let mut inside = self.door.inside();
        let Some(at) = inside.pending.iter().position(|p| p.ticket == self.ticket) else {
            return false;
        };
        let stream = inside.pending.remove(at).stream;
        if let Some((_, earlier)) = inside.admitted.insert(host, (self.ticket, stream)) {
            close(&earlier);
        }
        true
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        let mut inside = self.door.inside();
        inside.pending.retain(|p| p.ticket != self.ticket);
        inside.admitted.retain(|_, (ticket, _)| *ticket != self.ticket);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Duration;

    const ONE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// Connections to a listener, each with both its ends, the hub's first.
    struct Street(TcpListener);

    impl Street {
        fn new() -> Self {
            Street(TcpListener::bind("127.0.0.1:0").unwrap())
        }

        fn arrive(&self) -> (TcpStream, TcpStream) {
            let there = TcpStream::connect(("127.0.0.1", self.0.local_addr().unwrap().port())).unwrap();
            there.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            (self.0.accept().unwrap().0, there)
        }
    }

    fn closed(there: &mut TcpStream) -> bool {
        matches!(there.read(&mut [0; 1]), Ok(0))
    }

    #[test]
    fn strangers_push_out_each_other_and_the_newest_finds_room() {
        let (street, door) = (Street::new(), Door::default());
        let mut strangers = Vec::new();
        for _ in 0..PENDING_EACH * 3 {
            let (here, there) = street.arrive();
            strangers.push((door.enter(&here, ONE).unwrap(), there));
        }
        assert_eq!(door.counts(), (PENDING_EACH, 0));
        assert!(closed(&mut strangers[0].1), "the oldest was closed");
        assert!(!closed(&mut strangers.last_mut().unwrap().1), "the newest was not");
        assert!(!strangers[0].0.admit(1), "and one closed to make room is not admitted");
        assert!(strangers.last().unwrap().0.admit(1));
        drop(strangers);
        assert_eq!(door.counts(), (0, 0), "every place is given up");
    }

    #[test]
    fn a_host_that_connects_again_replaces_its_earlier_connection() {
        let (street, door) = (Street::new(), Door::default());
        let (a, mut a_there) = street.arrive();
        let (b, mut b_there) = street.arrive();
        let first = door.enter(&a, ONE).unwrap();
        assert!(first.admit(7));
        let second = door.enter(&b, ONE).unwrap();
        assert!(second.admit(7));
        assert!(closed(&mut a_there) && !closed(&mut b_there));
        drop(first);
        assert_eq!(
            door.counts(),
            (0, 1),
            "the earlier one leaving takes nothing of the later one's"
        );
        drop(second);
        assert_eq!(door.counts(), (0, 0));
    }

    #[test]
    fn admitted_hosts_are_not_pushed_out_by_strangers() {
        let (street, door) = (Street::new(), Door::default());
        let (host, mut host_there) = street.arrive();
        let pass = door.enter(&host, ONE).unwrap();
        assert!(pass.admit(1));
        let strangers: Vec<_> = (0..PENDING * 2)
            .map(|_| street.arrive())
            .map(|(here, there)| (door.enter(&here, ONE).unwrap(), there))
            .collect();
        assert!(!closed(&mut host_there));
        assert_eq!(door.counts(), (PENDING_EACH, 1));
        drop(strangers);
    }

    #[test]
    fn strangers_at_many_addresses_push_out_the_oldest_of_all() {
        let (street, door) = (Street::new(), Door::default());
        let mut all = Vec::new();
        for n in 0..=PENDING {
            let (here, there) = street.arrive();
            let from = IpAddr::V4(Ipv4Addr::new(10, 0, 0, u8::try_from(n).unwrap()));
            all.push((door.enter(&here, from).unwrap(), there));
        }
        assert_eq!(door.counts(), (PENDING, 0));
        assert!(closed(&mut all[0].1) && !closed(&mut all[1].1));
    }
}
