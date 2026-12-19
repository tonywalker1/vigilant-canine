//! A TCP stream with a deadline for the whole of what is done on it, as well as a limit on each wait.
//!
//! A socket's own timeout bounds one read. A peer that sends one byte before each runs out is never timed out, and 64
//! of those kept every host of a household from reporting for as long as they liked (found in the review of
//! 2026-12-18). Until a peer has proved who it is, a deadline bounds it however it paces itself.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Timed {
    stream: TcpStream,
    /// How long one read or write may wait.
    each: Duration,
    until: Option<Instant>,
}

impl Timed {
    /// Everything on the stream must be done by `until`.
    pub fn until(stream: TcpStream, until: Instant) -> Self {
        Timed {
            stream,
            each: Duration::MAX,
            until: Some(until),
        }
    }

    /// Lifts the deadline, leaving a limit on each wait.
    pub fn allow_each(&mut self, each: Duration) {
        self.each = each;
        self.until = None;
    }

    pub fn extend_to(&mut self, until: Instant) {
        self.until = Some(until);
    }

    /// How long the next wait may be.
    fn wait(&self) -> io::Result<Option<Duration>> {
        let left = match self.until {
            Some(at) => self.each.min(at.saturating_duration_since(Instant::now())),
            None => self.each,
        };
        match left {
            Duration::ZERO => Err(io::Error::new(ErrorKind::TimedOut, "it took too long")),
            Duration::MAX => Ok(None),
            d => Ok(Some(d)),
        }
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.wait()?)?;
        self.stream.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.wait()?)?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (a, l.accept().unwrap().0)
    }

    #[test]
    fn a_peer_that_drips_bytes_is_cut_off_at_the_deadline() {
        let (mut drip, held) = pair();
        std::thread::spawn(move || {
            while drip.write_all(&[1]).is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = Instant::now();
        let mut held = Timed::until(held, start + Duration::from_millis(300));
        let err = held.read_exact(&mut [0; 4096]).unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock),
            "{err:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn with_the_deadline_lifted_only_each_wait_is_bounded() {
        let (mut drip, held) = pair();
        std::thread::spawn(move || {
            for _ in 0..20 {
                drip.write_all(&[1]).unwrap();
                std::thread::sleep(Duration::from_millis(20));
            }
            std::thread::sleep(Duration::from_secs(5));
        });
        let mut held = Timed::until(held, Instant::now() + Duration::from_millis(50));
        held.allow_each(Duration::from_millis(500));
        held.read_exact(&mut [0; 20]).unwrap();
        assert!(held.read_exact(&mut [0; 1]).is_err(), "and a silent peer still ends");
    }
}
