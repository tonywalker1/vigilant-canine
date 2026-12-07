//! A `SOCK_SEQPACKET` connection carrying one encoded message per packet. The kernel keeps packet boundaries, so a
//! message is exactly one `recv`; one larger than `MAX_MESSAGE` is detected with `MSG_TRUNC` and refused whole.

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{FileType, Mode};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, connect, listen,
    recv, send, socket_with, socketpair, sockopt,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::message::{CodecError, MAX_MESSAGE, decode, encode};

#[derive(Debug)]
pub enum ChannelError {
    Io(io::Error),
    Codec(CodecError),
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChannelError::Io(e) => write!(f, "{e}"),
            ChannelError::Codec(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ChannelError {}

impl From<io::Error> for ChannelError {
    fn from(e: io::Error) -> Self {
        ChannelError::Io(e)
    }
}

impl From<rustix::io::Errno> for ChannelError {
    fn from(e: rustix::io::Errno) -> Self {
        ChannelError::Io(e.into())
    }
}

impl From<CodecError> for ChannelError {
    fn from(e: CodecError) -> Self {
        ChannelError::Codec(e)
    }
}

/// Who is on the other end, as the kernel recorded it at connect time (`SO_PEERCRED`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    pub uid: u32,
    pub pid: i32,
}

#[derive(Debug)]
pub struct Channel {
    fd: OwnedFd,
}

impl Channel {
    pub fn connect(path: &Path) -> io::Result<Self> {
        let fd = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
        connect(&fd, &SocketAddrUnix::new(path)?)?;
        Ok(Channel { fd })
    }

    /// Two connected ends, for a process talking to itself and for tests.
    pub fn pair() -> io::Result<(Self, Self)> {
        let (a, b) = socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
        Ok((Channel { fd: a }, Channel { fd: b }))
    }

    pub fn peer(&self) -> io::Result<Peer> {
        let cred = sockopt::socket_peercred(&self.fd)?;
        Ok(Peer {
            uid: cred.uid.as_raw(),
            pid: cred.pid.as_raw_nonzero().get(),
        })
    }

    /// Bounds how long `recv` waits; `None` waits for ever. A receive that times out fails with `WouldBlock`.
    pub fn set_recv_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        Ok(sockopt::set_socket_timeout(&self.fd, sockopt::Timeout::Recv, timeout)?)
    }

    /// Bounds how long `send` waits for room in the receiver's queue; `None` waits for ever. A send that times out
    /// fails with `WouldBlock`.
    pub fn set_send_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        Ok(sockopt::set_socket_timeout(&self.fd, sockopt::Timeout::Send, timeout)?)
    }

    pub fn send<T: Serialize>(&self, msg: &T) -> Result<(), ChannelError> {
        let bytes = encode(msg)?;
        let n = send(&self.fd, &bytes, SendFlags::NOSIGNAL)?;
        if n != bytes.len() {
            return Err(ChannelError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "short seqpacket send",
            )));
        }
        Ok(())
    }

    /// The next message, or `None` once the other end has closed. Nothing sends an empty packet (every encoded message
    /// is at least one byte), so a zero-length receive is the close.
    pub fn recv<T: DeserializeOwned>(&self) -> Result<Option<T>, ChannelError> {
        let mut buf = vec![0u8; MAX_MESSAGE];
        let (_, len) = recv(&self.fd, &mut buf[..], RecvFlags::TRUNC)?;
        if len == 0 {
            return Ok(None);
        }
        if len > MAX_MESSAGE {
            return Err(CodecError::TooLarge(len).into());
        }
        Ok(Some(decode(&buf[..len])?))
    }

    /// For sending raw packets in tests of the receiving side.
    #[cfg(test)]
    fn send_raw(&self, bytes: &[u8]) -> io::Result<usize> {
        Ok(send(&self.fd, bytes, SendFlags::NOSIGNAL)?)
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// A listening socket at a path. Binding replaces a stale socket left by an earlier run, and refuses to replace
/// anything that is not a socket.
#[derive(Debug)]
pub struct Listener {
    fd: OwnedFd,
    path: PathBuf,
}

impl Listener {
    pub fn bind(path: &Path, mode: u32) -> io::Result<Self> {
        match rustix::fs::lstat(path) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Socket => std::fs::remove_file(path)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let fd = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
        bind(&fd, &SocketAddrUnix::new(path)?)?;
        rustix::fs::chmod(path, Mode::from_raw_mode(mode))?;
        listen(&fd, 4)?;
        Ok(Listener {
            fd,
            path: path.to_owned(),
        })
    }

    pub fn accept(&self) -> io::Result<Channel> {
        Ok(Channel {
            fd: accept_with(&self.fd, SocketFlags::CLOEXEC)?,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{BrokerCommand, PROTOCOL_VERSION, SensorMessage};

    #[test]
    fn each_send_is_one_receive() {
        let (a, b) = Channel::pair().unwrap();
        a.send(&BrokerCommand::Rescan).unwrap();
        a.send(&BrokerCommand::Reload).unwrap();
        assert_eq!(b.recv::<BrokerCommand>().unwrap(), Some(BrokerCommand::Rescan));
        assert_eq!(b.recv::<BrokerCommand>().unwrap(), Some(BrokerCommand::Reload));
    }

    #[test]
    fn a_closed_end_reads_as_none() {
        let (a, b) = Channel::pair().unwrap();
        drop(a);
        assert_eq!(b.recv::<BrokerCommand>().unwrap(), None);
    }

    #[test]
    fn an_oversized_packet_is_refused_whole() {
        let (a, b) = Channel::pair().unwrap();
        a.send_raw(&vec![0u8; MAX_MESSAGE + 100]).unwrap();
        a.send(&BrokerCommand::Reload).unwrap();
        assert!(
            matches!(b.recv::<BrokerCommand>(), Err(ChannelError::Codec(CodecError::TooLarge(n))) if n == MAX_MESSAGE + 100)
        );
        assert_eq!(
            b.recv::<BrokerCommand>().unwrap(),
            Some(BrokerCommand::Reload),
            "the next packet is intact"
        );
    }

    #[test]
    fn a_send_to_a_receiver_that_does_not_read_times_out() {
        let (a, _b) = Channel::pair().unwrap();
        a.set_send_timeout(Some(std::time::Duration::from_millis(50))).unwrap();
        let err = (0..100_000)
            .find_map(|_| a.send(&BrokerCommand::Rescan).err())
            .expect("the queue fills");
        assert!(
            matches!(err, ChannelError::Io(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "{err:?}"
        );
    }

    #[test]
    fn the_peer_is_this_process() {
        let (a, _b) = Channel::pair().unwrap();
        let peer = a.peer().unwrap();
        assert_eq!(peer.uid, rustix::process::getuid().as_raw());
        assert_eq!(peer.pid, std::process::id() as i32);
    }

    #[test]
    fn a_listener_accepts_connections_at_its_path() {
        let dir = std::env::temp_dir().join(format!("vc-proto-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sock");
        let listener = Listener::bind(&path, 0o600).unwrap();
        let client = Channel::connect(&path).unwrap();
        let server = listener.accept().unwrap();
        client
            .send(&BrokerCommand::Hello {
                version: PROTOCOL_VERSION,
            })
            .unwrap();
        assert_eq!(
            server.recv::<BrokerCommand>().unwrap(),
            Some(BrokerCommand::Hello {
                version: PROTOCOL_VERSION
            })
        );
        server.send(&SensorMessage::Overflow).unwrap();
        assert_eq!(client.recv::<SensorMessage>().unwrap(), Some(SensorMessage::Overflow));

        drop(listener);
        let again = Listener::bind(&path, 0o600);
        assert!(again.is_ok(), "a stale socket is replaced: {again:?}");
        drop(again);

        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"not a socket").unwrap();
        assert_eq!(
            Listener::bind(&path, 0o600).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
