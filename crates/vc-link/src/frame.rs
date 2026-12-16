//! Messages over a byte stream: each is a 4-byte big-endian length, then that many bytes of postcard. A length above
//! the limit is refused before anything is read into memory for it.

use std::io::{self, ErrorKind, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;
use vc_proto::message::{CodecError, decode_bounded, encode_bounded};

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    Codec(CodecError),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "{e}"),
            FrameError::Codec(e) => write!(f, "a malformed message: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        FrameError::Io(e)
    }
}

impl From<CodecError> for FrameError {
    fn from(e: CodecError) -> Self {
        FrameError::Codec(e)
    }
}

/// A stream that carries whole messages of at most `max` bytes each.
#[derive(Debug)]
pub struct Framed<S> {
    stream: S,
    max: usize,
}

impl<S: Read + Write> Framed<S> {
    pub fn new(stream: S, max: usize) -> Self {
        Framed { stream, max }
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    pub fn send<T: Serialize>(&mut self, msg: &T) -> Result<(), FrameError> {
        let body = encode_bounded(msg, self.max)?;
        let len = u32::try_from(body.len()).expect("max is far below 4 GiB");
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&body);
        self.stream.write_all(&frame)?;
        self.stream.flush()?;
        Ok(())
    }

    /// The next message, or `None` if the other side closed the stream cleanly between messages.
    pub fn recv<T: DeserializeOwned>(&mut self) -> Result<Option<T>, FrameError> {
        let mut len = [0u8; 4];
        match self.stream.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(len) as usize;
        if len > self.max {
            return Err(CodecError::TooLarge(len).into());
        }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body)?;
        Ok(Some(decode_bounded(&body, self.max)?))
    }

    /// The next message, where the other side closing first is an error.
    pub fn expect<T: DeserializeOwned>(&mut self) -> Result<T, FrameError> {
        self.recv()?
            .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "the other side closed the connection").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A stream whose reads come from `input` and whose writes are kept.
    struct Pipe {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Pipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn framed(input: Vec<u8>, max: usize) -> Framed<Pipe> {
        Framed::new(
            Pipe {
                input: Cursor::new(input),
                output: Vec::new(),
            },
            max,
        )
    }

    #[test]
    fn messages_cross_whole_and_a_clean_close_is_none() {
        let mut a = framed(Vec::new(), 1024);
        a.send(&(7u32, String::from("seven"))).unwrap();
        a.send(&1u8).unwrap();
        let mut b = framed(a.into_inner().output, 1024);
        assert_eq!(b.recv::<(u32, String)>().unwrap(), Some((7, "seven".into())));
        assert_eq!(b.recv::<u8>().unwrap(), Some(1));
        assert_eq!(b.recv::<u8>().unwrap(), None);
    }

    #[test]
    fn an_oversized_length_is_refused_before_reading_the_body() {
        let mut bytes = u32::MAX.to_be_bytes().to_vec();
        bytes.extend_from_slice(b"short");
        let err = framed(bytes, 1024).recv::<u8>().unwrap_err();
        assert!(
            matches!(err, FrameError::Codec(CodecError::TooLarge(n)) if n == u32::MAX as usize),
            "{err}"
        );
    }

    #[test]
    fn a_stream_cut_mid_message_is_an_error_not_a_close() {
        let mut bytes = 10u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(b"abc");
        assert!(matches!(framed(bytes, 1024).recv::<u8>(), Err(FrameError::Io(_))));
    }

    #[test]
    fn a_message_too_large_to_send_is_refused() {
        let mut a = framed(Vec::new(), 8);
        assert!(matches!(
            a.send(&vec![0u8; 100]),
            Err(FrameError::Codec(CodecError::TooLarge(_)))
        ));
        assert!(a.into_inner().output.is_empty(), "nothing was written");
    }
}
