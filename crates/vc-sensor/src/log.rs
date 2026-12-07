//! Logging to stderr with sd-daemon(3) priority prefixes, which the journal turns into each line's priority. Nothing
//! more is needed from a process that systemd starts.

use std::fmt;
use std::io::Write;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Error = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
}

pub fn write(level: Level, args: fmt::Arguments<'_>) {
    // One write per line, so lines from a later thread cannot interleave mid-line; a failed log write has nowhere to
    // be reported.
    let line = format!("<{}>{args}\n", level as u8);
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

#[macro_export]
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        $crate::log::write($crate::log::Level::$level, format_args!($($arg)*))
    };
}
