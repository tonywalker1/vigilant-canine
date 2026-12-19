//! The link between a host's broker and the hub (`docs/architecture.md`, "vigilant-canine-hub"): the TLS both ends
//! use (`policy`), the household's certificates (`pki`), messages over a stream (`frame`), and enrolment by a short
//! code (`code`, `enrol`). The messages of the report link itself are `vc_proto::hub`.

pub mod code;
pub mod enrol;
pub mod frame;
pub mod pki;
pub mod policy;
pub mod timed;

/// The default port the hub takes reports on. Unassigned by IANA.
pub const DEFAULT_REPORT_PORT: u16 = 47460;
