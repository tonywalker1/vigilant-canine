//! The closed sets that describe an alert, shared by everything that stores or carries one: the broker's store, its
//! D-Bus API, and the link to the hub. Each member has a stable name, used in SQL `CHECK`s and on D-Bus, and a serde
//! form for the hub link, where both ends agree on `hub::PROTOCOL_VERSION` before any of them crosses.

use serde::{Deserialize, Serialize};

/// An enum with a stable name for each member: `ALL`, `as_str` and `parse`.
macro_rules! named {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant,)+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $text,)+
                }
            }

            pub fn parse(s: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == s)
            }
        }
    };
}

named! {
    /// How severe an alert is, least first, so that `max` and comparisons mean what they say.
    #[derive(PartialOrd, Ord)]
    Severity {
        Info => "info",
        Warning => "warning",
        Critical => "critical",
    }
}

named! {
    Category {
        FileIntegrity => "file_integrity",
    }
}

named! {
    Source {
        Fanotify => "fanotify",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_parses_back() {
        for &v in Severity::ALL {
            assert_eq!(Severity::parse(v.as_str()), Some(v));
        }
        for &v in Category::ALL {
            assert_eq!(Category::parse(v.as_str()), Some(v));
        }
        for &v in Source::ALL {
            assert_eq!(Source::parse(v.as_str()), Some(v));
        }
        assert_eq!(Severity::parse("no such thing"), None);
    }

    #[test]
    fn severity_orders_least_first() {
        assert!(Severity::Info < Severity::Warning && Severity::Warning < Severity::Critical);
    }
}
