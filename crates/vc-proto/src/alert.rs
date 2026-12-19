//! The closed sets that describe an alert, shared by everything that stores or carries one: the broker's store, its
//! D-Bus API, and the link to the hub. Each member has a stable name, used in SQL `CHECK`s, on D-Bus, and on the hub
//! link, where a category or a source travels as that name (`hub::Label`) so that a hub older than its hosts keeps an
//! alert of a kind it has never heard of.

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
pub(crate) use named;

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
        /// Vigilant Canine itself: what it is, or is no longer, able to watch.
        Monitoring => "monitoring",
    }
}

named! {
    Source {
        Fanotify => "fanotify",
        /// The broker, about the host it runs on.
        Broker => "broker",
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
