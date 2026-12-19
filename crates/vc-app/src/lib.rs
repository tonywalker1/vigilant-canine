//! `vigilant-canine`, the GTK app (`docs/architecture.md`, "the GTK app"): whether anything on this computer needs
//! attention, each alert in full, and acknowledging it. It talks only to the local broker, over D-Bus, and holds
//! nothing of its own.

pub mod alert_page;
pub mod client;
pub mod model;
pub mod window;

use gtk::gio;

pub use vc_api::APP_ID;

/// Registers the compiled templates. Call once, before the first window.
pub fn init() {
    gio::resources_register_include!("vc-app.gresource").expect("the templates are built in");
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::APP_ID;

    /// GNOME finds the app's entry, and so opens it from a notification, by the app ID alone.
    #[test]
    fn the_desktop_entry_and_icon_are_named_by_the_app_id() {
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data");
        let entry = std::fs::read_to_string(data.join(format!("{APP_ID}.desktop"))).unwrap();
        assert!(entry.lines().any(|l| l == format!("Icon={APP_ID}")), "{entry}");
        assert!(entry.lines().any(|l| l == "Exec=vigilant-canine"), "{entry}");
        assert!(data.join(format!("icons/hicolor/scalable/apps/{APP_ID}.svg")).exists());
    }
}
