//! `vigilant-canine`: the app. Opening it a second time raises the window already open.

use adw::prelude::*;
use gtk::glib;
use vc_api::Bus;
use vc_app::APP_ID;
use vc_app::window::Window;

fn main() -> glib::ExitCode {
    vc_app::init();
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(|app| match app.active_window() {
        Some(w) => w.present(),
        None => Window::new(app, Bus::System).present(),
    });
    app.run()
}
