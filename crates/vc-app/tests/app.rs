//! The app against the real broker on a private "system" bus with a stand-in polkit, drawn on a private Broadway
//! display with a private session bus, so nothing reaches the desktop it is run from. Needs `dbus-daemon` and
//! `gtk4-broadwayd` (Debian: libgtk-4-bin, which libgtk-4-1 brings), and no root.
//!
//! GTK may be initialised once per process, on one thread, so this is one test binary without the usual harness: its
//! main starts the display and the session bus, then runs itself again inside them, where each case runs in turn. A
//! name given on the command line runs only the cases whose names contain it. With `VC_APP_SHOTS` and `VC_APP_SHOT_CMD`
//! set (`World::shot`), the cases also save pictures of what they show, to look at by eye.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use gtk::{gio, glib};
use vc_api::{ACKNOWLEDGE, Bus, READ};
use vc_app::model;
use vc_app::window::Window;
use vc_broker::dbus;
use vc_broker::health::SETTLE;
use vc_broker::service::{self, Input};
use vc_broker::store::Store;
use vc_proto::{Coverage, EntryChange, EventPath, FileChange, Gap, Object, RawPath, SensorMessage};
use vc_testbus::{ALLOW_USER_INTERACTION, Polkit, PrivateBus};

const CHILD: &str = "VC_APP_TEST_CHILD";
/// The loopback port Broadway serves its web page on, set only when pictures are wanted.
const PORT: &str = "VC_APP_TEST_PORT";

type Case = fn(&adw::Application);

/// Each case, by its function's name.
macro_rules! cases {
    ($($case:ident),+ $(,)?) => {
        &[$((stringify!($case), $case as Case)),+]
    };
}

const CASES: &[(&str, Case)] = cases![
    every_icon_is_in_the_theme,
    the_broker_starting_is_noticed,
    an_alert_is_shown_opened_and_acknowledged,
    a_computer_not_watched_is_never_said_to_be_well,
    a_locked_window_prompts_only_on_unlock,
    a_refused_acknowledgement_is_told,
    text_from_the_broker_is_never_markup,
    losing_the_bus_is_told,
];

fn main() {
    // `scripts/vm-test.sh` asks every test binary for its root-only tests alone, as the usual harness understands it.
    if std::env::args().any(|a| a == "--ignored") {
        eprintln!("test result: ok. 0 passed; no case here needs root");
        return;
    }
    if std::env::var_os(CHILD).is_some() {
        return cases();
    }
    let session = PrivateBus::start("app-session");
    let display = Broadway::start();
    let mut child = Command::new(std::env::current_exe().unwrap());
    if std::env::var_os("VC_APP_SHOT_CMD").is_some() {
        child.env(PORT, display.port().to_string());
    }
    let status = child
        .args(std::env::args_os().skip(1))
        .env(CHILD, "1")
        .env("GDK_BACKEND", "broadway")
        .env("BROADWAY_DISPLAY", format!(":{}", display.number))
        .env("DBUS_SESSION_BUS_ADDRESS", &session.address)
        .env("GSETTINGS_BACKEND", "memory")
        .env("GTK_A11Y", "none")
        .env("NO_AT_BRIDGE", "1")
        .env("ADW_DISABLE_PORTAL", "1")
        // A GTK critical is a bug in the app, so it fails the case it happens in.
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DISPLAY")
        .status()
        .unwrap();
    drop(display);
    drop(session);
    std::process::exit(status.code().unwrap_or(1));
}

/// A private Broadway display, for as long as this lives.
struct Broadway {
    daemon: Option<Child>,
    number: u32,
    socket: PathBuf,
}

impl Broadway {
    fn port(&self) -> u32 {
        port(self.number)
    }

    fn start() -> Self {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR is set");
        // Displays in use are skipped: a daemon that cannot have its socket exits at once.
        for number in (100 + std::process::id() % 800..).take(50) {
            let socket = Path::new(&runtime).join(format!("broadway{}.socket", number + 1));
            if socket.exists() {
                continue;
            }
            let mut daemon = Command::new("gtk4-broadwayd")
                .arg(format!(":{number}"))
                .args(["--address", "127.0.0.1", "--port"])
                .arg(port(number).to_string())
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("gtk4-broadwayd runs (Debian: libgtk-4-bin)");
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if socket.exists() {
                    return Broadway {
                        daemon: Some(daemon),
                        number,
                        socket,
                    };
                }
                if daemon.try_wait().unwrap().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = daemon.kill();
            let _ = daemon.wait();
        }
        panic!("no free Broadway display");
    }
}

impl Drop for Broadway {
    fn drop(&mut self) {
        if let Some(d) = &mut self.daemon {
            let _ = d.kill();
            let _ = d.wait();
        }
        // broadwayd leaves its socket behind when killed, and a socket left there takes its display number.
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Where display `number` serves its web page, on loopback; asked for, since broadwayd's default, 8080 plus the
/// display, is a port other software likes.
fn port(number: u32) -> u32 {
    20000 + number
}

fn cases() {
    gtk::init().unwrap();
    adw::init().unwrap();
    vc_app::init();
    // Broadway's frame clock does not run animations here, so a stack's crossfade would stop half way: its new page
    // mapped, so these cases would pass, but the old one still drawn on top in every picture.
    gtk::Settings::default().unwrap().set_gtk_enable_animations(false);
    let app = adw::Application::builder()
        .application_id("io.github.tonywalker1.VigilantCanine.Test")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(None::<&gio::Cancellable>).unwrap();
    let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let mut ran = 0;
    for (name, case) in CASES {
        if filter.as_deref().is_some_and(|f| !name.contains(f)) {
            continue;
        }
        eprintln!("test {name} ...");
        case(&app);
        eprintln!("test {name} ... ok");
        ran += 1;
    }
    eprintln!("test result: ok. {ran} passed");
}

/// The broker and a stand-in polkit on a private system bus, and a window on them.
struct World {
    /// None once `lose_bus` has stopped it.
    system: Option<PrivateBus>,
    polkit: Polkit,
    broker: Option<mpsc::Sender<Input>>,
    window: Window,
}

impl World {
    /// `granted` are the actions this user holds outright, `on_prompt` those granted once a prompt is allowed.
    fn new(app: &adw::Application, test: &str, granted: &[&str], on_prompt: &[&str], broker: bool) -> Self {
        let system = PrivateBus::start(&format!("app-{test}"));
        let polkit = Polkit::serve_with_prompt(&system, granted, on_prompt);
        let mut world = World {
            window: Window::new(app, Bus::Address(system.address.clone())),
            system: Some(system),
            polkit,
            broker: None,
        };
        if broker {
            world.start_broker();
        }
        world.window.present();
        until("the window is shown", || world.window.is_mapped());
        world
    }

    fn start_broker(&mut self) {
        let (input, inputs) = mpsc::channel();
        let (ready, connected) = mpsc::channel();
        let address = self.system.as_ref().unwrap().address.clone();
        let (dbus_input, bus) = (input.clone(), Bus::Address(address));
        std::thread::spawn(move || dbus::run(bus, dbus_input, ready));
        let conn = connected.recv().unwrap().unwrap();
        std::thread::spawn(move || {
            let store = Store::in_memory().unwrap();
            service::serve(&store, inputs, SETTLE, |event| dbus::announce(&conn, event).unwrap()).unwrap();
        });
        self.broker = Some(input);
        self.cover(&[]);
    }

    /// What a sensor watching three places, but for `gaps`, says of itself.
    fn cover(&self, gaps: &[(&str, &str)]) {
        let gaps = gaps
            .iter()
            .map(|(path, reason)| Gap {
                path: RawPath::new(path.as_bytes().to_vec()).unwrap(),
                reason: (*reason).to_owned(),
            })
            .collect();
        self.tell(Input::Sensor(SensorMessage::Coverage(Coverage::new(3, gaps))));
    }

    fn tell(&self, input: Input) {
        self.broker.as_ref().unwrap().send(input).unwrap();
    }

    fn change(&self, path: &[u8]) {
        let msg = SensorMessage::Change(FileChange::Entry {
            change: EntryChange::Written,
            object: Object::File,
            path: EventPath::Resolved(RawPath::new(path.to_vec()).unwrap()),
        });
        self.tell(Input::Sensor(msg));
    }

    /// Stops the system bus under the window.
    fn lose_bus(&mut self) {
        self.system = None;
    }

    /// The flags of every question polkit was asked about `action`.
    fn asked(&self, action: &str) -> Vec<u32> {
        self.polkit
            .asked()
            .into_iter()
            .filter(|a| a.1 == action)
            .map(|a| a.2)
            .collect()
    }

    fn shows(&self, text: &str) -> bool {
        labels(&self.window).iter().any(|l| l.text() == text)
    }

    fn shows_containing(&self, text: &str) -> bool {
        labels(&self.window).iter().any(|l| l.text().contains(text))
    }

    fn wait_for(&self, text: &str) {
        until(format!("{text:?} is shown"), || self.shows(text));
    }

    /// Clicks the button labelled `text`.
    fn click(&self, text: &str) {
        let label = labels(&self.window).into_iter().find(|l| l.text() == text);
        let button = label
            .and_then(|l| ancestor::<gtk::Button>(&l))
            .unwrap_or_else(|| panic!("no button {text:?} is shown"));
        button.emit_clicked();
    }

    /// Opens the alert whose row's title contains `text`.
    fn open(&self, text: &str) {
        let label = labels(&self.window).into_iter().find(|l| l.text().contains(text));
        let row = label
            .and_then(|l| ancestor::<gtk::ListBoxRow>(&l))
            .unwrap_or_else(|| panic!("no row {text:?} is shown"));
        let list = ancestor::<gtk::ListBox>(&row).unwrap();
        list.emit_by_name::<()>("row-activated", &[&row]);
    }

    /// Goes back from an alert's page to the list.
    fn back(&self) {
        // The action the back button uses, activated from a widget on the page; a toast is not on it.
        let on_page = labels(&self.window)
            .into_iter()
            .find(|l| ancestor::<adw::NavigationPage>(l).is_some())
            .expect("a page is shown");
        on_page.activate_action("navigation.pop", None).unwrap();
    }

    /// Saves a picture of the window as `name.png` in `VC_APP_SHOTS`, by running `VC_APP_SHOT_CMD URL PATH`: any
    /// command that saves a picture of a web page, here Broadway's page for this display, served on loopback. The
    /// main loop runs meanwhile, so the app draws for it.
    fn shot(&self, name: &str) {
        let (Some(dir), Some(cmd), Ok(port)) = (
            std::env::var_os("VC_APP_SHOTS"),
            std::env::var_os("VC_APP_SHOT_CMD"),
            std::env::var(PORT),
        ) else {
            return;
        };
        let mut taking = Command::new(cmd)
            .arg(format!("http://127.0.0.1:{port}/"))
            .arg(Path::new(&dir).join(format!("{name}.png")))
            .spawn()
            .expect("VC_APP_SHOT_CMD runs");
        let mut status = None;
        until_within(Duration::from_secs(120), format!("{name} is pictured"), || {
            status = taking.try_wait().unwrap();
            status.is_some()
        });
        assert!(status.unwrap().success(), "VC_APP_SHOT_CMD failed for {name}");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.window.destroy();
    }
}

/// Runs the main loop until `done`, for at most ten seconds.
fn until(what: impl std::fmt::Display, done: impl FnMut() -> bool) {
    until_within(Duration::from_secs(10), what, done)
}

fn until_within(limit: Duration, what: impl std::fmt::Display, mut done: impl FnMut() -> bool) {
    let ctx = glib::MainContext::default();
    let deadline = Instant::now() + limit;
    loop {
        while ctx.iteration(false) {}
        if done() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Every label on screen: mapped, so neither on a hidden stack page nor on a page navigated away from.
fn labels(root: &impl IsA<gtk::Widget>) -> Vec<gtk::Label> {
    let mut found = Vec::new();
    let mut todo = vec![root.clone().upcast::<gtk::Widget>()];
    while let Some(w) = todo.pop() {
        if !w.is_mapped() {
            continue;
        }
        if let Some(l) = w.downcast_ref::<gtk::Label>() {
            found.push(l.clone());
        }
        let mut child = w.first_child();
        while let Some(c) = child {
            child = c.next_sibling();
            todo.push(c);
        }
    }
    found
}

fn ancestor<T: IsA<gtk::Widget>>(w: &impl IsA<gtk::Widget>) -> Option<T> {
    let mut at = w.parent();
    while let Some(p) = at {
        if let Ok(t) = p.clone().downcast::<T>() {
            return Some(t);
        }
        at = p.parent();
    }
    None
}

/// A name the theme lacks draws a placeholder, which no other case would notice.
fn every_icon_is_in_the_theme(_: &adw::Application) {
    let theme = gtk::IconTheme::for_display(&gtk::gdk::Display::default().unwrap());
    let alert = |severity: &str| vc_api::WireAlert {
        id: 1,
        severity: severity.into(),
        category: String::new(),
        source: String::new(),
        path: Vec::new(),
        summary: String::new(),
        acknowledged: false,
        created_at: String::new(),
    };
    let mut icons = vec!["go-next-symbolic"];
    for state in ["watching", "partly", "not_watching"] {
        let health = vc_api::WireHealth {
            state: state.into(),
            unwatched: 0,
            gaps: Vec::new(),
        };
        icons.push(model::headline(&[], &health).icon);
        for s in ["info", "warning", "critical", "unknown"] {
            icons.push(model::level(s).icon);
            icons.push(model::headline(&[alert(s)], &health).icon);
        }
    }
    // The status pages' icons, set in ui/window.blp.
    icons.extend([
        "dialog-warning-symbolic",
        "system-lock-screen-symbolic",
        "dialog-error-symbolic",
    ]);
    let missing: Vec<_> = icons.into_iter().filter(|i| !theme.has_icon(i)).collect();
    assert!(missing.is_empty(), "not in the icon theme: {missing:?}");
}

fn the_broker_starting_is_noticed(app: &adw::Application) {
    let mut w = World::new(app, "starting", &[READ], &[], false);
    w.wait_for("The Monitoring Service Is Not Running");
    w.shot("unavailable");
    w.start_broker();
    w.wait_for("No alerts need attention");
    let host = glib::host_name();
    assert!(w.shows(host.split('.').next().unwrap()), "the window names this host");
}

fn an_alert_is_shown_opened_and_acknowledged(app: &adw::Application) {
    let w = World::new(app, "acknowledged", &[READ, ACKNOWLEDGE], &[], true);
    w.wait_for("No alerts need attention");
    w.shot("clear");
    w.change(b"/etc/passwd");
    w.wait_for("1 alert needs attention");
    assert!(w.shows("Needs Attention") && !w.shows("Earlier"));
    assert!(w.shows_containing("/etc/passwd"));
    w.shot("attention");

    w.open("/etc/passwd");
    w.wait_for("Acknowledge");
    assert!(w.shows("/etc/passwd"), "the file row shows the path");
    assert!(w.shows("What to Do"));
    w.shot("alert");
    w.click("Acknowledge");
    w.wait_for("Acknowledged");
    assert_eq!(
        w.asked(ACKNOWLEDGE),
        [ALLOW_USER_INTERACTION],
        "acknowledging follows a click"
    );

    w.back();
    w.wait_for("No alerts need attention");
    assert!(w.shows("Earlier") && !w.shows("Needs Attention"));
    assert!(w.shows_containing("/etc/passwd"));
}

fn a_computer_not_watched_is_never_said_to_be_well(app: &adw::Application) {
    let w = World::new(app, "not-watched", &[READ], &[], true);
    w.wait_for("No alerts need attention");
    assert!(!w.shows("Not Watched"));

    // The sensor stops; the broker, and with it the app's every other sign of life, goes on.
    w.tell(Input::SensorLost);
    w.wait_for("Files are not being watched");
    assert!(!w.shows_containing("No alerts need attention"));
    assert!(w.shows("Not Watched") && w.shows("Every place"));
    w.shot("not-watched");

    w.cover(&[(
        "/home/<b>u</b>",
        "it is in a btrfs subvolume, which cannot be watched yet",
    )]);
    w.wait_for("Some places are not being watched");
    assert!(w.shows("/home/<b>u</b>"), "named, and not as markup");
    w.shot("partly");
    w.change(b"/etc/passwd");
    w.wait_for("1 alert needs attention");
    assert!(w.shows_containing("Some places are not being watched"));

    w.cover(&[]);
    until("everything is watched", || !w.shows("Not Watched"));
    assert!(!w.shows_containing("not being watched"));
}

fn a_locked_window_prompts_only_on_unlock(app: &adw::Application) {
    let w = World::new(app, "locked", &[], &[READ], true);
    w.wait_for("Alerts Are Locked");
    w.shot("locked");
    // A new alert is a cue to read again, and that read must not prompt either.
    w.change(b"/etc/shadow");
    until("the new alert prompts a second read", || w.asked(READ).len() >= 2);
    assert!(w.shows("Alerts Are Locked"));
    assert!(
        w.asked(READ).iter().all(|f| f & ALLOW_USER_INTERACTION == 0),
        "{:?}",
        w.asked(READ)
    );

    w.click("Unlock…");
    w.wait_for("1 alert needs attention");
    // Kept, as auth_admin_keep keeps it: the next read needs no prompt.
    w.change(b"/etc/group");
    w.wait_for("2 alerts need attention");
    let prompts = w
        .asked(READ)
        .iter()
        .filter(|f| *f & ALLOW_USER_INTERACTION != 0)
        .count();
    assert_eq!(prompts, 1, "{:?}", w.asked(READ));
}

fn a_refused_acknowledgement_is_told(app: &adw::Application) {
    let w = World::new(app, "refused", &[READ], &[], true);
    w.change(b"/etc/passwd");
    w.wait_for("1 alert needs attention");
    w.open("/etc/passwd");
    w.wait_for("Acknowledge");
    w.click("Acknowledge");
    w.wait_for("Not acknowledged: an administrator's password is needed");
    assert!(w.shows("Acknowledge") && !w.shows("Acknowledged"));
    w.back();
    w.wait_for("1 alert needs attention");
}

fn text_from_the_broker_is_never_markup(app: &adw::Application) {
    let w = World::new(app, "markup", &[READ], &[], true);
    let name = "/tmp/<b>x</b> & y";
    w.change(name.as_bytes());
    w.wait_for("1 alert needs attention");
    // GtkLabel's text is what it shows, markup removed; a label reading markup would show `x`, or nothing at all.
    assert!(w.shows_containing("<b>x</b> & y"), "the summary is shown as it came");
    w.open("<b>x</b>");
    w.wait_for(name);
}

fn losing_the_bus_is_told(app: &adw::Application) {
    let mut w = World::new(app, "lost", &[READ], &[], true);
    w.change(b"/etc/passwd");
    w.wait_for("1 alert needs attention");
    w.lose_bus();
    w.wait_for("The connection to the system bus was lost.");
    // With no bus, Try Again connects afresh, and says why that failed too.
    w.click("Try Again");
    until("the new connection fails", || {
        !w.shows("The connection to the system bus was lost.") && w.shows("Alerts Could Not Be Read")
    });
}
