//! The main window: whether anything on this computer needs attention, and the alerts behind that answer
//! (decided 2026-12-16: the status, then the alerts; a viewer will put a host list in front of the same page).
//!
//! A computer that is not being watched is never said to be well: what is not watched is read with the alerts, and the
//! answer at the top says so.
//!
//! Both are read again whenever the broker raises an alert, says the watching changed, or its name changes hands, so the window follows the
//! broker starting, stopping and restarting without being told. Reads that overlap are run one after another, and
//! cues that arrive during a read cost one more read, not one each.

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{CompositeTemplate, glib};
use vc_api::{Bus, WireAlert, WireHealth};

use crate::alert_page::AlertPage;
use crate::client::{Client, Failure};
use crate::model;

mod imp {
    use super::*;

    #[derive(Debug, Default, CompositeTemplate)]
    #[template(resource = "/io/github/tonywalker1/VigilantCanine/ui/window.ui")]
    pub struct Window {
        #[template_child]
        pub toasts: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub navigation: TemplateChild<adw::NavigationView>,
        #[template_child]
        pub stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub unlock: TemplateChild<gtk::Button>,
        #[template_child]
        pub failed: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub status_icon: TemplateChild<gtk::Image>,
        #[template_child]
        pub headline: TemplateChild<gtk::Label>,
        #[template_child]
        pub detail: TemplateChild<gtk::Label>,
        #[template_child]
        pub host: TemplateChild<gtk::Label>,
        #[template_child]
        pub gaps_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub gaps_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub attention_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub attention_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub earlier_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub earlier_list: TemplateChild<gtk::ListBox>,
        pub bus: OnceCell<Bus>,
        pub client: RefCell<Option<Client>>,
        /// A read is in progress.
        pub reading: Cell<bool>,
        /// Another read was asked for during this one; `Some(true)` if any of those asks may prompt.
        pub again: Cell<Option<bool>>,
        /// The style class on the headline's icon, to take off before the next is put on.
        pub class: Cell<&'static str>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Window {
        const NAME: &'static str = "VcWindow";
        type Type = super::Window;
        type ParentType = adw::ApplicationWindow;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl Window {
        #[template_callback]
        fn on_unlock(&self) {
            self.obj().read(true);
        }

        #[template_callback]
        fn on_retry(&self) {
            // A failure to reach the bus at all leaves no client to read with, so that retry starts over.
            match self.client.borrow().is_some() {
                true => self.obj().read(false),
                false => self.obj().connect(),
            }
        }
    }

    impl ObjectImpl for Window {}
    impl WidgetImpl for Window {}
    impl WindowImpl for Window {}
    impl ApplicationWindowImpl for Window {}
    impl AdwApplicationWindowImpl for Window {}
}

glib::wrapper! {
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gtk::gio::ActionGroup, gtk::gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A window on the broker at `bus`. It starts reading at once.
    pub fn new(app: &adw::Application, bus: Bus) -> Self {
        let window: Self = glib::Object::builder().property("application", app).build();
        let imp = window.imp();
        imp.bus.set(bus).expect("set once, here");
        imp.host.set_label(model::short_host(&glib::host_name()));
        for list in [&*imp.attention_list, &*imp.earlier_list] {
            let w = window.downgrade();
            list.connect_row_activated(move |_, row| {
                if let (Some(w), Some(row)) = (w.upgrade(), row.downcast_ref::<Row>()) {
                    // The alert as the list shows it, read moments ago; each later read refreshes the open page.
                    w.imp().navigation.push(&AlertPage::new(&w, row.alert()));
                }
            });
        }
        window.connect();
        window
    }

    fn connect(&self) {
        let w = self.downgrade();
        glib::spawn_future_local(async move {
            let Some(bus) = w.upgrade().and_then(|w| w.imp().bus.get().cloned()) else {
                return;
            };
            let client = match Client::connect(&bus).await {
                Ok(c) => c,
                Err(e) => return w.upgrade().into_iter().for_each(|w| w.fail(e.clone())),
            };
            let cues = match client.cues().await {
                Ok(c) => c,
                Err(e) => return w.upgrade().into_iter().for_each(|w| w.fail(e.clone())),
            };
            let Some(window) = w.upgrade() else { return };
            window.imp().client.replace(Some(client));
            window.read(false);
            drop(window);
            let mut cues = cues;
            while std::future::poll_fn(|cx| cues.as_mut().poll_next(cx)).await.is_some() {
                match w.upgrade() {
                    Some(window) => window.read(false),
                    None => return,
                }
            }
            // The bus connection is gone, so what is shown would go stale without a word. Try Again starts over.
            if let Some(window) = w.upgrade() {
                window.imp().client.replace(None);
                window.fail(Failure::Failed("The connection to the system bus was lost.".into()));
            }
        });
    }

    /// Reads the alerts and shows them. With `interactive`, polkit may ask for a password; only a click asks that.
    pub fn read(&self, interactive: bool) {
        let imp = self.imp();
        if imp.reading.get() {
            imp.again.set(Some(interactive || imp.again.get().unwrap_or(false)));
            return;
        }
        let Some(client) = imp.client.borrow().clone() else {
            return;
        };
        imp.reading.set(true);
        imp.unlock.set_sensitive(false);
        let w = self.downgrade();
        glib::spawn_future_local(async move {
            let result = client.read(interactive).await;
            let Some(window) = w.upgrade() else { return };
            let imp = window.imp();
            imp.reading.set(false);
            imp.unlock.set_sensitive(true);
            match result {
                Ok((alerts, health)) => window.show(alerts, &health),
                Err(e) => window.fail(e),
            }
            if let Some(interactive) = imp.again.take() {
                window.read(interactive);
            }
        });
    }

    fn fail(&self, failure: Failure) {
        let imp = self.imp();
        let name = match failure {
            Failure::Locked => "locked",
            Failure::Unavailable => "unavailable",
            Failure::Failed(e) => {
                imp.failed.set_description(Some(&glib::markup_escape_text(&e)));
                "failed"
            }
        };
        imp.stack.set_visible_child_name(name);
    }

    fn show(&self, alerts: Vec<WireAlert>, health: &WireHealth) {
        let imp = self.imp();
        let split = model::split(alerts);
        let headline = model::headline(&split.attention, health);
        imp.headline.set_label(&headline.text);
        imp.detail.set_label(headline.detail.as_deref().unwrap_or_default());
        imp.detail.set_visible(headline.detail.is_some());
        imp.status_icon.set_icon_name(Some(headline.icon));
        if !imp.class.get().is_empty() {
            imp.status_icon.remove_css_class(imp.class.get());
        }
        imp.status_icon.add_css_class(headline.class);
        imp.class.set(headline.class);
        let gaps = model::gaps(health);
        imp.gaps_list.remove_all();
        for (title, reason) in &gaps {
            // A configured path and the kernel's words: never markup, as in an alert's row.
            let row = adw::ActionRow::builder().use_markup(false).build();
            row.set_title(title);
            row.set_subtitle(reason);
            imp.gaps_list.append(&row);
        }
        imp.gaps_group.set_visible(!gaps.is_empty());
        for (group, list, alerts) in [
            (&imp.attention_group, &imp.attention_list, &split.attention),
            (&imp.earlier_group, &imp.earlier_list, &split.earlier),
        ] {
            list.remove_all();
            for alert in alerts {
                list.append(&row(alert));
            }
            group.set_visible(!alerts.is_empty());
        }
        // An open alert's page shows the copy just read, so an acknowledgement made elsewhere appears there too.
        if let Some(page) = imp.navigation.visible_page().and_downcast::<AlertPage>()
            && let Some(alert) = split
                .attention
                .iter()
                .chain(&split.earlier)
                .find(|a| Some(a.id) == page.id())
        {
            page.show(alert.clone());
        }
        imp.stack.set_visible_child_name("alerts");
    }

    /// Acknowledges an alert and says whether it was; a refusal is told in a toast.
    pub async fn acknowledge(&self, id: i64) -> bool {
        let Some(client) = self.imp().client.borrow().clone() else {
            return false;
        };
        let result = client.acknowledge(id).await;
        let message = match result {
            Ok(()) => {
                self.read(false);
                return true;
            }
            Err(Failure::Locked) => "Not acknowledged: an administrator's password is needed".to_owned(),
            Err(Failure::Unavailable) => "Not acknowledged: the monitoring service is not running".to_owned(),
            Err(Failure::Failed(e)) => format!("Not acknowledged: {e}"),
        };
        let toast = adw::Toast::new(&glib::markup_escape_text(&message));
        self.imp().toasts.add_toast(toast);
        false
    }
}

/// A row in either list, carrying its alert.
mod row {
    use super::*;

    #[derive(Debug, Default)]
    pub struct Row {
        pub alert: RefCell<Option<WireAlert>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Row {
        const NAME: &'static str = "VcAlertRow";
        type Type = super::Row;
        type ParentType = adw::ActionRow;
    }

    impl ObjectImpl for Row {}
    impl WidgetImpl for Row {}
    impl ListBoxRowImpl for Row {}
    impl PreferencesRowImpl for Row {}
    impl ActionRowImpl for Row {}
}

glib::wrapper! {
    pub struct Row(ObjectSubclass<row::Row>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl Row {
    fn alert(&self) -> WireAlert {
        self.imp().alert.borrow().clone().expect("set when made")
    }
}

fn row(alert: &WireAlert) -> Row {
    let level = model::level(&alert.severity);
    let row: Row = glib::Object::new();
    // A summary is the broker's text, which quotes file names that can hold anything: never markup.
    row.set_use_markup(false);
    row.set_title(&alert.summary);
    row.set_subtitle(&model::subtitle(alert));
    row.set_activatable(true);
    let icon = gtk::Image::from_icon_name(level.icon);
    if let Some(class) = level.class {
        icon.add_css_class(class);
    }
    row.add_prefix(&icon);
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    row.imp().alert.replace(Some(alert.clone()));
    row
}
