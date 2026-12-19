//! One alert's page: what happened, where and when, what to do, and the Acknowledge button. Acknowledging happens only
//! here, where the whole alert is in view (decided 2026-12-14), never from a notification.

use std::cell::RefCell;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{CompositeTemplate, glib};
use vc_api::WireAlert;

use crate::model;
use crate::window::Window;

mod imp {
    use super::*;

    #[derive(Debug, Default, CompositeTemplate)]
    #[template(resource = "/io/github/tonywalker1/VigilantCanine/ui/alert-page.ui")]
    pub struct AlertPage {
        #[template_child]
        pub summary: TemplateChild<gtk::Label>,
        #[template_child]
        pub severity_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub when_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub path_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub advice_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub advice: TemplateChild<gtk::Label>,
        #[template_child]
        pub acknowledge: TemplateChild<gtk::Button>,
        #[template_child]
        pub acknowledged: TemplateChild<gtk::Label>,
        pub alert: RefCell<Option<WireAlert>>,
        pub window: glib::WeakRef<Window>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AlertPage {
        const NAME: &'static str = "VcAlertPage";
        type Type = super::AlertPage;
        type ParentType = adw::NavigationPage;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl AlertPage {
        #[template_callback]
        fn on_acknowledge(&self) {
            let (Some(window), Some(id)) = (self.window.upgrade(), self.alert.borrow().as_ref().map(|a| a.id)) else {
                return;
            };
            self.acknowledge.set_sensitive(false);
            let page = self.obj().downgrade();
            glib::spawn_future_local(async move {
                let result = window.acknowledge(id).await;
                if let Some(page) = page.upgrade() {
                    page.imp().acknowledge.set_sensitive(true);
                    if result {
                        page.mark_acknowledged();
                    }
                }
            });
        }
    }

    impl ObjectImpl for AlertPage {}
    impl WidgetImpl for AlertPage {}
    impl NavigationPageImpl for AlertPage {}
}

glib::wrapper! {
    pub struct AlertPage(ObjectSubclass<imp::AlertPage>)
        @extends adw::NavigationPage, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl AlertPage {
    pub fn new(window: &Window, alert: WireAlert) -> Self {
        let page: Self = glib::Object::new();
        page.imp().window.set(Some(window));
        page.show(alert);
        page
    }

    /// The alert on this page, if any.
    pub fn id(&self) -> Option<i64> {
        self.imp().alert.borrow().as_ref().map(|a| a.id)
    }

    /// Fills the page from `alert`; called again when a fresh list holds a newer copy of it.
    pub fn show(&self, alert: WireAlert) {
        let imp = self.imp();
        let level = model::level(&alert.severity);
        imp.summary.set_label(&alert.summary);
        imp.severity_row.set_subtitle(&level.label);
        imp.when_row.set_subtitle(&model::when(&alert.created_at));
        match model::path(&alert.path) {
            Some(p) => {
                imp.path_row.set_subtitle(&p);
                imp.path_row.set_visible(true);
            }
            None => imp.path_row.set_visible(false),
        }
        match model::advice(&alert.category) {
            Some(a) => {
                imp.advice.set_label(a);
                imp.advice_group.set_visible(true);
            }
            None => imp.advice_group.set_visible(false),
        }
        imp.acknowledge.set_visible(!alert.acknowledged);
        imp.acknowledged.set_visible(alert.acknowledged);
        imp.alert.replace(Some(alert));
    }

    fn mark_acknowledged(&self) {
        let alert = self.imp().alert.borrow().clone();
        if let Some(mut alert) = alert {
            alert.acknowledged = true;
            self.show(alert);
        }
    }
}
