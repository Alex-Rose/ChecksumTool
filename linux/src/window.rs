//! "Checksum" window, GTK 4 + libadwaita: the Linux counterpart of the
//! Windows window, with the same contents and behaviour. What to show comes
//! from `checksum_core::session`; this module only draws it.
//!
//! * One file: its name, size and four digests, each green when it equals
//!   the clipboard and red when it doesn't. Double-click a value to copy it.
//! * Several files or a folder: a list with the same colours, and "Save
//!   SHA256SUMS".
//! * A checksum list on its own: the files it names, verified, and a summary.
//!
//! Wayland lets only the focused window read the clipboard, so a hash copied
//! elsewhere is checked when the window is next focused (GTK reports the
//! clipboard as changed then). On X11 it's checked at once.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::rc::{Rc, Weak};

use adw::prelude::*;
use checksum_core::session::{
    self, COLUMN_ALGOS, Cell, ColumnKind, Event, Field, Opening, Session, Tone,
};
use gtk::{gdk, gio, glib, pango};

use crate::locale;

/// Also the name of the installed `.desktop` file, which gives the window
/// its name and icon in GNOME.
const APP_ID: &str = "io.github.checksumtool.ChecksumTool";

pub fn run() -> glib::ExitCode {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // The extension runs `checksum-tool -- <paths>`, so that a path starting
    // with "-" is never read as an option.
    if args.first().is_some_and(|a| a == "--") {
        args.remove(0);
    }
    // NON_UNIQUE: every launch opens its own window, as on Windows, and skips
    // the D-Bus round trip a unique application makes at startup.
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(move |app| build(app, &args));
    // The arguments are ours, not GApplication's.
    app.run_with_args::<&str>(&[])
}

enum View {
    Single(Vec<(Field, gtk::Label)>),
    List {
        store: gio::ListStore,
        /// The labels on screen, by (entry id, column): GTK only creates
        /// rows for what's visible, and a row's labels are updated in place.
        bound: Bound,
        columns: usize,
    },
}

type Bound = Rc<RefCell<HashMap<(usize, usize), gtk::Label>>>;

struct Ui {
    /// Borrowed mutably only for short updates, never while GTK may call
    /// back into the list's cell factories (which borrow it to draw).
    session: Rc<RefCell<Session>>,
    window: adw::ApplicationWindow,
    view: View,
    save: gtk::Button,
    summary: gtk::Label,
}

fn build(app: &adw::Application, args: &[OsString]) {
    // Hashing-thread events reach the main loop through this channel.
    let (tx, rx) = async_channel::unbounded::<Event>();
    let mut session = Session::new(locale::grouping(), move |event| {
        let _ = tx.send_blocking(event);
    });
    let inserts = session.open(Opening::from_args(args));
    let verifying = session.is_verifying();
    let session = Rc::new(RefCell::new(session));

    let (view, content) = if session.borrow().is_list() {
        list_view(&session)
    } else {
        single_view()
    };

    let save = gtk::Button::builder()
        .label(session::SAVE_LABEL)
        .sensitive(false)
        .build();
    let summary = gtk::Label::builder()
        .xalign(0.0)
        .hexpand(true)
        .ellipsize(pango::EllipsizeMode::End)
        .build();
    let bottom = gtk::Box::builder()
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(12)
        .margin_end(12)
        .build();
    if verifying {
        bottom.append(&summary);
    } else {
        bottom.append(&save);
    }

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    toolbar.set_content(Some(&content));
    toolbar.add_bottom_bar(&bottom);

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title(session::TITLE)
        .content(&toolbar)
        .build();
    if matches!(view, View::List { .. }) {
        window.set_default_size(1100, 480);
    }

    // Escape closes the window.
    let keys = gtk::ShortcutController::new();
    keys.add_shortcut(gtk::Shortcut::new(
        gtk::ShortcutTrigger::parse_string("Escape"),
        Some(gtk::NamedAction::new("window.close")),
    ));
    window.add_controller(keys);

    let ui = Rc::new(Ui {
        session,
        window: window.clone(),
        view,
        save: save.clone(),
        summary,
    });

    if let View::List { store, .. } = &ui.view {
        for insert in inserts {
            store.insert(insert.row as u32, &glib::BoxedAnyObject::new(insert.id));
        }
    }
    ui.update_status();

    // Hashing progress, applied in batches: whatever has arrived by the time
    // the main loop gets to it is drawn once. This task holds the one strong
    // reference to the state (the hashing thread, and so the channel, live
    // until the process ends); everything else holds a weak one.
    let state = Rc::clone(&ui);
    glib::spawn_future_local(async move {
        let ui = state;
        while let Ok(first) = rx.recv().await {
            let mut ids = Vec::new();
            {
                let mut s = ui.session.borrow_mut();
                ids.extend(s.apply(first));
                while let Ok(event) = rx.try_recv() {
                    ids.extend(s.apply(event));
                }
            }
            ids.dedup();
            for id in ids {
                ui.render(id);
            }
            ui.update_status();
        }
    });

    // The clipboard: now, whenever it changes, and when the window is focused.
    let clipboard = window.clipboard();
    read_clipboard(&Rc::downgrade(&ui), &clipboard);
    let weak = Rc::downgrade(&ui);
    clipboard.connect_changed(move |cb| read_clipboard(&weak, cb));
    let weak = Rc::downgrade(&ui);
    window.connect_is_active_notify(move |w| {
        if w.is_active() {
            read_clipboard(&weak, &w.clipboard());
        }
    });

    let weak = Rc::downgrade(&ui);
    save.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            glib::spawn_future_local(save_sums(ui));
        }
    });

    window.present();
}

/// Reads the clipboard's text into the session; anything that isn't text
/// reads as empty, as on Windows.
fn read_clipboard(ui: &Weak<Ui>, clipboard: &gdk::Clipboard) {
    let ui = ui.clone();
    clipboard.read_text_async(None::<&gio::Cancellable>, move |result| {
        let Some(ui) = ui.upgrade() else { return };
        let text = result.ok().flatten();
        let changed = ui
            .session
            .borrow_mut()
            .set_clipboard(text.as_deref().unwrap_or(""));
        if changed {
            ui.rerender_all();
        }
    });
}

/// Double-clicking `label` copies what `text` returns. The clipboard's
/// change signal then recolours the window.
fn copy_on_double_click(
    label: &gtk::Label,
    text: impl Fn(&gtk::Label) -> Option<String> + 'static,
) {
    let click = gtk::GestureClick::new();
    click.connect_pressed(move |gesture, n_press, _, _| {
        if n_press != 2 {
            return;
        }
        let Some(label) = gesture.widget().and_downcast::<gtk::Label>() else {
            return;
        };
        if let Some(text) = text(&label) {
            label.clipboard().set_text(&text);
        }
    });
    label.add_controller(click);
}

fn set_tone(label: &gtk::Label, tone: Option<Tone>) {
    // Adwaita's colours for these classes follow the light or dark style.
    let (ok, bad) = match tone {
        Some(Tone::Match) => (true, false),
        Some(Tone::Mismatch) => (false, true),
        Some(Tone::Neutral) | None => (false, false),
    };
    for (class, on) in [("success", ok), ("error", bad)] {
        if on {
            label.add_css_class(class);
        } else {
            label.remove_css_class(class);
        }
    }
}

fn show(label: &gtk::Label, cell: &Cell) {
    label.set_text(&cell.text);
    set_tone(label, cell.tone);
}

/// One file: captions and values, digests in monospace. Each digest label
/// is as wide as its digest from the start, so the window doesn't grow as
/// they arrive.
fn single_view() -> (View, gtk::Widget) {
    let grid = gtk::Grid::builder()
        .column_spacing(18)
        .row_spacing(6)
        .margin_top(12)
        .margin_bottom(12)
        .margin_start(18)
        .margin_end(18)
        .build();
    let fields = [Field::Name, Field::Size]
        .into_iter()
        .chain(COLUMN_ALGOS.map(Field::Digest));
    let mut values = Vec::new();
    for (row, field) in fields.enumerate() {
        let caption = gtk::Label::builder()
            .label(field.caption())
            .xalign(0.0)
            .css_classes(["dim-label"])
            .build();
        let value = gtk::Label::builder()
            .label(field.placeholder())
            .xalign(0.0)
            .hexpand(true)
            .build();
        match field {
            Field::Digest(a) => {
                value.add_css_class("monospace");
                value.set_width_chars(session::hex_digits(a) as i32);
            }
            // A long name is shortened rather than widening the window.
            Field::Name => {
                value.set_ellipsize(pango::EllipsizeMode::Middle);
                value.set_max_width_chars(1);
            }
            Field::Size => {}
        }
        copy_on_double_click(&value, |label| Some(label.text().into()));
        grid.attach(&caption, 0, row as i32, 1, 1);
        grid.attach(&value, 1, row as i32, 1, 1);
        values.push((field, value));
    }
    (View::Single(values), grid.upcast())
}

/// Several files: a column view over the session's rows. Each row holds an
/// entry id; a cell reads the session when bound and is updated in place
/// while it stays bound.
fn list_view(session: &Rc<RefCell<Session>>) -> (View, gtk::Widget) {
    let store = gio::ListStore::new::<glib::BoxedAnyObject>();
    let bound: Bound = Rc::default();
    let selection = gtk::SingleSelection::builder()
        .model(&store)
        .autoselect(false)
        .can_unselect(true)
        .build();
    let view = gtk::ColumnView::builder()
        .model(&selection)
        .show_column_separators(true)
        .reorderable(false)
        .build();

    let id_of = |item: &gtk::ListItem| {
        item.item()
            .and_downcast::<glib::BoxedAnyObject>()
            .map(|o| *o.borrow::<usize>())
    };
    let columns = session.borrow().columns();
    let count = columns.len();
    for (col, spec) in columns.into_iter().enumerate() {
        let factory = gtk::SignalListItemFactory::new();
        let s = Rc::clone(session);
        factory.connect_setup(move |_, item| {
            let item = item.downcast_ref::<gtk::ListItem>().expect("a list item");
            let label = gtk::Label::new(None);
            match spec.kind {
                ColumnKind::Name => {
                    label.set_xalign(0.0);
                    label.set_ellipsize(pango::EllipsizeMode::Middle);
                    label.set_width_chars(24);
                }
                ColumnKind::Size => {
                    label.set_xalign(1.0);
                    label.set_width_chars(13);
                }
                ColumnKind::Result => {
                    label.set_xalign(0.0);
                    label.set_width_chars(15);
                }
                ColumnKind::Digest(digits) => {
                    label.set_xalign(0.0);
                    label.add_css_class("monospace");
                    label.set_width_chars(digits as i32);
                }
            }
            let item_ref = item.downgrade();
            let s = Rc::clone(&s);
            copy_on_double_click(&label, move |_| {
                let id = id_of(&item_ref.upgrade()?)?;
                s.borrow().copy_text(id, col)
            });
            item.set_child(Some(&label));
        });
        let (s, b) = (Rc::clone(session), Rc::clone(&bound));
        factory.connect_bind(move |_, item| {
            let item = item.downcast_ref::<gtk::ListItem>().expect("a list item");
            let (Some(id), Some(label)) = (id_of(item), item.child().and_downcast::<gtk::Label>())
            else {
                return;
            };
            show_cell(&s.borrow(), id, col, &label);
            b.borrow_mut().insert((id, col), label);
        });
        let b = Rc::clone(&bound);
        factory.connect_unbind(move |_, item| {
            let item = item.downcast_ref::<gtk::ListItem>().expect("a list item");
            if let (Some(id), Some(label)) = (id_of(item), item.child()) {
                let mut b = b.borrow_mut();
                // Only if no other row took the label's place meanwhile.
                if b.get(&(id, col)).is_some_and(|l| *l == label) {
                    b.remove(&(id, col));
                }
            }
        });
        let column = gtk::ColumnViewColumn::builder()
            .title(&spec.title)
            .factory(&factory)
            .resizable(true)
            .build();
        view.append_column(&column);
    }

    let scroller = gtk::ScrolledWindow::builder()
        .child(&view)
        .vexpand(true)
        .build();
    let view = View::List {
        store,
        bound,
        columns: count,
    };
    (view, scroller.upcast())
}

fn show_cell(session: &Session, id: usize, col: usize, label: &gtk::Label) {
    let cell = session.cell(id, col);
    if col == 0 {
        label.set_tooltip_text(Some(&cell.text));
    }
    show(label, &cell);
}

impl Ui {
    /// Shows entry `id` in the current view.
    fn render(&self, id: usize) {
        match &self.view {
            View::Single(values) => {
                if id != 0 {
                    return;
                }
                let s = self.session.borrow();
                for (field, label) in values {
                    if let Some(cell) = s.field(*field) {
                        if *field == Field::Name {
                            label.set_tooltip_text(Some(&cell.text));
                        }
                        show(label, &cell);
                    }
                }
            }
            View::List { bound, columns, .. } => {
                let s = self.session.borrow();
                let bound = bound.borrow();
                for col in 0..*columns {
                    if let Some(label) = bound.get(&(id, col)) {
                        show_cell(&s, id, col, label);
                    }
                }
            }
        }
    }

    /// Recolours every digest for a new clipboard.
    fn rerender_all(&self) {
        match &self.view {
            View::Single(_) => self.render(0),
            View::List { bound, .. } => {
                let s = self.session.borrow();
                for (&(id, col), label) in bound.borrow().iter() {
                    show_cell(&s, id, col, label);
                }
            }
        }
    }

    /// Enables "Save SHA256SUMS" once it can save, or updates the summary
    /// when verifying.
    fn update_status(&self) {
        let s = self.session.borrow();
        match s.summary() {
            Some(cell) => show(&self.summary, &cell),
            None => self.save.set_sensitive(s.save_ready()),
        }
    }

    fn alert(&self, text: &str) {
        let dialog = adw::AlertDialog::new(None, Some(text));
        dialog.add_response("ok", "OK");
        dialog.present(Some(&self.window));
    }
}

/// "Save SHA256SUMS": asks before replacing, writes, reports.
async fn save_sums(ui: Rc<Ui>) {
    let Some(plan) = ui.session.borrow().save_plan() else {
        return;
    };
    if plan.exists() {
        let dialog = adw::AlertDialog::new(None, Some(&plan.replace_question()));
        dialog.add_responses(&[("cancel", "Cancel"), ("replace", "Replace")]);
        dialog.set_response_appearance("replace", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        if dialog.choose_future(Some(&ui.window)).await != "replace" {
            return;
        }
    }
    match plan.write() {
        Err(error) => ui.alert(&error),
        Ok(warning) => {
            ui.save.set_label(session::SAVED_LABEL);
            let save = ui.save.clone();
            glib::timeout_add_seconds_local_once(2, move || save.set_label(session::SAVE_LABEL));
            if let Some(warning) = warning {
                ui.alert(&warning);
            }
        }
    }
}
