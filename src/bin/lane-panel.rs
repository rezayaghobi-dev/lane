use gtk::prelude::*;
use gtk::{
    Application, ApplicationWindow, Box as GtkBox, Button, ButtonsType, Grid, HeaderBar, Label,
    ListBox, ListBoxRow, MessageDialog, MessageType, Orientation, ResponseType, ScrolledWindow,
    SelectionMode, Separator,
};
use lane::proto::{LinkStatus, ProcRow, Request, Response, Status};
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::time::Duration;

fn debug_enabled() -> bool {
    std::env::var_os("LANE_PANEL_DEBUG").is_some_and(|v| !v.is_empty() && v != "0")
}

fn socket_path() -> String {
    std::env::var("LANE_SOCKET").unwrap_or_else(|_| "/run/lane/laned.sock".to_string())
}

fn request(req: &Request) -> Result<Response, String> {
    let path = socket_path();
    let mut stream = UnixStream::connect(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            format!("laned is not running (no socket at {path})")
        }
        std::io::ErrorKind::PermissionDenied => {
            format!("permission denied on {path}; add your user to the 'lane' group")
        }
        _ => format!("connecting to {path}: {e}"),
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    stream
        .write_all(format!("{line}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut out = String::new();
    reader.read_line(&mut out).map_err(|e| e.to_string())?;
    serde_json::from_str(out.trim()).map_err(|e| format!("bad response from laned: {e}"))
}

fn link_line(name: &str, l: &LinkStatus) -> String {
    format!(
        "{:<8} {:<4} {:<6} {:<18} gw {:<14} table {}\n",
        name,
        if l.up { "up" } else { "down" },
        l.dev.as_deref().unwrap_or("-"),
        l.addr.as_deref().unwrap_or("-"),
        l.gateway.as_deref().unwrap_or("-"),
        l.table
    )
}

fn status_text(s: &Status) -> String {
    let state = if s.idle {
        "idle"
    } else if s.active {
        "active"
    } else {
        "not armed"
    };
    let mut out = format!("lane: {state}\n");
    out.push_str(&link_line("openvpn", &s.openvpn));
    out.push_str(&link_line("direct", &s.direct));
    out.push_str(&format!(
        "{:<8} {:<4} socks {} ({})  redirect {} ({})\n",
        "v2ray",
        if s.v2ray.socks_up && s.v2ray.redirect_up {
            "up"
        } else {
            "down"
        },
        s.v2ray.socks,
        if s.v2ray.socks_up { "ok" } else { "down" },
        s.v2ray.redirect,
        if s.v2ray.redirect_up { "ok" } else { "down" }
    ));
    if s.domain_rules > 0 {
        out.push_str(&format!(
            "dns      {} ({}), {} rule(s)\n",
            s.dns_addr,
            if s.dns_up { "up" } else { "down" },
            s.domain_rules
        ));
    }
    for w in &s.warnings {
        out.push_str(&format!("warning  {w}\n"));
    }
    out
}

struct Ui {
    window: ApplicationWindow,
    status: Label,
    message: Label,
    list: ListBox,
    procs: RefCell<Vec<ProcRow>>,
}

impl Ui {
    fn selected(&self) -> Option<ProcRow> {
        let row = self.list.selected_row()?;
        let index = row.index();
        if index < 0 {
            return None;
        }
        self.procs.borrow().get(index as usize).cloned()
    }

    fn refresh(self: &Rc<Self>) {
        let status = match request(&Request::Status) {
            Ok(Response::Status { status }) => status,
            Ok(Response::Err { error }) => return self.message.set_text(&error),
            Ok(_) => return self.message.set_text("unexpected status response"),
            Err(e) => return self.message.set_text(&e),
        };
        let procs = match request(&Request::Ps) {
            Ok(Response::Ps { procs }) => procs,
            Ok(Response::Err { error }) => return self.message.set_text(&error),
            Ok(_) => return self.message.set_text("unexpected process response"),
            Err(e) => return self.message.set_text(&e),
        };

        self.status.set_text(&status_text(&status));
        let selected_pid = self.selected().map(|p| p.pid);
        let incoming = procs.len();

        for child in self.list.children() {
            self.list.remove(&child);
        }
        self.procs.borrow_mut().clear();

        for p in procs {
            let row = ListBoxRow::new();
            let grid = Grid::new();
            grid.set_column_spacing(24);
            grid.set_margin_start(8);
            grid.set_margin_end(8);
            grid.set_margin_top(5);
            grid.set_margin_bottom(5);
            for (col, text) in [
                p.pid.to_string(),
                p.name.clone(),
                p.lane.clone(),
                p.tcp.to_string(),
                p.udp.to_string(),
            ]
            .iter()
            .enumerate()
            {
                let label = Label::new(Some(text));
                label.set_xalign(0.0);
                if col == 0 {
                    label.set_width_chars(8);
                }
                grid.attach(&label, col as i32, 0, 1, 1);
            }
            row.add(&grid);
            // The row is added to an already visible ListBox, so it is shown by
            // the list; its Grid and Labels were built while the row was still
            // unmapped and would stay hidden, leaving blank rows.
            row.show_all();
            self.list.add(&row);
            self.procs.borrow_mut().push(p);
        }

        if let Some(pid) = selected_pid {
            if let Some(index) = self.procs.borrow().iter().position(|p| p.pid == pid) {
                if let Some(row) = self.list.row_at_index(index as i32) {
                    self.list.select_row(Some(&row));
                }
            }
        }
        self.message.set_text(&format!(
            "{} process(es) with sockets; selecting a row lets you move it",
            self.procs.borrow().len()
        ));
        if debug_enabled() {
            eprintln!(
                "lane-panel: refresh: {incoming} row(s) from laned, {} row(s) in list",
                self.list.children().len()
            );
        }
    }
}

fn apply_lane(ui: &Rc<Ui>, lane: &str) {
    let Some(proc) = ui.selected() else {
        ui.message.set_text("select a process first");
        return;
    };
    let req = Request::Set {
        target: proc.pid.to_string(),
        lane: lane.to_string(),
    };
    match request(&req) {
        Ok(Response::Ok { message, .. }) => {
            ui.message.set_text(&message);
            ui.refresh();
        }
        Ok(Response::Err { error }) => ui.message.set_text(&error),
        Ok(_) => ui.message.set_text("unexpected set response"),
        Err(e) => ui.message.set_text(&e),
    }
}

fn build_ui(app: &Application) {
    if debug_enabled() {
        eprintln!("lane-panel: activating");
    }
    let window = ApplicationWindow::builder()
        .application(app)
        .title("lane")
        .default_width(640)
        .default_height(480)
        .build();

    let header = HeaderBar::new();
    header.set_title(Some("lane"));
    header.set_show_close_button(true);

    let refresh = Button::with_label("Refresh");
    let reset = Button::with_label("Reset");
    header.pack_end(&reset);
    header.pack_end(&refresh);
    window.set_titlebar(Some(&header));

    let status = Label::new(None);
    status.set_xalign(0.0);
    status.set_selectable(true);

    let list = ListBox::new();
    list.set_selection_mode(SelectionMode::Single);
    let scrolled = ScrolledWindow::builder()
        .vexpand(true)
        .min_content_height(180)
        .build();
    scrolled.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
    scrolled.add(&list);

    let message = Label::new(Some("loading..."));
    message.set_xalign(0.0);
    message.set_line_wrap(true);

    let actions = GtkBox::new(Orientation::Horizontal, 6);
    for lane in ["v2ray", "openvpn", "direct"] {
        let button = Button::with_label(lane);
        actions.pack_start(&button, false, false, 0);
    }

    let content = GtkBox::new(Orientation::Vertical, 8);
    content.set_margin_top(12);
    content.set_margin_bottom(12);
    content.set_margin_start(12);
    content.set_margin_end(12);
    content.pack_start(&status, false, false, 0);
    content.pack_start(&Separator::new(Orientation::Horizontal), false, false, 4);
    content.pack_start(&scrolled, true, true, 0);
    content.pack_start(&message, false, false, 0);
    content.pack_start(&actions, false, false, 0);
    window.add(&content);

    let ui = Rc::new(Ui {
        window: window.clone(),
        status,
        message,
        list: list.clone(),
        procs: RefCell::new(Vec::new()),
    });

    {
        let ui = ui.clone();
        refresh.connect_clicked(move |_| ui.refresh());
    }
    {
        let ui = ui.clone();
        reset.connect_clicked(move |_| {
            let dialog = MessageDialog::builder()
                .transient_for(&ui.window)
                .modal(true)
                .message_type(MessageType::Question)
                .buttons(ButtonsType::YesNo)
                .text("Remove all lane rules and idle the daemon?")
                .build();
            let confirmed = dialog.run() == ResponseType::Yes;
            dialog.close();
            if !confirmed {
                return;
            }
            match request(&Request::Reset) {
                Ok(Response::Ok { message, .. }) => {
                    ui.message.set_text(&message);
                    ui.refresh();
                }
                Ok(Response::Err { error }) => ui.message.set_text(&error),
                Ok(_) => ui.message.set_text("unexpected reset response"),
                Err(e) => ui.message.set_text(&e),
            }
        });
    }
    for (button, lane) in actions.children().iter().zip(["v2ray", "openvpn", "direct"]) {
        let button = button.clone().downcast::<Button>().expect("lane button");
        let ui = ui.clone();
        let lane = lane.to_string();
        button.connect_clicked(move |_| apply_lane(&ui, &lane));
    }
    {
        let ui = ui.clone();
        list.connect_row_selected(move |_, row| {
            let Some(row) = row else { return };
            let index = row.index();
            if let Some(p) = ui.procs.borrow().get(index as usize) {
                ui.message.set_text(&format!(
                    "selected pid {} ({}) in {}",
                    p.pid, p.name, p.lane
                ));
            }
        });
    }

    window.show_all();
    if debug_enabled() {
        eprintln!("lane-panel: window shown");
    }
    ui.refresh();
    gtk::glib::timeout_add_seconds_local(3, move || {
        ui.refresh();
        gtk::glib::ControlFlow::Continue
    });
}

fn main() {
    if debug_enabled() {
        eprintln!("lane-panel: starting (socket {})", socket_path());
    }
    let app = Application::builder()
        .application_id("ir.lane.Panel")
        .build();
    app.connect_activate(build_ui);
    app.run();
}
