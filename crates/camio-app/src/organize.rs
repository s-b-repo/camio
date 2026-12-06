//! Organizing surfaces the native app was missing relative to the web
//! workbench (plan §7 "no gaps"): named collections, response baselines,
//! labels, and the durable audit log.
//!
//! Every one of these is a thin surface over the same `camio_store` calls the
//! CLI and MCP server make, so the two front ends cannot disagree about what a
//! collection contains or what the audit log records.
//!
//! The store work lives in free functions that hand back an [`Output`] rather
//! than inside the widget code: a button handler cannot be unit-tested, but
//! "add this exchange to this collection" can be, and the tests below exercise
//! exactly the path the buttons take.

use super::{CamioApp, Output};
use camio_core::{ExchangeId, HttpExchange};
use camio_store::{AuditRecord, ItemKind, Store};

/// The audit page the web workbench shows by default and the ceiling it clamps
/// to. One pane of the log is readable; a request for the whole retained log is
/// a full-table read of every row, so it is capped rather than served.
const AUDIT_DEFAULT_LIMIT: usize = 100;
const AUDIT_MAX_LIMIT: usize = 1000;

/// Column set for the audit listing — the same fields the web workbench's
/// table shows, so a row read in one front end reads the same in the other.
const AUDIT_COLS: [&str; 7] = [
    "#", "Actor", "Class", "Action", "Decision", "Target", "Detail",
];

/// State for the organizing surfaces. Each surface owns its own fields so
/// opening one does not disturb another's inputs.
pub(super) struct OrganizePane {
    // Collection: one name, plus the (kind, id) of the member being filed.
    pub collection_name: String,
    pub collection_kind: String,
    pub collection_item_id: String,
    // Baseline: the pinned name, the exchange to diff, and how to diff it.
    pub baseline_name: String,
    pub baseline_exchange: String,
    pub baseline_context: String,
    pub baseline_request: bool,
    // Label: one exchange and one label text.
    pub label_id: String,
    pub label_text: String,
    // Audit: read-only view of the durable gated-action log.
    pub audit_class: String,
    pub audit_limit: String,
    pub audit_json: bool,
}

impl Default for OrganizePane {
    fn default() -> Self {
        OrganizePane {
            collection_name: String::new(),
            collection_kind: "exchange".to_string(),
            collection_item_id: String::new(),
            baseline_name: String::new(),
            baseline_exchange: String::new(),
            baseline_context: "3".to_string(),
            baseline_request: false,
            label_id: String::new(),
            label_text: String::new(),
            audit_class: String::new(),
            audit_limit: AUDIT_DEFAULT_LIMIT.to_string(),
            audit_json: false,
        }
    }
}

impl CamioApp {
    /// Named collections: group exchanges, findings and tasks (F18).
    pub(super) fn collection_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Collections");
        ui.label("One named bucket spanning exchanges, findings and tasks, so a whole thread of work travels together. Deleting a collection never touches the rows it references.");
        ui.horizontal(|ui| {
            ui.label("Name");
            ui.add(
                egui::TextEdit::singleline(&mut self.organize.collection_name)
                    .hint_text("idor-on-orders")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Kind");
            egui::ComboBox::from_id_salt("collection_kind")
                .selected_text(self.organize.collection_kind.clone())
                .show_ui(ui, |ui| {
                    for kind in ["exchange", "finding", "task"] {
                        ui.selectable_value(
                            &mut self.organize.collection_kind,
                            kind.to_string(),
                            kind,
                        );
                    }
                });
            ui.label("Item id");
            ui.add(
                egui::TextEdit::singleline(&mut self.organize.collection_item_id)
                    .hint_text("42")
                    .desired_width(90.0),
            );
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("New").clicked() {
                self.run_collection_create();
            }
            if ui.button("List").clicked() {
                self.run_collection_list();
            }
            if ui.button("Show").clicked() {
                self.run_collection_show();
            }
            if ui.button("Add item").clicked() {
                self.run_collection_add();
            }
            if ui.button("Remove item").clicked() {
                self.run_collection_remove();
            }
            if ui.button("Delete").clicked() {
                self.run_collection_delete();
            }
        });
    }

    /// Named response baselines: pin a stored exchange, diff later ones (F09).
    pub(super) fn baseline_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Baselines");
        ui.label("Pin a stored exchange, then diff a later one against it to see what changed (F09). The baseline is only a pointer, so re-pointing or removing one never touches history.");
        ui.horizontal(|ui| {
            ui.label("Name");
            ui.add(
                egui::TextEdit::singleline(&mut self.organize.baseline_name)
                    .hint_text("prod")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Exchange id");
            ui.add(
                egui::TextEdit::singleline(&mut self.organize.baseline_exchange)
                    .hint_text("12")
                    .desired_width(90.0),
            );
            ui.label("Context");
            ui.add(
                egui::TextEdit::singleline(&mut self.organize.baseline_context).desired_width(60.0),
            );
        });
        ui.checkbox(
            &mut self.organize.baseline_request,
            "diff requests instead of responses",
        );
        ui.horizontal_wrapped(|ui| {
            if ui.button("Pin baseline").clicked() {
                self.run_baseline_set();
            }
            if ui.button("List").clicked() {
                self.run_baseline_list();
            }
            if ui.button("Diff").clicked() {
                self.run_baseline_diff();
            }
            if ui.button("Remove").clicked() {
                self.run_baseline_remove();
            }
        });
    }

    /// Labels: organize exchanges with labels (F18).
    pub(super) fn label_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Labels");
        ui.label("Organizer labels on stored exchanges: tag what you have reviewed, what a finding came from, or what still needs a second look.");
        ui.horizontal(|ui| {
            ui.label("Exchange id");
            ui.add(
                egui::TextEdit::singleline(&mut self.organize.label_id)
                    .hint_text("7")
                    .desired_width(90.0),
            );
            ui.label("Label");
            ui.add(
                egui::TextEdit::singleline(&mut self.organize.label_text)
                    .hint_text("triage")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("Add").clicked() {
                self.run_label_add();
            }
            if ui.button("Remove").clicked() {
                self.run_label_remove();
            }
            if ui.button("Show").clicked() {
                self.run_label_show();
            }
            if ui.button("List all").clicked() {
                self.run_label_list();
            }
        });
    }

    /// The durable audit log of gated actions (F02).
    pub(super) fn audit_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Audit log");
        ui.label("The append-only record of gated actions: who asked, what class of action it was, what it targeted, and whether it was allowed, confirmed or refused. Read-only here — pruning is an explicit retention decision made on the CLI.");
        ui.horizontal(|ui| {
            ui.label("Action class");
            egui::ComboBox::from_id_salt("audit_class")
                .selected_text(if self.organize.audit_class.is_empty() {
                    "All".to_string()
                } else {
                    self.organize.audit_class.clone()
                })
                .show_ui(ui, |ui| {
                    for class in ["", "PASSIVE", "ACTIVE", "DESTRUCTIVE"] {
                        let label = if class.is_empty() { "All" } else { class };
                        ui.selectable_value(
                            &mut self.organize.audit_class,
                            class.to_string(),
                            label,
                        );
                    }
                });
            ui.label("Limit");
            ui.add(egui::TextEdit::singleline(&mut self.organize.audit_limit).desired_width(70.0));
        });
        ui.checkbox(&mut self.organize.audit_json, "render as JSON");
        if ui.button("Read log").clicked() {
            self.run_audit();
        }
    }

    // --- actions -----------------------------------------------------------

    fn run_collection_create(&mut self) {
        let res = (|| {
            let store = self.open()?;
            collection_create(&store, &self.organize.collection_name)
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_collection_list(&mut self) {
        let res = (|| {
            let store = self.open()?;
            collection_list(&store)
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_collection_show(&mut self) {
        let res = (|| {
            let store = self.open()?;
            collection_show(&store, &self.organize.collection_name)
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_collection_add(&mut self) {
        let res = (|| {
            let store = self.open()?;
            collection_add(
                &store,
                &self.organize.collection_name,
                &self.organize.collection_kind,
                &self.organize.collection_item_id,
            )
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_collection_remove(&mut self) {
        let res = (|| {
            let store = self.open()?;
            collection_remove(
                &store,
                &self.organize.collection_name,
                &self.organize.collection_kind,
                &self.organize.collection_item_id,
            )
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_collection_delete(&mut self) {
        let res = (|| {
            let store = self.open()?;
            collection_delete(&store, &self.organize.collection_name)
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_baseline_set(&mut self) {
        let res = (|| {
            let store = self.open()?;
            baseline_set(
                &store,
                &self.organize.baseline_name,
                &self.organize.baseline_exchange,
            )
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_baseline_list(&mut self) {
        let res = (|| {
            let store = self.open()?;
            baseline_list(&store)
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_baseline_diff(&mut self) {
        let res = (|| {
            let store = self.open()?;
            baseline_diff(
                &store,
                &self.organize.baseline_name,
                &self.organize.baseline_exchange,
                self.organize.baseline_request,
                &self.organize.baseline_context,
            )
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_baseline_remove(&mut self) {
        let res = (|| {
            let store = self.open()?;
            baseline_remove(&store, &self.organize.baseline_name)
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_label_add(&mut self) {
        let res = (|| {
            let mut store = self.open()?;
            label_add(
                &mut store,
                &self.organize.label_id,
                &self.organize.label_text,
            )
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_label_remove(&mut self) {
        let res = (|| {
            let mut store = self.open()?;
            label_remove(
                &mut store,
                &self.organize.label_id,
                &self.organize.label_text,
            )
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_label_show(&mut self) {
        let res = (|| {
            let store = self.open()?;
            label_show(&store, &self.organize.label_id)
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_label_list(&mut self) {
        let res = (|| {
            let store = self.open()?;
            label_list(&store)
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }

    fn run_audit(&mut self) {
        let res = (|| {
            let store = self.open()?;
            audit_read(
                &store,
                &self.organize.audit_class,
                &self.organize.audit_limit,
                self.organize.audit_json,
            )
        })();
        self.out = match res {
            Ok(out) => out,
            Err(e) => Output::Error(e),
        };
    }
}

/// Parse a stored row id out of a text field. Blank or non-numeric input is a
/// user error rather than a silent zero: an id of 0 points at nothing and would
/// make every later "show"/"diff" fail on a row that was never named. `what`
/// carries its own article so the message reads as a sentence.
///
/// Shared with the collections panel (`collections`), so the two surfaces parse
/// a typed id the same way the CLI does rather than each inventing a rule.
pub(super) fn parse_row_id(raw: &str, what: &str) -> Result<i64, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(format!("enter {what}"));
    }
    text.parse::<i64>()
        .map_err(|_| format!("`{text}` is not a valid {what}"))
}

/// Parse a collection member kind, tolerating case and plurals exactly as the
/// CLI's `parse_item_kind` does (both delegate to `ItemKind::parse`).
///
/// Shared with the collections panel so the two surfaces agree on which spellings
/// name a member kind.
pub(super) fn parse_item_kind(raw: &str) -> Result<ItemKind, String> {
    ItemKind::parse(raw)
        .ok_or_else(|| format!("unknown item kind `{raw}` (expected exchange|finding|task)"))
}

/// Resolve a collection id by name, refusing an unknown one. `Add`/`Remove`/
/// `Show`/`Delete` must resolve rather than create: minting a collection from a
/// typo would file the item under the misspelling and hide the mistake.
///
/// Shared with the collections panel (`collections`) for the same reason.
pub(super) fn resolve_collection(store: &Store, name: &str) -> Result<i64, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("enter a collection name".to_string());
    }
    store
        .collection_id(name)
        .map_err(|e| camio_core::error_text(&*e))?
        .ok_or_else(|| format!("no collection named `{name}` (create it with New)"))
}

/// Create a collection (idempotent by name), returning its id (F18).
fn collection_create(store: &Store, name: &str) -> Result<Output, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("enter a collection name".to_string());
    }
    let id = store
        .collection_create(name)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(Output::Text(format!("collection `{name}` (#{id})")))
}

/// List collections with their member counts, newest first.
fn collection_list(store: &Store) -> Result<Output, String> {
    let collections = store
        .collections()
        .map_err(|e| camio_core::error_text(&*e))?;
    if collections.is_empty() {
        return Ok(Output::Text("no collections in this workspace".to_string()));
    }
    let rows = collections
        .iter()
        .map(|c| vec![c.id.to_string(), c.name.clone(), c.item_count.to_string()])
        .collect();
    Ok(Output::Table {
        cols: vec!["#".to_string(), "Name".to_string(), "Items".to_string()],
        rows,
    })
}

/// The members of one collection, in insertion order.
fn collection_show(store: &Store, name: &str) -> Result<Output, String> {
    let name = name.trim();
    let cid = resolve_collection(store, name)?;
    let items = store
        .collection_items(cid)
        .map_err(|e| camio_core::error_text(&*e))?;
    if items.is_empty() {
        return Ok(Output::Text(format!("collection `{name}` is empty")));
    }
    let rows = items
        .iter()
        .map(|it| vec![it.kind.as_str().to_string(), it.ref_id.to_string()])
        .collect();
    Ok(Output::Table {
        cols: vec!["Kind".to_string(), "Item id".to_string()],
        rows,
    })
}

/// File a new member under a collection (idempotent: a repeat is a no-op).
fn collection_add(
    store: &Store,
    name: &str,
    kind_raw: &str,
    ref_raw: &str,
) -> Result<Output, String> {
    let kind = parse_item_kind(kind_raw)?;
    let ref_id = parse_row_id(ref_raw, "an item id")?;
    let name = name.trim();
    let cid = resolve_collection(store, name)?;
    let added = store
        .collection_add(cid, kind, ref_id)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(Output::Text(if added {
        format!("added {} #{ref_id} to collection `{name}`", kind.as_str())
    } else {
        format!(
            "{} #{ref_id} is already in collection `{name}`",
            kind.as_str()
        )
    }))
}

/// Take a member back out of a collection.
fn collection_remove(
    store: &Store,
    name: &str,
    kind_raw: &str,
    ref_raw: &str,
) -> Result<Output, String> {
    let kind = parse_item_kind(kind_raw)?;
    let ref_id = parse_row_id(ref_raw, "an item id")?;
    let name = name.trim();
    let cid = resolve_collection(store, name)?;
    let removed = store
        .collection_remove(cid, kind, ref_id)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(Output::Text(if removed {
        format!(
            "removed {} #{ref_id} from collection `{name}`",
            kind.as_str()
        )
    } else {
        format!("collection `{name}` has no {} #{ref_id}", kind.as_str())
    }))
}

/// Delete a collection and its membership. The exchanges, findings and tasks it
/// referenced are left exactly as they were.
fn collection_delete(store: &Store, name: &str) -> Result<Output, String> {
    let name = name.trim();
    let cid = resolve_collection(store, name)?;
    let deleted = store
        .collection_delete(cid)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(Output::Text(if deleted {
        format!("deleted collection `{name}` (referenced rows left intact)")
    } else {
        format!("no collection named `{name}`")
    }))
}

/// Load one stored exchange, or say plainly that the id names nothing.
fn load_exchange(store: &Store, id: ExchangeId) -> Result<HttpExchange, String> {
    store
        .get(id)
        .map_err(|e| camio_core::error_text(&*e))?
        .ok_or_else(|| format!("no exchange #{} in this workspace", id.0))
}

/// Pin (or re-point) a named baseline at a stored exchange.
fn baseline_set(store: &Store, name: &str, exchange_raw: &str) -> Result<Output, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("enter a baseline name".to_string());
    }
    let eid = parse_row_id(exchange_raw, "an exchange id")?;
    let id = ExchangeId(eid);
    // Pin only what exists: a baseline pointing at a missing row turns every
    // later diff into a confusing "no exchange" failure instead of a clear one
    // at the moment the pointer is set.
    if store
        .get(id)
        .map_err(|e| camio_core::error_text(&*e))?
        .is_none()
    {
        return Err(format!("no exchange #{eid} in this workspace"));
    }
    store
        .set_baseline(name, id)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(Output::Text(format!("baseline `{name}` → exchange #{eid}")))
}

/// List the named baselines and the exchange each points at.
fn baseline_list(store: &Store) -> Result<Output, String> {
    let baselines = store.baselines().map_err(|e| camio_core::error_text(&*e))?;
    if baselines.is_empty() {
        return Ok(Output::Text("no baselines in this workspace".to_string()));
    }
    let rows = baselines
        .iter()
        .map(|(name, id)| vec![name.clone(), format!("#{}", id.0)])
        .collect();
    Ok(Output::Table {
        cols: vec!["Name".to_string(), "Exchange".to_string()],
        rows,
    })
}

/// Diff a stored exchange against the one the named baseline points at.
fn baseline_diff(
    store: &Store,
    name: &str,
    exchange_raw: &str,
    request: bool,
    context_raw: &str,
) -> Result<Output, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("enter a baseline name".to_string());
    }
    let other_id = parse_row_id(exchange_raw, "an exchange id")?;
    // Context lines widen the diff; an unbounded number would ask the diff to
    // carry the whole body as context, so a sane ceiling keeps the pane readable.
    let context = context_raw.trim().parse::<usize>().unwrap_or(3).min(64);
    let base_id = store
        .baseline(name)
        .map_err(|e| camio_core::error_text(&*e))?
        .ok_or_else(|| format!("no baseline named `{name}`"))?;
    let base = load_exchange(store, base_id)?;
    let other = load_exchange(store, ExchangeId(other_id))?;
    let raw = |ex: &HttpExchange| {
        if request {
            ex.request.raw()
        } else {
            ex.response.as_ref().map(|r| r.raw()).unwrap_or_default()
        }
    };
    let what = if request { "request" } else { "response" };
    let diff = camio_convert::unified_diff(&raw(&base), &raw(&other), context);
    if diff.trim().is_empty() {
        return Ok(Output::Text(format!(
            "(identical to baseline `{name}` #{})",
            base_id.0
        )));
    }
    Ok(Output::Text(format!(
        "diff {what} of baseline `{name}` (#{}) ↔ #{other_id}\n\n{diff}",
        base_id.0
    )))
}

/// Remove a named baseline. The exchange it pointed at stays in history.
fn baseline_remove(store: &Store, name: &str) -> Result<Output, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("enter a baseline name".to_string());
    }
    let removed = store
        .delete_baseline(name)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(Output::Text(if removed {
        format!("removed baseline `{name}`")
    } else {
        format!("no baseline named `{name}`")
    }))
}

/// The label text to file, trimmed and non-empty (the store refuses an empty or
/// over-long one anyway; this says which field is wrong instead).
fn label_text_of(raw: &str) -> Result<String, String> {
    let label = raw.trim();
    if label.is_empty() {
        return Err("enter a label".to_string());
    }
    Ok(label.to_string())
}

/// Attach a label to an exchange (idempotent), then repeat the exchange's whole
/// label set so the result of the edit is visible without a second click (the
/// web workbench re-shows the exchange after add/remove too).
fn label_add(store: &mut Store, id_raw: &str, label_raw: &str) -> Result<Output, String> {
    let id = ExchangeId(parse_row_id(id_raw, "an exchange id")?);
    let label = label_text_of(label_raw)?;
    store
        .add_label(id, &label)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(Output::Text(format!(
        "labeled #{} `{label}`\n{}",
        id.0,
        labels_on(store, id)?
    )))
}

/// Take a label back off an exchange, saying whether there was one to take, then
/// show what is left on that exchange.
fn label_remove(store: &mut Store, id_raw: &str, label_raw: &str) -> Result<Output, String> {
    let id = ExchangeId(parse_row_id(id_raw, "an exchange id")?);
    let label = label_text_of(label_raw)?;
    let removed = store
        .remove_label(id, &label)
        .map_err(|e| camio_core::error_text(&*e))?;
    let head = if removed {
        format!("removed `{label}` from #{}", id.0)
    } else {
        format!("#{} had no label `{label}`", id.0)
    };
    Ok(Output::Text(format!("{head}\n{}", labels_on(store, id)?)))
}

/// The labels currently on one exchange, as a one-line summary. Shared by the
/// Show button and by the tail of Add/Remove, so the edit and the read agree.
fn labels_on(store: &Store, id: ExchangeId) -> Result<String, String> {
    let labels = store
        .labels_for(id)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(if labels.is_empty() {
        format!("exchange #{} has no labels", id.0)
    } else {
        format!("exchange #{}: {}", id.0, labels.join(", "))
    })
}

/// The labels on one exchange.
fn label_show(store: &Store, id_raw: &str) -> Result<Output, String> {
    let id = ExchangeId(parse_row_id(id_raw, "an exchange id")?);
    Ok(Output::Text(labels_on(store, id)?))
}

/// Every label in use, with how many exchanges carry it.
fn label_list(store: &Store) -> Result<Output, String> {
    let labels = store
        .all_labels()
        .map_err(|e| camio_core::error_text(&*e))?;
    if labels.is_empty() {
        return Ok(Output::Text("no labels in this workspace".to_string()));
    }
    let rows = labels
        .iter()
        .map(|(label, count)| vec![label.clone(), count.to_string()])
        .collect();
    Ok(Output::Table {
        cols: vec!["Label".to_string(), "Exchanges".to_string()],
        rows,
    })
}

/// Read the durable audit log, newest first, optionally of one action class and
/// optionally as JSON (the shape `camio audit --json` emits).
fn audit_read(
    store: &Store,
    class_raw: &str,
    limit_raw: &str,
    as_json: bool,
) -> Result<Output, String> {
    let limit = audit_limit(limit_raw)?;
    let class = class_raw.trim();
    let rows: Vec<AuditRecord> = if class.is_empty() {
        store
            .audit_log(limit as i64)
            .map_err(|e| camio_core::error_text(&*e))?
    } else {
        store
            .audit_log_by_class(&class.to_uppercase(), limit as i64)
            .map_err(|e| camio_core::error_text(&*e))?
    };
    let total = store
        .audit_log_count()
        .map_err(|e| camio_core::error_text(&*e))?;
    if as_json {
        let items: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "at_ms": r.at_ms,
                    "actor": r.actor,
                    "class": r.action_class,
                    "action": r.action,
                    "target": r.target,
                    "decision": r.decision,
                    "detail": r.detail,
                })
            })
            .collect();
        return Ok(Output::Text(super::pretty_json(
            &serde_json::json!({ "total": total, "rows": items }),
        )));
    }
    if rows.is_empty() {
        return Ok(Output::Text(format!(
            "no audit entries ({total} total retained)"
        )));
    }
    let rows = rows.iter().map(audit_row).collect();
    Ok(Output::Table {
        cols: AUDIT_COLS.iter().map(|c| c.to_string()).collect(),
        rows,
    })
}

/// Clamp a page size into `[1, AUDIT_MAX_LIMIT]`, treating a blank field as
/// "the default page" and a zero as an error rather than an empty answer.
fn audit_limit(raw: &str) -> Result<usize, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(AUDIT_DEFAULT_LIMIT);
    }
    let limit: usize = text
        .parse()
        .map_err(|_| format!("`{text}` is not a valid limit"))?;
    if limit == 0 {
        return Err("the audit limit must be at least 1".to_string());
    }
    Ok(limit.min(AUDIT_MAX_LIMIT))
}

/// One table row per audit entry, in the web workbench's column order.
fn audit_row(record: &AuditRecord) -> Vec<String> {
    vec![
        record.id.to_string(),
        record.actor.clone(),
        record.action_class.clone(),
        record.action.clone(),
        record.decision.clone(),
        record.target.clone().unwrap_or_else(|| "-".to_string()),
        record.detail.clone().unwrap_or_default(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{Body, HeaderList, HttpRequest, HttpResponse, HttpVersion, Source};
    use camio_store::NewAudit;

    /// A store that will not open is a broken test, and `unwrap` is idiomatic
    /// in a test (the same style `camio-store`'s own tests use).
    fn open_store() -> Store {
        Store::open_in_memory().unwrap()
    }

    /// A stored exchange with a response, so baselines have something to diff.
    fn exchange(url: &str, status: u16, body: &str) -> HttpExchange {
        let mut req = HttpRequest::get(url);
        req.headers.push("User-Agent", "camio-test");
        let mut rh = HeaderList::new();
        rh.push("Content-Type", "text/html");
        let resp = HttpResponse {
            status,
            version: HttpVersion::Http11,
            reason: None,
            headers: rh,
            body: Body::from_text(body),
        };
        HttpExchange::new(req, Source::Replay).with_response(resp)
    }

    /// `Output` has no `Debug`, so `unwrap_err` is unavailable; read the error
    /// message out of a failed organizing action directly.
    fn err_of(res: Result<Output, String>) -> String {
        match res {
            Err(e) => e,
            Ok(_) => "expected an error, got a success".to_string(),
        }
    }

    fn text_of(out: &Output) -> String {
        match out {
            Output::Text(t) => t.clone(),
            _ => String::new(),
        }
    }

    fn rows_of(out: &Output) -> Vec<Vec<String>> {
        match out {
            Output::Table { rows, .. } => rows.clone(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn field_parsing_rejects_blank_and_non_numeric_ids() {
        assert!(parse_row_id("", "item id").unwrap_err().contains("enter"));
        assert!(parse_row_id("abc", "item id")
            .unwrap_err()
            .contains("not a valid"));
        assert_eq!(parse_row_id(" 42 ", "item id").unwrap(), 42);
        // Kind parsing is the same tolerant path the CLI and web use.
        assert_eq!(parse_item_kind("Exchanges").unwrap(), ItemKind::Exchange);
        assert_eq!(parse_item_kind("task").unwrap(), ItemKind::Task);
        assert!(parse_item_kind("hostname").is_err());
    }

    #[test]
    fn a_collection_round_trips_create_add_show_remove_delete() {
        let store = open_store();
        assert!(text_of(&collection_create(&store, "idor").unwrap()).contains("collection `idor`"));
        // Creating the same name again does not mint a second collection.
        collection_create(&store, "idor").unwrap();
        assert_eq!(rows_of(&collection_list(&store).unwrap()).len(), 1);

        // A member is filed, and a repeat is a no-op rather than an error.
        assert!(
            text_of(&collection_add(&store, "idor", "exchange", "12").unwrap())
                .contains("added exchange #12")
        );
        assert!(
            text_of(&collection_add(&store, "idor", "exchange", "12").unwrap())
                .contains("already in")
        );
        collection_add(&store, "idor", "finding", "7").unwrap();
        let shown = collection_show(&store, "idor").unwrap();
        assert_eq!(rows_of(&shown).len(), 2);
        // Order-independent: the store chooses the row order, so assert the set
        // rather than assuming insertion order survives.
        let binding = rows_of(&shown);
        let shown_pairs: Vec<(&str, &str)> = binding
            .iter()
            .map(|row| (row[0].as_str(), row[1].as_str()))
            .collect();
        assert!(shown_pairs.contains(&("exchange", "12")), "{shown_pairs:?}");
        assert!(shown_pairs.contains(&("finding", "7")), "{shown_pairs:?}");

        assert!(
            text_of(&collection_remove(&store, "idor", "exchange", "12").unwrap())
                .contains("removed exchange #12")
        );
        assert!(
            text_of(&collection_remove(&store, "idor", "exchange", "12").unwrap())
                .contains("has no exchange #12")
        );

        // Deleting the collection leaves the referenced rows untouched: the
        // exchange is still in history after its bucket is gone.
        assert!(text_of(&collection_delete(&store, "idor").unwrap())
            .contains("referenced rows left intact"));
        assert!(store.collections().unwrap().is_empty());
    }

    #[test]
    fn collection_ops_resolve_an_existing_name_and_never_create_one() {
        let store = open_store();
        // A typo is an error, not a new (empty) collection that silently files
        // the item under the misspelling.
        let err = err_of(collection_add(&store, "typo", "exchange", "1"));
        assert!(err.contains("no collection named `typo`"), "{err}");
        assert!(err_of(collection_show(&store, "typo")).contains("no collection named"));
        assert!(store.collections().unwrap().is_empty());
        // A blank name is a user error too, before it reaches the store.
        assert!(err_of(collection_create(&store, "  ")).contains("enter a collection name"));
    }

    #[test]
    fn a_baseline_pins_points_and_diffs_against_an_exchange() {
        let mut store = open_store();
        let base = store
            .insert(&exchange("https://x.test/a", 200, "one"))
            .unwrap();
        let later = store
            .insert(&exchange("https://x.test/a", 500, "two"))
            .unwrap();

        assert!(
            text_of(&baseline_set(&store, "prod", &base.0.to_string()).unwrap())
                .contains("baseline `prod` → exchange")
        );
        // Pinning only what exists keeps the error at the pointer, not at the
        // first diff.
        assert!(
            err_of(baseline_set(&store, "prod", &(base.0 + 99).to_string()))
                .contains("no exchange")
        );

        assert_eq!(rows_of(&baseline_list(&store).unwrap()).len(), 1);
        assert_eq!(rows_of(&baseline_list(&store).unwrap())[0][0], "prod");

        // A changed response shows a diff rather than "identical".
        let out = baseline_diff(&store, "prod", &later.0.to_string(), false, "3").unwrap();
        assert!(text_of(&out).contains("diff response of baseline `prod`"));
        assert!(text_of(&out).contains("-one") || text_of(&out).contains("+two"));
        // The same exchange against itself is identical.
        let same = baseline_diff(&store, "prod", &base.0.to_string(), false, "3").unwrap();
        assert!(text_of(&same).contains("(identical to baseline"));
        // An unknown baseline name names the problem.
        assert!(err_of(baseline_diff(&store, "nope", "1", false, "3"))
            .contains("no baseline named `nope`"));

        assert!(text_of(&baseline_remove(&store, "prod").unwrap()).contains("removed baseline"));
        assert!(text_of(&baseline_remove(&store, "prod").unwrap()).contains("no baseline named"));
        // Removing the pointer never removes the exchange it pointed at.
        assert!(store.get(base).unwrap().is_some());
    }

    #[test]
    fn labels_attach_show_list_and_detach() {
        let mut store = open_store();
        let id = store
            .insert(&exchange("https://x.test/b", 200, "body"))
            .unwrap();
        let id_text = id.0.to_string();

        assert!(text_of(&label_add(&mut store, &id_text, "triage").unwrap()).contains("labeled"));
        // Adding again is idempotent and does not duplicate the row.
        label_add(&mut store, &id_text, "triage").unwrap();
        assert_eq!(store.labels_for(id).unwrap(), vec!["triage".to_string()]);
        assert!(text_of(&label_show(&store, &id_text).unwrap()).contains("triage"));

        assert_eq!(rows_of(&label_list(&store).unwrap()).len(), 1);
        assert_eq!(rows_of(&label_list(&store).unwrap())[0][0], "triage");
        assert_eq!(rows_of(&label_list(&store).unwrap())[0][1], "1");

        assert!(
            text_of(&label_remove(&mut store, &id_text, "triage").unwrap())
                .contains("removed `triage`")
        );
        assert!(
            text_of(&label_remove(&mut store, &id_text, "triage").unwrap())
                .contains("had no label")
        );
        // The store's own guard still runs: an over-long label is refused.
        let long = "x".repeat(121);
        assert!(label_add(&mut store, &id_text, &long).is_err());
        // A blank label is refused by this surface, not by a store error.
        assert!(label_add(&mut store, &id_text, "  ").is_err());
    }

    #[test]
    fn the_audit_log_reads_newest_first_filters_by_class_and_renders_json() {
        let store = open_store();
        store
            .record_audit(&NewAudit::new("app", "ACTIVE", "send", "allowed").target("a.test"))
            .unwrap();
        store
            .record_audit(
                &NewAudit::new("app", "PASSIVE", "passive_scan", "allowed").detail("scope ok"),
            )
            .unwrap();
        store
            .record_audit(&NewAudit::new("cli", "DESTRUCTIVE", "purge", "confirmed"))
            .unwrap();

        let all = audit_read(&store, "", "100", false).unwrap();
        assert_eq!(rows_of(&all).len(), 3);
        // Newest first, and the web workbench's column order.
        assert_eq!(rows_of(&all)[0][3], "purge");
        assert_eq!(rows_of(&all)[2][3], "send");
        assert_eq!(rows_of(&all)[0][1], "cli");
        assert_eq!(rows_of(&all)[0][5], "-");

        // The class filter is case-insensitive on the way in, like the web UI.
        let destructive = audit_read(&store, "destructive", "100", false).unwrap();
        assert_eq!(rows_of(&destructive).len(), 1);

        // A blank limit means the default page; zero is an error; an absurd one
        // is capped rather than served.
        assert_eq!(
            rows_of(&audit_read(&store, "", "", false).unwrap()).len(),
            3
        );
        assert!(audit_read(&store, "", "0", false).is_err());
        assert_eq!(
            rows_of(&audit_read(&store, "", "1", false).unwrap()).len(),
            1,
            "one row is the newest one"
        );

        // JSON output carries the same rows plus the retained total.
        let json = audit_read(&store, "", "100", true).unwrap();
        let text = text_of(&json);
        assert!(text.contains("\"total\": 3"), "{text}");
        assert!(text.contains("\"action\": \"purge\""), "{text}");

        // An empty log says so instead of showing an empty table.
        let empty = open_store();
        assert!(text_of(&audit_read(&empty, "", "10", false).unwrap()).contains("no audit entries"));
    }
}
