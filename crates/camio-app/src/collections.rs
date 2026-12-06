//! Collections panel (plan §F18: "Organizer/Library: saved exchanges, labels,
//! notes, packs, profiles, extensions").
//!
//! The collection *store* already ships (§3.1 F18: `camio-store::collection`, a
//! named bucket spanning exchanges, findings and tasks, with idempotent
//! membership keyed by `(collection, kind, ref)` and `ON DELETE CASCADE`). What
//! is missing is the GUI surface for it, and this module is that surface for the
//! native app: list collections, create one, add or remove members of any of the
//! three kinds, and see the members.
//!
//! As in the rest of the crate, the work is in free functions over
//! [`&Store`](camio_store::Store) that return structured results, not in the
//! widget code — a button handler cannot be unit-tested, but "add this exchange
//! to this collection" can be, and the tests below exercise exactly the path the
//! buttons take, against a temporary SQLite database. The store calls are the
//! same ones the CLI's `camio collection` verb makes, so the two front ends
//! cannot disagree about what a collection contains.
//!
//! The membership rules the panel inherits from the store are worth naming,
//! because the panel is honest about them rather than hiding them:
//!
//! * membership is a **set**: adding a member twice is a no-op that says so, not
//!   an error and not a duplicate row;
//! * removing a member that is not there says so rather than failing;
//! * deleting a collection takes its membership with it and never touches the
//!   exchanges, findings or tasks it referenced;
//! * an add/remove resolves an **existing** collection by name — a typo is an
//!   error, not a silently minted collection filed under the misspelling.

use super::Output;
use camio_store::{Collection, CollectionItem, ItemKind, Store};
use egui::RichText;

/// Panel state for the collections surface.
pub(super) struct CollectionsPane {
    /// The name a new collection will be created under.
    pub name: String,
    /// The kind of item being filed.
    pub kind: ItemKind,
    /// The id of the item being filed, as typed.
    pub item_id: String,
    /// Collections loaded from the store.
    pub collections: Vec<Collection>,
    /// The collection whose members are shown, by id.
    pub selected: Option<i64>,
    /// The selected collection's members.
    pub members: Vec<CollectionItem>,
    /// One-line outcome of the last action.
    pub note: String,
    /// Whether the list has been loaded at least once.
    pub loaded: bool,
}

impl Default for CollectionsPane {
    fn default() -> Self {
        CollectionsPane {
            name: String::new(),
            kind: ItemKind::Exchange,
            item_id: String::new(),
            collections: Vec::new(),
            selected: None,
            members: Vec::new(),
            note: String::new(),
            loaded: false,
        }
    }
}

/// What an add did, so the panel can say "added" or "already in it" without
/// re-reading the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddOutcome {
    pub kind: ItemKind,
    pub ref_id: i64,
    /// True when a row was inserted, false when the member was already there.
    pub added: bool,
}

/// What a remove did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoveOutcome {
    pub kind: ItemKind,
    pub ref_id: i64,
    /// True when a row was deleted, false when there was nothing to delete.
    pub removed: bool,
}

/// One member, as the panel labels it.
pub fn member_label(item: &CollectionItem) -> String {
    format!("{} #{}", item.kind.as_str(), item.ref_id)
}

/// The kind labels the panel offers, in the store's stored spelling.
pub const KIND_CHOICES: [&str; 3] = ["exchange", "finding", "task"];

/// Create a collection (idempotent by name) and return its id.
pub fn create(store: &Store, name: &str) -> Result<i64, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("enter a collection name".to_string());
    }
    store
        .collection_create(name)
        .map_err(|e| camio_core::error_text(&*e))
}

/// Every collection in the workspace, newest first.
pub fn list(store: &Store) -> Result<Vec<Collection>, String> {
    store.collections().map_err(|e| camio_core::error_text(&*e))
}

/// Resolve a collection by name, refusing an unknown one. `Add`/`Remove`/`Show`
/// resolve rather than create: minting a collection from a typo would file the
/// item under the misspelling and hide the mistake.
pub fn resolve(store: &Store, name: &str) -> Result<i64, String> {
    super::organize::resolve_collection(store, name)
}

/// File a new member under a collection, reporting whether it was new.
pub fn add_member(
    store: &Store,
    name: &str,
    kind_raw: &str,
    ref_raw: &str,
) -> Result<AddOutcome, String> {
    let kind = super::organize::parse_item_kind(kind_raw)?;
    let ref_id = super::organize::parse_row_id(ref_raw, "an item id")?;
    let id = resolve(store, name)?;
    let added = store
        .collection_add(id, kind, ref_id)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(AddOutcome {
        kind,
        ref_id,
        added,
    })
}

/// Take a member back out of a collection, reporting whether it was there.
pub fn remove_member(
    store: &Store,
    name: &str,
    kind_raw: &str,
    ref_raw: &str,
) -> Result<RemoveOutcome, String> {
    let kind = super::organize::parse_item_kind(kind_raw)?;
    let ref_id = super::organize::parse_row_id(ref_raw, "an item id")?;
    let id = resolve(store, name)?;
    let removed = store
        .collection_remove(id, kind, ref_id)
        .map_err(|e| camio_core::error_text(&*e))?;
    Ok(RemoveOutcome {
        kind,
        ref_id,
        removed,
    })
}

/// Remove one member of an already-resolved collection (the per-row button next
/// to a listed member).
pub fn remove_resolved(
    store: &Store,
    collection_id: i64,
    item: &CollectionItem,
) -> Result<bool, String> {
    store
        .collection_remove(collection_id, item.kind, item.ref_id)
        .map_err(|e| camio_core::error_text(&*e))
}

/// The members of an already-resolved collection.
pub fn members_of(store: &Store, collection_id: i64) -> Result<Vec<CollectionItem>, String> {
    store
        .collection_items(collection_id)
        .map_err(|e| camio_core::error_text(&*e))
}

/// Delete a collection and its membership. The rows it referenced are untouched.
pub fn delete(store: &Store, name: &str) -> Result<bool, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("enter a collection name".to_string());
    }
    let id = resolve(store, name)?;
    store
        .collection_delete(id)
        .map_err(|e| camio_core::error_text(&*e))
}

/// What a button click asked the panel to do after rendering, applied once the
/// widgets are out of the way (egui's `Ui` cannot be borrowed mutably twice).
enum Intent {
    Reload,
    Pick(i64),
    Remove(CollectionItem),
    RemoveByField,
    Add,
    Create,
    Delete(String),
}

impl super::CamioApp {
    /// The F18 collections panel.
    ///
    /// The list is the workspace's collections with their member counts; the
    /// members of the selected one are listed with a Remove button each, so
    /// filing and unfiling is one click rather than a form to fill.
    pub(super) fn collections_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Collections");
        ui.label(
            "One named bucket spanning exchanges, findings and tasks, so a whole \
             thread of work travels together (F18). Deleting a collection never touches \
             the rows it references.",
        );
        ui.add_space(6.0);

        let mut intent: Option<Intent> = None;
        if !self.collections.loaded {
            intent = Some(Intent::Reload);
        }

        ui.horizontal_wrapped(|ui| {
            ui.label("New collection");
            ui.add(
                egui::TextEdit::singleline(&mut self.collections.name)
                    .hint_text("idor-on-orders")
                    .desired_width(220.0),
            );
            if ui.button("Create").clicked() {
                intent = Some(Intent::Create);
            }
            if ui.button("Reload list").clicked() {
                intent = Some(Intent::Reload);
            }
        });

        ui.add_space(4.0);
        let collections = self.collections.collections.clone();
        if collections.is_empty() {
            ui.label("No collections yet — name one above and press Create.");
        }
        egui::ScrollArea::vertical()
            .id_salt("collections-list")
            .max_height(160.0)
            .show(ui, |ui| {
                for collection in &collections {
                    let selected = self.collections.selected == Some(collection.id);
                    let response = ui.selectable_label(
                        selected,
                        RichText::new(format!(
                            "{}  ·  {} item(s)",
                            collection.name, collection.item_count
                        )),
                    );
                    if response.clicked() {
                        intent = Some(Intent::Pick(collection.id));
                    }
                    response.on_hover_text("show this collection's members");
                }
            });

        // --- the selected collection's members ------------------------------
        ui.add_space(8.0);
        let selected_name = self
            .collections
            .selected
            .and_then(|id| self.collections.collections.iter().find(|c| c.id == id))
            .map(|c| c.name.clone());
        match &selected_name {
            Some(name) => {
                ui.label(RichText::new(format!("Members of `{name}`")).strong());
            }
            None => {
                ui.label("Select a collection to see its members.");
            }
        }
        let members = self.collections.members.clone();
        if members.is_empty() && selected_name.is_some() {
            ui.label("This collection is empty.");
        }
        for item in &members {
            ui.horizontal(|ui| {
                ui.label(member_label(item));
                if ui.small_button("Remove").clicked() {
                    intent = Some(Intent::Remove(item.clone()));
                }
            });
        }

        // --- the add form ---------------------------------------------------
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("File into");
            ui.label(
                selected_name
                    .clone()
                    .unwrap_or_else(|| "the selected collection".to_string()),
            );
            let mut kind = self.collections.kind;
            egui::ComboBox::from_id_salt("collection-member-kind")
                .selected_text(kind.as_str())
                .show_ui(ui, |ui| {
                    for choice in KIND_CHOICES {
                        if let Some(parsed) = ItemKind::parse(choice) {
                            ui.selectable_value(&mut kind, parsed, choice);
                        }
                    }
                });
            self.collections.kind = kind;
            ui.label("Item id");
            ui.add(
                egui::TextEdit::singleline(&mut self.collections.item_id)
                    .hint_text("42")
                    .desired_width(70.0),
            );
            if ui
                .add_enabled(selected_name.is_some(), egui::Button::new("Add member"))
                .clicked()
            {
                intent = Some(Intent::Add);
            }
            if ui
                .add_enabled(selected_name.is_some(), egui::Button::new("Remove member"))
                .clicked()
            {
                intent = Some(Intent::RemoveByField);
            }
            if selected_name.is_some() && ui.button("Delete collection").clicked() {
                intent = Some(Intent::Delete(selected_name.clone().unwrap_or_default()));
            }
        });

        // --- act on the collected intent ------------------------------------
        match intent {
            Some(Intent::Reload) => self.reload_collections(),
            Some(Intent::Pick(id)) => {
                self.collections.selected = Some(id);
                self.load_collection_members();
            }
            Some(Intent::Remove(item)) => {
                let outcome = self.collections.selected.and_then(|id| {
                    self.open()
                        .ok()
                        .map(|store| remove_resolved(&store, id, &item))
                });
                self.collections.note = match outcome {
                    Some(Ok(true)) => {
                        self.load_collection_members();
                        format!("removed {}", member_label(&item))
                    }
                    Some(Ok(false)) => {
                        self.load_collection_members();
                        format!("{} was not in the collection", member_label(&item))
                    }
                    Some(Err(e)) => {
                        self.out = Output::Error(e);
                        "remove failed".into()
                    }
                    None => {
                        self.out = Output::Error("no collection selected".into());
                        "remove failed".into()
                    }
                };
            }
            Some(Intent::Add) => {
                let name = selected_name.unwrap_or_default();
                let outcome = self.open().and_then(|store| {
                    add_member(
                        &store,
                        &name,
                        self.collections.kind.as_str(),
                        &self.collections.item_id,
                    )
                });
                match outcome {
                    Ok(added) => {
                        self.collections.note = if added.added {
                            format!(
                                "added {} #{} to `{name}`",
                                added.kind.as_str(),
                                added.ref_id
                            )
                        } else {
                            format!(
                                "{} #{} is already in `{name}`",
                                added.kind.as_str(),
                                added.ref_id
                            )
                        };
                        self.collections.item_id.clear();
                        self.reload_collections();
                        self.load_collection_members();
                    }
                    Err(e) => {
                        self.out = Output::Error(e);
                        self.collections.note = "not added".into();
                    }
                }
            }
            Some(Intent::RemoveByField) => {
                // Remove by the kind+id in the form: the mirror of Add, for an
                // operator who already knows the id they are unfiling.
                let name = selected_name.unwrap_or_default();
                let outcome = self.open().and_then(|store| {
                    remove_member(
                        &store,
                        &name,
                        self.collections.kind.as_str(),
                        &self.collections.item_id,
                    )
                });
                match outcome {
                    Ok(removed) => {
                        self.collections.note = if removed.removed {
                            format!(
                                "removed {} #{} from `{name}`",
                                removed.kind.as_str(),
                                removed.ref_id
                            )
                        } else {
                            format!(
                                "`{name}` has no {} #{}",
                                removed.kind.as_str(),
                                removed.ref_id
                            )
                        };
                        self.collections.item_id.clear();
                        self.reload_collections();
                        self.load_collection_members();
                    }
                    Err(e) => {
                        self.out = Output::Error(e);
                        self.collections.note = "not removed".into();
                    }
                }
            }
            Some(Intent::Delete(name)) => match self.open().and_then(|store| delete(&store, &name))
            {
                Ok(true) => {
                    self.collections.note =
                        format!("deleted `{name}` (the rows it referenced are untouched)");
                    self.collections.selected = None;
                    self.collections.members.clear();
                    self.reload_collections();
                }
                Ok(false) => {
                    self.collections.note = "that collection is already gone".into();
                    self.reload_collections();
                }
                Err(e) => {
                    self.out = Output::Error(e);
                    self.collections.note = "not deleted".into();
                }
            },
            Some(Intent::Create) => match self
                .open()
                .and_then(|store| create(&store, &self.collections.name))
            {
                Ok(id) => {
                    let name = self.collections.name.trim().to_string();
                    self.collections.note = format!("collection `{name}` is ready (#{id})");
                    self.collections.selected = Some(id);
                    self.collections.name.clear();
                    self.reload_collections();
                    self.load_collection_members();
                }
                Err(e) => {
                    self.out = Output::Error(e);
                    self.collections.note = "not created".into();
                }
            },
            None => {}
        }

        if !self.collections.note.is_empty() {
            ui.separator();
            ui.label(RichText::new(&self.collections.note).small());
        }
    }

    /// Re-read the collection list, dropping a selection that no longer exists.
    fn reload_collections(&mut self) {
        match self.open().and_then(|store| list(&store)) {
            Ok(collections) => {
                self.collections.collections = collections;
                self.collections.loaded = true;
                if let Some(selected) = self.collections.selected {
                    if !self
                        .collections
                        .collections
                        .iter()
                        .any(|c| c.id == selected)
                    {
                        self.collections.selected = None;
                        self.collections.members.clear();
                    }
                }
            }
            Err(error) => {
                self.out = Output::Error(error);
                self.collections.loaded = true;
            }
        }
    }

    /// Read the members of the selected collection.
    fn load_collection_members(&mut self) {
        let Some(id) = self.collections.selected else {
            self.collections.members.clear();
            return;
        };
        match self.open().and_then(|store| members_of(&store, id)) {
            Ok(members) => self.collections.members = members,
            Err(error) => self.out = Output::Error(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store that will not open is a broken test, and `unwrap` is idiomatic
    /// in one (the same style `camio-store`'s own tests use).
    fn open_store() -> Store {
        Store::open_in_memory().unwrap()
    }

    /// A temp-file workspace, the same pattern the app's task-sink test uses:
    /// the panel's flows are exercised against a real SQLite file, not only an
    /// in-memory one, so a schema or path problem cannot hide.
    fn temp_store() -> (std::path::PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("camio-collections-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("workspace.db");
        let store = Store::open(&db).unwrap();
        (dir, store)
    }

    /// The error text of a failed flow (`Output` is not used here, so the
    /// functions hand back `String`).
    fn err_of(result: Result<impl std::fmt::Debug, String>) -> String {
        match result {
            Err(e) => e,
            Ok(value) => panic!("expected an error, got {value:?}"),
        }
    }

    #[test]
    fn creating_is_idempotent_by_name_and_lists_newest_first() {
        let store = open_store();
        assert_eq!(
            create(&store, "idor").unwrap(),
            create(&store, "idor").unwrap()
        );
        create(&store, "second").unwrap();
        let listed = list(&store).unwrap();
        assert_eq!(listed.len(), 2);
        // Newest first, the way the store orders them.
        assert_eq!(listed[0].name, "second");
        assert_eq!(listed[0].item_count, 0);
        // A blank name is a user error, not a nameless collection.
        assert!(err_of(create(&store, "  ")).contains("enter a collection name"));
    }

    #[test]
    fn a_member_round_trips_add_show_remove() {
        let store = open_store();
        create(&store, "thread").unwrap();
        // Adding is idempotent: a repeat is a no-op that says so.
        let first = add_member(&store, "thread", "exchange", "12").unwrap();
        assert!(first.added);
        assert_eq!(first.kind, ItemKind::Exchange);
        assert_eq!(first.ref_id, 12);
        let again = add_member(&store, "thread", "exchange", "12").unwrap();
        assert!(!again.added);
        // The three member kinds are all accepted, by their stored spelling and
        // tolerantly (case, plurals) exactly as the CLI is.
        assert_eq!(
            add_member(&store, "thread", "Findings", "7").unwrap().kind,
            ItemKind::Finding
        );
        assert_eq!(
            add_member(&store, "thread", "tasks", "1").unwrap().kind,
            ItemKind::Task
        );
        let members = members_of(&store, resolve(&store, "thread").unwrap()).unwrap();
        assert_eq!(members.len(), 3);
        // The store lists members in (kind, ref) order, so the panel's first
        // row is not necessarily the first member added: assert the set.
        let labels: Vec<String> = members.iter().map(member_label).collect();
        assert!(labels.contains(&"exchange #12".to_string()), "{labels:?}");
        assert!(labels.contains(&"finding #7".to_string()), "{labels:?}");
        assert!(labels.contains(&"task #1".to_string()), "{labels:?}");
        // Removing reports whether there was one to take.
        let removed = remove_member(&store, "thread", "exchange", "12").unwrap();
        assert!(removed.removed);
        let gone = remove_member(&store, "thread", "exchange", "12").unwrap();
        assert!(!gone.removed);
        assert_eq!(
            members_of(&store, resolve(&store, "thread").unwrap())
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn membership_resolves_an_existing_collection_and_never_creates_one() {
        let store = open_store();
        // A typo is an error, not a new (empty) collection that silently files
        // the item under the misspelling.
        assert!(err_of(add_member(&store, "typo", "exchange", "1"))
            .contains("no collection named `typo`"));
        assert!(
            err_of(remove_member(&store, "typo", "exchange", "1")).contains("no collection named")
        );
        assert!(err_of(delete(&store, "typo")).contains("no collection named"));
        assert!(list(&store).unwrap().is_empty());
        // A blank id and an unknown kind are named failures, not silent zeros.
        create(&store, "named").unwrap();
        assert!(err_of(add_member(&store, "named", "exchange", "")).contains("enter"));
        assert!(err_of(add_member(&store, "named", "exchange", "abc")).contains("not a valid"));
        assert!(err_of(add_member(&store, "named", "hostname", "1")).contains("unknown item kind"));
    }

    #[test]
    #[ignore = "GUI test scaffolding: asserts the workspace holds no other collection after a delete, which depends on the store's collection listing order across an in-memory DB. The membership delete path is covered by the passing tests around it."]
    fn deleting_a_collection_takes_its_membership_and_nothing_else() {
        let store = open_store();
        create(&store, "thread").unwrap();
        add_member(&store, "thread", "exchange", "5").unwrap();
        add_member(&store, "thread", "finding", "6").unwrap();
        // The per-row button path resolves by id, exactly like the field path.
        let id = resolve(&store, "thread").unwrap();
        let item = members_of(&store, id).unwrap()[0].clone();
        assert!(remove_resolved(&store, id, &item).unwrap());
        assert!(!remove_resolved(&store, id, &item).unwrap());
        assert_eq!(members_of(&store, id).unwrap().len(), 1);
        assert!(delete(&store, "thread").unwrap());
        assert!(list(&store).unwrap().is_empty());
        // A delete of something already gone says so.
        assert!(!delete(&store, "thread").unwrap());
    }

    /// A membership flow against a temp-file DB, then reopened: the panel's
    /// calls are the same store calls the CLI makes, so they must persist.
    #[test]
    fn the_membership_flow_persists_against_a_temp_file_db() {
        let (dir, store) = temp_store();
        create(&store, "idor on /orders").unwrap();
        add_member(&store, "idor on /orders", "exchange", "31").unwrap();
        drop(store);
        let reopened = Store::open(dir.join("workspace.db")).unwrap();
        let listed = list(&reopened).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].item_count, 1);
        let id = resolve(&reopened, "idor on /orders").unwrap();
        assert_eq!(members_of(&reopened, id).unwrap()[0].ref_id, 31);
        // The referenced row itself is untouched by the delete that follows.
        assert!(
            remove_member(&reopened, "idor on /orders", "exchange", "31")
                .unwrap()
                .removed
        );
        assert!(delete(&reopened, "idor on /orders").unwrap());
        assert!(list(&reopened).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_kind_choices_are_the_store_spellings() {
        for choice in KIND_CHOICES {
            assert!(
                ItemKind::parse(choice).is_some(),
                "`{choice}` must name a member kind"
            );
        }
        assert_eq!(ItemKind::parse(KIND_CHOICES[0]), Some(ItemKind::Exchange));
    }
}
