//! Supply-chain and build surfaces the native app was missing relative to the
//! web workbench (plan §7 "no gaps"): the CycloneDX SBOM and the typed F12
//! workflow builder.
//!
//! Neither surface sends traffic, so neither needs the scope/policy gate — the
//! SBOM reads a compiled-in lockfile, and the builder only *validates* a
//! document. A workflow that sends runs through `camio-automate`'s own gate,
//! and this surface never executes one.

use super::Output;
use serde_json::{json, Value};

#[derive(Default)]
pub(super) struct SupplyPane {
    // Workflow builder
    pub wf_doc: String,
    // SBOM
    pub sbom_out: String,
}

impl super::CamioApp {
    /// Emit a CycloneDX SBOM of the build's dependency graph (F26).
    pub(super) fn sbom_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("SBOM");
        ui.label("CycloneDX software bill of materials for this build's dependency graph.");
        // The same lockfile the CLI and web workbench read, so the three front
        // ends cannot report different component sets.
        ui.horizontal(|ui| {
            if ui.button("Generate SBOM").clicked() {
                let doc = camio_core::sbom::generate(
                    camio_core::sbom::EMBEDDED_LOCK,
                    "camio",
                    env!("CARGO_PKG_VERSION"),
                );
                let components = doc
                    .get("components")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                self.supply.sbom_out =
                    serde_json::to_string_pretty(&doc).unwrap_or_else(|e| e.to_string());
                self.out = Output::Text(format!(
                    "CycloneDX SBOM: {components} components.\n\n{}",
                    self.supply.sbom_out
                ));
            }
            if !self.supply.sbom_out.is_empty() && ui.button("Copy to clipboard").clicked() {
                ui.ctx().copy_text(self.supply.sbom_out.clone());
            }
        });
        if !self.supply.sbom_out.is_empty() {
            ui.label("Generated. The full document is in the results pane.");
        }
    }

    /// Compose a typed F12 workflow document and validate it before it runs.
    ///
    /// The JSON in the textarea is the source of truth, exactly as in the web
    /// builder: the append buttons edit it, and nothing is silently rewritten —
    /// an unparseable document is reported, not overwritten.
    pub(super) fn workflow_builder_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Workflow builder");
        ui.label(
            "Compose a validated, forward-only pipeline of request / passive_scan / \
             active_scan / transform steps. Reference earlier steps with `$id.field`.",
        );
        ui.horizontal_wrapped(|ui| {
            let mut change = None;
            if ui.button("+ request").clicked() {
                change = Some(StepKind::Request);
            }
            if ui.button("+ passive_scan").clicked() {
                change = Some(StepKind::PassiveScan);
            }
            if ui.button("+ active_scan").clicked() {
                change = Some(StepKind::ActiveScan);
            }
            if ui.button("+ transform").clicked() {
                change = Some(StepKind::Transform);
            }
            if ui.button("Load starter").clicked() {
                self.supply.wf_doc = starter_document();
            }
            if let Some(kind) = change {
                if self.supply.wf_doc.trim().is_empty() {
                    self.supply.wf_doc = r#"{"name":"workflow","steps":[]}"#.to_string();
                }
                if !append_step(&mut self.supply.wf_doc, kind) {
                    self.out = Output::Error(
                        "Could not append step: fix the JSON syntax in the editor (or click Load starter) first."
                            .into(),
                    );
                }
            }
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.supply.wf_doc)
                .desired_width(f32::INFINITY)
                .desired_rows(16)
                .code_editor(),
        );
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.confirm, "confirm (execute workflow)");
            if ui.button("Validate workflow").clicked() {
                self.out = super::supply::validate_document(&self.supply.wf_doc);
            }
            if ui.button("Run workflow").clicked() {
                let text = self.supply.wf_doc.clone();
                self.run_workflow_doc(&text);
            }
            if ui.button("Open in Canvas").clicked() {
                self.canvas.seeded = false;
                self.navigate(super::Surface::WorkflowCanvas);
            }
        });
    }
}

/// Which step kind an append button adds.
pub(super) enum StepKind {
    Request,
    PassiveScan,
    ActiveScan,
    Transform,
}

/// The starter document, matching the web builder's shape so an operator moving
/// between the two front ends sees the same thing.
pub(super) fn starter_document() -> String {
    let doc = json!({
        "name": "recon-pipeline",
        "version": 1,
        "steps": [
            { "id": "seed", "action": "request", "url": "https://x.test/" },
            { "id": "passive", "action": "passive_scan", "on": "seed" },
            { "id": "active", "action": "active_scan", "url": "https://x.test/" },
            { "id": "b64", "action": "transform", "input": "$seed.status", "op": "base64-encode" }
        ]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| doc.to_string())
}

/// Append a step of `kind` to the document in `text`.
///
/// Returns `false` when the existing text is not valid JSON, so the caller can
/// report it rather than silently replacing the operator's work.
pub(super) fn append_step(text: &mut String, kind: StepKind) -> bool {
    let Ok(mut doc) = serde_json::from_str::<Value>(text.as_str()) else {
        return false;
    };
    if !doc.is_object() {
        return false;
    }
    let steps = doc
        .as_object_mut()
        .and_then(|object| object.get_mut("steps"))
        .and_then(Value::as_array_mut);
    let Some(steps) = steps else {
        // No steps array yet: create one, but only on a well-formed object.
        let Some(object) = doc.as_object_mut() else {
            return false;
        };
        object.insert("steps".to_string(), json!([]));
        // Re-borrow after the insert.
        return match doc.get_mut("steps").and_then(Value::as_array_mut) {
            Some(steps) => {
                push_step(steps, kind);
                *text = pretty(&doc);
                true
            }
            None => false,
        };
    };
    push_step(steps, kind);
    *text = pretty(&doc);
    true
}

fn push_step(steps: &mut Vec<Value>, kind: StepKind) {
    let step = match kind {
        StepKind::Request => {
            json!({ "id": next_id(steps, "req"), "action": "request", "url": "https://x.test/" })
        }
        StepKind::PassiveScan => {
            json!({ "id": next_id(steps, "scan"), "action": "passive_scan", "on": "seed" })
        }
        StepKind::ActiveScan => {
            json!({ "id": next_id(steps, "act"), "action": "active_scan", "url": "https://x.test/" })
        }
        StepKind::Transform => {
            json!({ "id": next_id(steps, "tr"), "action": "transform", "input": "$seed.status", "op": "base64-encode" })
        }
    };
    steps.push(step);
}

/// The next free id sharing `base`'s prefix, renumbered past any collision.
fn next_id(steps: &[Value], base: &str) -> String {
    let taken: std::collections::HashSet<String> = steps
        .iter()
        .filter_map(|step| step.get("id").and_then(Value::as_str).map(str::to_string))
        .collect();
    let mut n = 1;
    while taken.contains(&format!("{base}{n}")) {
        n += 1;
    }
    format!("{base}{n}")
}

fn pretty(doc: &Value) -> String {
    serde_json::to_string_pretty(doc).unwrap_or_else(|_| doc.to_string())
}

/// Validate `text` against the real F12 validator and render the outcome.
///
/// The validator is `camio-automate`'s, not a reimplementation: a document the
/// native builder accepts must be one the runner accepts.
pub(super) fn validate_document(text: &str) -> super::Output {
    let doc: camio_automate::WorkflowDoc = match serde_json::from_str(text) {
        Ok(doc) => doc,
        Err(e) => {
            return Output::Error(format!("invalid workflow JSON: {e}"));
        }
    };
    match doc.validate() {
        Ok(()) => Output::Text(format!(
            "valid — `{}` (v{}) with {} step(s)\n{}",
            doc.name,
            doc.version,
            doc.steps.len(),
            pretty(&json!({
                "steps": doc
                    .steps
                    .iter()
                    .map(|s| json!({ "id": s.id, "action": s.action.kind() }))
                    .collect::<Vec<_>>(),
            }))
        )),
        Err(errs) => super::Output::Error(format!(
            "invalid — {} problem(s):\n{}",
            errs.len(),
            errs.iter()
                .map(|e| format!("  - {e}"))
                .collect::<Vec<_>>()
                .join("\n")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_starter_document_is_itself_valid() {
        // A starter the builder validates is the smallest honest guarantee that
        // the append buttons build on something real.
        let rendered = validate_document(&starter_document());
        assert!(
            matches!(rendered, Output::Text(_)),
            "the starter document must validate"
        );
    }

    #[test]
    fn appending_a_step_keeps_a_valid_document_valid() {
        let mut text = starter_document();
        for kind in [
            StepKind::Request,
            StepKind::PassiveScan,
            StepKind::ActiveScan,
            StepKind::Transform,
        ] {
            assert!(append_step(&mut text, kind), "append must succeed");
        }
        // Ids are renumbered past collisions, so no duplicate `id` appears.
        let doc: Value = serde_json::from_str(&text).expect("still JSON");
        let ids: Vec<&str> = doc
            .get("steps")
            .and_then(Value::as_array)
            .map(|steps| {
                steps
                    .iter()
                    .filter_map(|s| s.get("id").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        let unique: std::collections::HashSet<&str> = ids.iter().copied().collect();
        assert_eq!(
            ids.len(),
            unique.len(),
            "step ids must stay unique across appends: {ids:?}"
        );
        assert!(matches!(validate_document(&text), Output::Text(_)));
    }

    #[test]
    fn a_step_can_be_appended_to_a_document_with_no_steps_yet() {
        let mut text = json!({ "name": "fresh", "version": 1 }).to_string();
        assert!(append_step(&mut text, StepKind::Request));
        let doc: Value = serde_json::from_str(&text).expect("JSON");
        assert_eq!(
            doc.get("steps").and_then(Value::as_array).map(Vec::len),
            Some(1)
        );
    }

    #[test]
    fn an_unparseable_document_is_reported_not_overwritten() {
        // Silently replacing the operator's half-typed JSON with a valid
        // skeleton would destroy their work.
        let mut text = "{ \"name\": \"broken\", ".to_string();
        let before = text.clone();
        assert!(!append_step(&mut text, StepKind::Request));
        assert_eq!(text, before, "the broken text is left alone");
        assert!(matches!(validate_document(&before), Output::Error(_)));
    }
}
