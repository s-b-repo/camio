//! Headless egui support for the app's tests.
//!
//! egui has no window-free harness of its own beyond `Context::run`, and the
//! panel surfaces are methods on [`CamioApp`](super::CamioApp) that need a
//! `Ui`. This helper builds that `Ui` the way egui's own doctests do — a
//! `CentralPanel` under a bare [`egui::Context`] — so a panel's `update` path
//! can be executed for real, without a display, a window, or an event loop.
//!
//! What this proves is narrow and worth stating plainly: the widget *code path*
//! runs and does not panic (no unwrap in a paint callback, no arithmetic that
//! divides by a zero font metric, no index out of bounds on an empty buffer).
//! It does **not** prove anything about pixels, layout quality, or rendered
//! geometry, none of which are observable here — that disposition belongs to
//! F24's GUI review.
//!
//! The default fonts are loaded on purpose (rather than `FontDefinitions::empty()`
//! as egui's own test harness does): a zero-width font would hide exactly the
//! class of bug this helper exists to find.

/// Run `body` inside a headless `CentralPanel`.
#[cfg(test)]
pub(crate) fn run_panel(body: impl FnOnce(&mut egui::Ui)) {
    let ctx = egui::Context::default();
    // `Context::run` takes an `FnMut`, so the one-shot body is held in an Option
    // and taken exactly once rather than moved out of the closure.
    let mut body = Some(body);
    let _ = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(body) = body.take() {
                body(ui);
            }
        });
    });
}
