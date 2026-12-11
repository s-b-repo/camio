//! Browser profile & persona management (plan §11 "Profiles and MCP coverage",
//! §7.3 "Empty/onboarding states that teach the next action").
//!
//! The managed browser's identity used to be invisible: the app built a
//! `FingerprintProfile` internally and launched with it, and an operator had no
//! way to see which one, change the OS persona, or generate a blend-in random
//! identity. That made the headline differentiator (plan §6) something you had
//! to take on faith.
//!
//! This surface makes the identity a first-class, inspectable thing:
//!
//! * the **preset** (`stealth` | `hardened` | `balanced` | `off`) with an honest
//!   trade-off line, because `stealth` will break a site that needs WebGL;
//! * the **OS persona**, whose UA / platform / WebGL must agree (a Windows UA
//!   with a macOS platform is itself a tell);
//! * the **persona seed**, which is what makes a random identity reproducible;
//! * a **rendered preview** of the profile actually produced, and the launch
//!   button that uses exactly that profile — never a different one.
//!
//! Everything here is pure state plus rendering: the launch goes through
//! [`crate::browser`]'s existing path, so the profile an operator approves is
//! the profile that starts.

use camio_core::{BrowserOs, FingerprintProfile, Persona, Preset};
use egui::{Color32, RichText, Sense, Vec2};

/// One profile "card" rendered in the rail: a persona, selectable.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProfileChoice {
    /// A fixed OS persona (the deterministic default).
    OsPersona,
    /// A seeded random persona — reproducible, and different every session.
    SeededRandom,
}

/// The pane's state. Kept as data (not egui scratch) so a re-render never
/// forgets which persona the operator picked mid-edit.
#[derive(Clone)]
pub struct ProfilePane {
    pub preset: Preset,
    pub os: BrowserOs,
    pub choice: ProfileChoice,
    pub seed: u64,
    /// The profile the last launch actually used — shown so the operator can
    /// confirm what is running rather than inferring it.
    pub last_launched: Option<String>,
    pub status: String,
}

impl Default for ProfilePane {
    fn default() -> Self {
        ProfilePane {
            preset: Preset::default(),
            os: BrowserOs::Windows,
            choice: ProfileChoice::OsPersona,
            seed: 0,
            last_launched: None,
            status: String::new(),
        }
    }
}

impl ProfilePane {
    /// Build the [`FingerprintProfile`] this pane describes. The one function
    /// both the preview and the launch call, so they cannot disagree.
    pub fn profile(&self) -> FingerprintProfile {
        let (os, seed) = match self.choice {
            ProfileChoice::OsPersona => (Some(self.os), None),
            ProfileChoice::SeededRandom => (None, Some(self.seed)),
        };
        camio_core::profile_for_persona(self.preset, os, seed)
    }

    /// A random, non-reproducible seed. A one-off identity is what "blend in"
    /// means: the same identity twice is a pattern.
    pub fn roll_seed(&mut self) {
        self.seed = camio_core::SplitMix64::from_entropy().next_u64();
    }

    /// The persona the current choice produces, for the preview.
    fn persona(&self) -> Persona {
        self.profile().persona
    }
}

/// Colour for the parity/stealth badge: green when every toggle is on, amber
/// for a partial posture, grey when the policy is off. Mirrors the dashboard's
/// "parity measured" wording (plan §6.4 — never a "you are invisible" claim).
fn posture_color(preset: Preset, dark: bool) -> Color32 {
    if dark {
        match preset {
            Preset::Stealth => Color32::from_rgb(86, 211, 138),
            Preset::Hardened => Color32::from_rgb(131, 188, 255),
            Preset::Balanced => Color32::from_rgb(235, 179, 52),
            Preset::Off => Color32::from_rgb(155, 174, 198),
        }
    } else {
        match preset {
            Preset::Stealth => Color32::from_rgb(17, 118, 63),
            Preset::Hardened => Color32::from_rgb(24, 90, 200),
            Preset::Balanced => Color32::from_rgb(154, 96, 0),
            Preset::Off => Color32::from_rgb(82, 96, 112),
        }
    }
}

/// Draw the profile & persona surface.
///
/// `launch` is called with the profile when the operator presses **Launch**; the
/// caller performs the actual process start and reports back through
/// [`ProfilePane::status`], which keeps this surface render-only and testable.
pub fn ui(
    ui: &mut egui::Ui,
    pane: &mut ProfilePane,
    motion: bool,
    launch: &mut dyn FnMut(&FingerprintProfile) -> String,
) {
    let dark = ui.style().visuals.dark_mode;
    let muted = if dark {
        Color32::from_rgb(155, 174, 198)
    } else {
        Color32::from_rgb(74, 88, 104)
    };
    ui.add_space(6.0);
    ui.label(RichText::new("PROFILES & PERSONAS").small().color(muted));
    ui.label(
        RichText::new("The identity the managed browser and the matched engine share.").weak(),
    );
    ui.add_space(10.0);

    // --- Preset ---------------------------------------------------------
    ui.columns(2, |cols| {
            cols[0].label(RichText::new("Anti-detect preset").strong());
            egui::ComboBox::from_id_salt("profile_preset")
                .selected_text(pane.preset.label())
                .width(160.0)
                .show_ui(&mut cols[0], |ui| {
                    for p in Preset::ALL {
                        ui.selectable_value(&mut pane.preset, p, p.label());
                    }
                });
            // The honest trade-off, next to the choice that creates it. The
            // colour is a function of the theme, not a constant, so the badge
            // stays legible on both light and dark.
            cols[0].label(
                RichText::new(pane.preset.summary())
                    .small()
                    .color(posture_color(pane.preset, dark)),
            );

            // --- Persona source ------------------------------------------------
            cols[1].label(RichText::new("Identity").strong());
            cols[1].horizontal(|ui| {
                ui.selectable_value(
                    &mut pane.choice,
                    ProfileChoice::OsPersona,
                    "OS persona",
                );
                ui.selectable_value(
                    &mut pane.choice,
                    ProfileChoice::SeededRandom,
                    "seeded random",
                );
            });
            match pane.choice {
                ProfileChoice::OsPersona => {
                    egui::ComboBox::from_id_salt("profile_os")
                        .selected_text(pane.os.as_str())
                        .width(120.0)
                        .show_ui(&mut cols[1], |ui| {
                            for os in [BrowserOs::Windows, BrowserOs::Macos, BrowserOs::Linux] {
                                ui.selectable_value(&mut pane.os, os, os.as_str());
                            }
                        });
                    cols[1].label(
                        RichText::new("UA, navigator.platform and WebGL stay consistent for this OS.")
                            .small()
                            .weak(),
                    );
                }
                ProfileChoice::SeededRandom => {
                    cols[1].horizontal(|ui| {
                        ui.label("seed");
                        ui.add(egui::DragValue::new(&mut pane.seed).speed(1.0));
                        if ui.button("roll").on_hover_text("New random identity").clicked() {
                            pane.roll_seed();
                        }
                    });
                    cols[1].label(
                        RichText::new("The same seed reproduces the same identity — share it to re-run a session.")
                            .small()
                            .weak(),
                    );
                }
            }
        });

    ui.add_space(12.0);

    // --- Preview ----------------------------------------------------------
    let profile = pane.profile();
    let persona = pane.persona();
    egui::Frame::none()
            .fill(ui.style().visuals.extreme_bg_color)
            .inner_margin(egui::Margin::same(12.0))
            .rounding(egui::Rounding::same(8.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("PROFILE").strong());
                    ui.label(RichText::new(&profile.name).monospace());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{} policy", pane.preset.label()))
                                .small()
                                .color(posture_color(pane.preset, dark)),
                        );
                    });
                });
                ui.add_space(6.0);
                let rows = [
                    ("user agent", persona.user_agent.clone()),
                    ("platform", persona.platform.clone()),
                    ("locale", persona.locale.clone()),
                    ("timezone", persona.timezone.clone()),
                    (
                        "screen",
                        format!("{}×{}", persona.screen.width, persona.screen.height),
                    ),
                    ("WebGL", persona.webgl_renderer.clone()),
                    ("cores", persona.hardware_concurrency.to_string()),
                    ("memory", format!("{} GiB", persona.device_memory)),
                ];
                for (k, v) in rows {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{k:>11}")).monospace().weak());
                        ui.label(RichText::new(v).monospace());
                    });
                }
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "Parity is measured, not asserted: the fingerprint panel reports what the \
                         matched engine can emulate, and warns when a preset lags the browser build.",
                    )
                    .small()
                    .weak(),
                );
            });

    ui.add_space(14.0);

    // --- Launch ------------------------------------------------------------
    ui.horizontal_wrapped(|ui| {
        if ui
            .button(RichText::new("Launch managed browser").strong())
            .on_hover_text("Opens this exact profile — the preview above is what launches")
            .clicked()
        {
            let res = launch(&profile);
            let lower = res.to_ascii_lowercase();
            let failed = lower.contains("failed")
                || lower.contains("error")
                || lower.contains("not found")
                || lower.contains("no browser")
                || lower.contains("could not");
            if !failed {
                pane.last_launched = Some(profile.name.clone());
            }
            pane.status = res;
        }
        if !pane.status.is_empty() {
            ui.label(RichText::new(&pane.status).small().weak());
        }
    });
    if let Some(name) = &pane.last_launched {
        let ok_col = if dark {
            Color32::from_rgb(86, 211, 138)
        } else {
            Color32::from_rgb(17, 118, 63)
        };
        ui.label(
            RichText::new(format!("last launched: {name}"))
                .small()
                .color(ok_col),
        );
    }

    ui.add_space(16.0);

    // --- Animated posture meter --------------------------------------------
    // A short bar that reads the preset's coverage: it makes the difference
    // between `balanced` and `stealth` visible without reading 24 fields.
    let t = ui.input(|i| (i.time / 2.4).fract() as f32);
    let (label, frac, col) = match pane.preset {
        Preset::Stealth => ("all defenses on", 1.0, posture_color(Preset::Stealth, dark)),
        Preset::Hardened => (
            "maximum protection",
            0.82,
            posture_color(Preset::Hardened, dark),
        ),
        Preset::Balanced => ("balanced", 0.55, posture_color(Preset::Balanced, dark)),
        Preset::Off => ("off", 0.0, posture_color(Preset::Off, dark)),
    };
    ui.label(RichText::new("POSTURE").small().color(muted));
    let desired = Vec2::new(ui.available_width(), 10.0);
    let (rect, _) = ui.allocate_at_least(desired, Sense::hover());
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, 5.0, ui.style().visuals.extreme_bg_color);
    if frac > 0.0 {
        let mut bar = rect;
        bar.set_width(rect.width() * frac);
        painter.rect_filled(bar, 5.0, col.gamma_multiply(0.35));
        if motion {
            let sheen_w = 24.0_f32.min(bar.width());
            let sheen_x = bar.left() + ((bar.width() - sheen_w).max(0.0) * t);
            let head = egui::Rect::from_min_size(
                egui::pos2(sheen_x, bar.top()),
                egui::vec2(sheen_w, bar.height()),
            );
            painter.rect_filled(head, 5.0, col.gamma_multiply(0.55));
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(50));
        }
    }
    ui.label(RichText::new(label).small().color(col));
}
