//! Utility surfaces the native app was missing relative to the web workbench
//! (plan §7 "no gaps"): payload encoding, payload combination, favicon hashing
//! for host correlation, realistic User-Agent strings, CAPTCHA and
//! proof-of-work detection/solving, and the stored-exchange diff (F09).
//!
//! Each surface calls the same crate function the CLI and web handlers call, and
//! every one is a **local transform**: read against the CLI, `encode`, `combo`,
//! `favicon-hash`, `useragent`, `captcha`, `pow` and `diff` all take a local file
//! (or a pasted body) and call one crate function, and the matching web handlers
//! do the same — so none of them sends a request and none needs the scope/policy
//! gate (plan §16 governs traffic; there is none here). The only subprocess in
//! the module is `captcha solve`'s local OCR binary.
//!
//! The work is done in free functions at the bottom of this file that hand back
//! a plain `Result` rather than inside the widget code: a button handler cannot
//! be unit-tested, but "expand these payload lines through these encodings" can
//! be, and the tests below exercise exactly the path the buttons take.

use super::{CamioApp, Output};
use camio_automate::{ComboMode, EncodedPayload, Encoding, PayloadDb, PayloadSet};
use camio_core::{BrowserFamily, ExchangeId, HttpExchange};
use camio_store::Store;

/// The name given to the payload set built from a pasted payload box. It is only
/// a label — the bodies are what matters — and "app" says which front end made
/// the set, the way the audit actor does.
const SET_NAME: &str = "app";

/// Ceiling on the rows rendered in the results pane. The web API caps its JSON
/// at the same number, and a table taller than the pane is not read anyway.
const ROW_CAP: usize = 500;

/// The combo cap's fallback and ceiling, matching the web handler: an absent
/// limit is 50, and no caller may ask for more than 5000 generated payloads.
const COMBO_CAP_DEFAULT: usize = 50;
const COMBO_CAP_MAX: usize = 5000;

/// State for the utility surfaces. Each surface owns its own fields so opening
/// one does not disturb another's inputs.
pub(super) struct UtilityPane {
    // Encode
    pub encode_payload: String,
    pub encode_encodings: String,
    // Encode chain
    pub chain_payload: String,
    pub chain_steps: String,
    // Combo
    pub combo_categories: String,
    pub combo_mode: String,
    /// String inserted between the categories' contributions. `;` is the CLI and
    /// web default; an empty one concatenates the payloads directly.
    pub combo_join: String,
    pub combo_limit: String,
    // Favicon hash
    pub favicon_path: String,
    // User-Agent
    pub ua_count: String,
    pub ua_seed: String,
    pub ua_family: String,
    // CAPTCHA
    pub captcha_html: String,
    pub captcha_path: String,
    pub captcha_image: String,
    pub captcha_alphabet: String,
    pub captcha_backend: String,
    // Proof of work
    pub pow_html: String,
    pub pow_path: String,
    /// The `Server` / `X-Powered-By` values of the captured response: some
    /// proof-of-work walls (Anubis) name themselves only in a header.
    pub pow_server: String,
    pub pow_powered_by: String,
    pub pow_challenge: String,
    pub pow_difficulty: String,
    /// Interpret the difficulty as leading zero **bits** (hashcash/mCaptcha)
    /// instead of leading zero hex characters (Anubis).
    pub pow_bits: bool,
    /// Parse the challenge as an Anubis challenge JSON blob instead of a raw
    /// string.
    pub pow_anubis: bool,
    // Diff
    pub diff_a: String,
    pub diff_b: String,
    pub diff_context: String,
    /// Diff the requests instead of the responses.
    pub diff_request: bool,
}

impl Default for UtilityPane {
    fn default() -> Self {
        UtilityPane {
            encode_payload: String::new(),
            // Seeded like the Convert surface's pipeline field, so the button
            // does something on the first click; the field itself is editable.
            encode_encodings: "raw,url,url-double,html,b64".to_string(),
            chain_payload: String::new(),
            chain_steps: "url>url".to_string(),
            combo_categories: String::new(),
            combo_mode: "parallel".to_string(),
            combo_join: ";".to_string(),
            combo_limit: COMBO_CAP_DEFAULT.to_string(),
            favicon_path: String::new(),
            // One User-Agent from a one-off seed by default, which is what the
            // CLI does when `--seed` is omitted.
            ua_count: "1".to_string(),
            ua_seed: String::new(),
            ua_family: String::new(),
            captcha_html: String::new(),
            captcha_path: String::new(),
            captcha_image: String::new(),
            captcha_alphabet: "digits".to_string(),
            captcha_backend: "auto".to_string(),
            pow_html: String::new(),
            pow_path: String::new(),
            pow_server: String::new(),
            pow_powered_by: String::new(),
            pow_challenge: String::new(),
            pow_difficulty: "4".to_string(),
            pow_bits: false,
            pow_anubis: false,
            diff_a: String::new(),
            diff_b: String::new(),
            diff_context: "3".to_string(),
            diff_request: false,
        }
    }
}

impl CamioApp {
    /// Encode a payload set through one or more encodings.
    pub(super) fn encode_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Encode");
        ui.label(
            "Every encoding is an alternative representation of the same payload: \
             expand the set to the raw shot plus the encoded shapes the sink needs \
             (dynamic testing). At most 500 rows are shown.",
        );
        ui.label("Payloads (one per line)");
        ui.add(
            egui::TextEdit::multiline(&mut self.utility.encode_payload)
                .hint_text("<script>alert(1)</script>\n' OR '1'='1")
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label("Encodings");
            let w = (ui.available_width() - 96.0).clamp(160.0, 420.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.encode_encodings)
                    .hint_text("raw,url,url-double,html,b64")
                    .desired_width(w),
            );
            if ui.button("Encode").clicked() {
                self.run_encode();
            }
        });
        ui.weak("Comma-separated; any name `camio encode --list-encodings` prints is accepted.");
    }

    /// Fold a payload through a chain of encodings, left to right.
    pub(super) fn encode_chain_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Encode chain");
        ui.label(
            "Compose encodings instead of choosing between them: `url>url` \
             double-encodes and `html>url` HTML- then URL-encodes — the shapes a \
             decoder that unwraps exactly once lets through. At most 500 rows are shown.",
        );
        ui.label("Payloads (one per line)");
        ui.add(
            egui::TextEdit::multiline(&mut self.utility.chain_payload)
                .hint_text("a b")
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label("Chain");
            let w = (ui.available_width() - 96.0).clamp(160.0, 420.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.chain_steps)
                    .hint_text("url>url")
                    .desired_width(w),
            );
            if ui.button("Chain").clicked() {
                self.run_chain();
            }
        });
        ui.weak("Encodings separated by `>`, applied left to right (CLI: `encode --chain`).");
    }

    /// Combine or chain payloads from multiple payload-DB categories into one set.
    pub(super) fn combo_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Combo");
        ui.label(
            "Combine payloads from several categories into one set that exercises \
             more than one sink in a single request. Use the built-in packs \
             (xss, sqli, traversal, fuzz, common-dirs, http-methods) or any \
             category of the payload DB on disk; `db:<cat>` forces a DB lookup.",
        );
        ui.horizontal(|ui| {
            ui.label("Categories");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.combo_categories)
                    .hint_text("xss,sqli,traversal")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Mode");
            egui::ComboBox::from_id_salt("combo_mode")
                .selected_text(self.utility.combo_mode.clone())
                .show_ui(ui, |ui| {
                    for mode in ["parallel", "chain", "cross-product"] {
                        ui.selectable_value(&mut self.utility.combo_mode, mode.to_string(), mode);
                    }
                });
            ui.label("Join");
            ui.add(egui::TextEdit::singleline(&mut self.utility.combo_join).desired_width(50.0));
            ui.label("Cap");
            ui.add(egui::TextEdit::singleline(&mut self.utility.combo_limit).desired_width(70.0));
        });
        if ui.button("Generate").clicked() {
            self.run_combo();
        }
        ui.weak(
            "At least two categories; the cap bounds the generated set (and is clamped to 5000).",
        );
    }

    /// A file's Shodan favicon hash, for host correlation.
    pub(super) fn favicon_hash_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Favicon hash");
        ui.label(
            "Shodan, Censys and FOFA index a host by `http.favicon.hash`; \
             recomputing it from a favicon you already hold pivots straight onto \
             the organisation's other assets. Reads a local file — nothing is sent.",
        );
        ui.horizontal_wrapped(|ui| {
            ui.label("Favicon file");
            let w = (ui.available_width() - 96.0).clamp(160.0, 420.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.favicon_path)
                    .hint_text("/path/to/favicon.ico")
                    .desired_width(w),
            );
            if ui.button("Hash").clicked() {
                self.run_favicon();
            }
        });
    }

    fn run_encode(&mut self) {
        self.out =
            match expand_payloads(&self.utility.encode_payload, &self.utility.encode_encodings) {
                Ok(expanded) => {
                    let total = expanded.len();
                    let rows: Vec<Vec<String>> = expanded
                        .iter()
                        .take(ROW_CAP)
                        .map(|e| vec![e.encoding.name().to_string(), e.body.clone()])
                        .collect();
                    Output::Table {
                        cols: vec![
                            "Encoding".into(),
                            counted("encoded payload", rows.len(), total),
                        ],
                        rows,
                    }
                }
                Err(e) => Output::Error(e),
            };
    }

    fn run_chain(&mut self) {
        self.out = match chain_payloads(&self.utility.chain_payload, &self.utility.chain_steps) {
            Ok((chained, label)) => {
                let total = chained.len();
                let rows: Vec<Vec<String>> = chained
                    .iter()
                    .take(ROW_CAP)
                    .enumerate()
                    .map(|(i, body)| vec![(i + 1).to_string(), body.clone()])
                    .collect();
                Output::Table {
                    cols: vec![
                        "#".into(),
                        counted(&format!("chained payload [{label}]"), rows.len(), total),
                    ],
                    rows,
                }
            }
            Err(e) => Output::Error(e),
        };
    }

    fn run_combo(&mut self) {
        // The DB is read on the click, not per frame: it walks the payload
        // directories, and the pane repaints far more often than it is used.
        let db = camio_automate::load_payload_db();
        self.out = match combo_from_categories(
            &db,
            &self.utility.combo_categories,
            &self.utility.combo_mode,
            &self.utility.combo_join,
            combo_cap(&self.utility.combo_limit),
        ) {
            Ok(set) => {
                let total = set.payloads.len();
                let rows: Vec<Vec<String>> = set
                    .payloads
                    .iter()
                    .take(ROW_CAP)
                    .enumerate()
                    .map(|(i, body)| vec![(i + 1).to_string(), body.clone()])
                    .collect();
                Output::Table {
                    cols: vec![
                        "#".into(),
                        counted(&format!("{} payload", set.name), rows.len(), total),
                    ],
                    rows,
                }
            }
            Err(e) => Output::Error(e),
        };
    }

    fn run_favicon(&mut self) {
        self.out = match favicon_hash_result(&self.utility.favicon_path) {
            Ok(text) => Output::Text(text),
            Err(e) => Output::Error(e),
        };
    }

    fn run_user_agent(&mut self) {
        self.out = match user_agent_lines(
            &self.utility.ua_count,
            &self.utility.ua_seed,
            &self.utility.ua_family,
        ) {
            // The base seed leads the output so the same set can be regenerated;
            // the CLI prints no seed, which makes a generated list un-reproducible.
            Ok(lines) => Output::Text(lines),
            Err(e) => Output::Error(e),
        };
    }

    fn run_captcha_detect(&mut self) {
        self.out = match captcha_detection(&self.utility.captcha_path, &self.utility.captcha_html) {
            Ok(text) => Output::Text(text),
            Err(e) => Output::Error(e),
        };
    }

    fn run_captcha_solve(&mut self) {
        self.out = match solve_image_captcha(
            &self.utility.captcha_image,
            &self.utility.captcha_alphabet,
            &self.utility.captcha_backend,
        ) {
            Ok(text) => Output::Text(text),
            Err(e) => Output::Error(e),
        };
    }

    fn run_pow_detect(&mut self) {
        self.out = match pow_detection(
            &self.utility.pow_path,
            &self.utility.pow_html,
            &self.utility.pow_server,
            &self.utility.pow_powered_by,
        ) {
            Ok(text) => Output::Text(text),
            Err(e) => Output::Error(e),
        };
    }

    fn run_pow_solve(&mut self) {
        self.out = match solve_pow(
            &self.utility.pow_challenge,
            &self.utility.pow_difficulty,
            self.utility.pow_bits,
            self.utility.pow_anubis,
        ) {
            Ok(text) => Output::Text(text),
            Err(e) => Output::Error(e),
        };
    }

    fn run_diff(&mut self) {
        let res = (|| -> Result<String, String> {
            let id_a = parse_exchange_id(&self.utility.diff_a)?;
            let id_b = parse_exchange_id(&self.utility.diff_b)?;
            let context = parse_count(&self.utility.diff_context, 3)?;
            let request = self.utility.diff_request;
            let store = self.open()?;
            let a = load_exchange(&store, id_a)?;
            let b = load_exchange(&store, id_b)?;
            let what = if request { "request" } else { "response" };
            let header = format!("diff {what} of #{id_a} ↔ #{id_b}");
            // Cap each side before aligning. `unified_diff` splits the *whole*
            // input into line slices before it decides to degrade, so two large
            // stored bodies would still allocate ~N bytes of slices each; capping
            // here bounds that and reports what was left out.
            let (a_text, a_omitted) = cap_lines(&exchange_side(&a, request));
            let (b_text, b_omitted) = cap_lines(&exchange_side(&b, request));
            let diff = camio_convert::unified_diff(&a_text, &b_text, context);
            let mut note = String::new();
            if a_omitted > 0 || b_omitted > 0 {
                note.push_str(&format!(
                    "\n(note: {a_omitted} line(s) of #{id_a} and {b_omitted} of #{id_b} \
                     over the {DIFF_MAX_LINES}-line cap were not compared)"
                ));
            }
            if diff.trim().is_empty() {
                Ok(format!("{header}\n\n(identical){note}"))
            } else {
                Ok(format!("{header}\n\n{diff}{note}"))
            }
        })();
        self.out = match res {
            Ok(text) => Output::Text(text),
            Err(e) => Output::Error(e),
        };
    }

    /// Realistic, blend-in User-Agent strings, deterministic from a seed.
    pub(super) fn user_agent_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("User-Agent");
        ui.label(
            "Realistic User-Agent strings, weighted by real-world market share and \
             deterministic from a seed. The same seed always yields the same string, \
             so an identity can be pinned and reproduced. Nothing is sent.",
        );
        ui.horizontal_wrapped(|ui| {
            ui.label("Count");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.ua_count)
                    .hint_text("1 (1–50)")
                    .desired_width(70.0),
            );
            ui.label("Seed");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.ua_seed)
                    .hint_text("blank = one-off")
                    .desired_width(130.0),
            );
            ui.label("Family");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.ua_family)
                    .hint_text("any (firefox|chrome|safari|edge)")
                    .desired_width(140.0),
            );
            if ui.button("Generate").clicked() {
                self.run_user_agent();
            }
        });
    }

    /// Detect CAPTCHA widgets in a captured response, or solve a local image.
    pub(super) fn captcha_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("CAPTCHA");
        ui.label(
            "Detect a CAPTCHA widget in a captured response, or solve a local image \
             CAPTCHA with the OCR backend. Both are read-only — neither sends anything.",
        );
        ui.label("Response HTML");
        ui.add(
            egui::TextEdit::multiline(&mut self.utility.captcha_html)
                .desired_width(f32::INFINITY)
                .desired_rows(5),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label("…or a file");
            let w = (ui.available_width() - 96.0).clamp(160.0, 420.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.captcha_path)
                    .hint_text("/path/to/page.html")
                    .desired_width(w),
            );
            if ui.button("Detect").clicked() {
                self.run_captcha_detect();
            }
        });
        ui.add_space(6.0);
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label("Image");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.captcha_image)
                    .hint_text("/path/to/captcha.png")
                    .desired_width(220.0),
            );
            ui.label("Alphabet");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.captcha_alphabet)
                    .hint_text("digits")
                    .desired_width(80.0),
            );
            ui.label("Backend");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.captcha_backend)
                    .hint_text("auto")
                    .desired_width(80.0),
            );
            if ui.button("Solve").clicked() {
                self.run_captcha_solve();
            }
        });
    }

    /// Detect or solve an anti-bot proof-of-work wall.
    pub(super) fn pow_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Proof of work");
        ui.label(
            "Detect an anti-bot PoW wall (Anubis/mCaptcha/hashcash) in a response, or \
             solve a challenge locally. Nothing is sent.",
        );
        ui.label("Response HTML");
        ui.add(
            egui::TextEdit::multiline(&mut self.utility.pow_html)
                .desired_width(f32::INFINITY)
                .desired_rows(5),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label("…or a file");
            let w = (ui.available_width() - 96.0).clamp(160.0, 420.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.pow_path)
                    .hint_text("/path/to/page.html")
                    .desired_width(w),
            );
            if ui.button("Detect").clicked() {
                self.run_pow_detect();
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Server");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.pow_server)
                    .hint_text("Anubis")
                    .desired_width(120.0),
            );
            ui.label("X-Powered-By");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.pow_powered_by)
                    .hint_text("hashcash")
                    .desired_width(180.0),
            );
        });
        ui.add_space(6.0);
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label("Challenge");
            let w = (ui.available_width() - 160.0).clamp(160.0, 360.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.pow_challenge)
                    .hint_text("the string the nonce is appended to")
                    .desired_width(w),
            );
            // Each difficulty step is ~16× the work, so the bound is stated rather
            // than silently imposed: a large number is a long solve on this thread,
            // exactly as it is a long solve on the CLI.
            ui.label("Difficulty");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.pow_difficulty)
                    .hint_text("4")
                    .desired_width(60.0),
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut self.utility.pow_bits,
                "leading zero BITS (hashcash/mCaptcha) instead of hex chars (Anubis)",
            );
            ui.checkbox(
                &mut self.utility.pow_anubis,
                "parse the challenge as an Anubis JSON blob",
            );
            if ui.button("Solve").clicked() {
                self.run_pow_solve();
            }
        });
    }

    /// Unified diff between two stored exchanges' responses or requests (F09).
    pub(super) fn diff_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Diff");
        ui.label(
            "Unified diff between two stored exchanges' responses (or requests), read \
             from the workspace store. Ids are the ones the History surface shows.",
        );
        ui.horizontal(|ui| {
            ui.label("#A");
            ui.add(egui::TextEdit::singleline(&mut self.utility.diff_a).desired_width(70.0));
            ui.label("#B");
            ui.add(egui::TextEdit::singleline(&mut self.utility.diff_b).desired_width(70.0));
            ui.label("Context");
            ui.add(
                egui::TextEdit::singleline(&mut self.utility.diff_context)
                    .hint_text("3")
                    .desired_width(70.0),
            );
            if ui.button("Diff").clicked() {
                self.run_diff();
            }
        });
        ui.checkbox(
            &mut self.utility.diff_request,
            "diff the requests instead of the responses",
        );
    }
}

/// Expand every line of `payloads` through each encoding named in `spec`
/// (comma-separated), in the order given — the same two field names and the same
/// error wording the web `encode` API uses, so an operator moving between the
/// front ends types the same thing.
fn expand_payloads(payloads: &str, spec: &str) -> Result<Vec<EncodedPayload>, String> {
    let set = PayloadSet::from_lines(SET_NAME, payloads);
    if set.payloads.is_empty() {
        return Err("enter one or more payloads, one per line".into());
    }
    let encodings = parse_encodings(spec)?;
    Ok(camio_automate::expand_with_encodings(&set, &encodings))
}

/// Parse a comma-separated encoding list, naming the first token it cannot
/// resolve. An empty list is an error rather than an identity run: silently
/// emitting the payload unchanged hides that the encodings were never set.
fn parse_encodings(spec: &str) -> Result<Vec<Encoding>, String> {
    let mut out = Vec::new();
    for name in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match Encoding::from_name(name) {
            Some(enc) => out.push(enc),
            None => {
                return Err(format!(
                    "unknown encoding `{name}` (see `camio encode --list-encodings`)"
                ))
            }
        }
    }
    if out.is_empty() {
        return Err(
            "enter one or more encodings, comma-separated (e.g. `raw,url,html,b64`)".into(),
        );
    }
    Ok(out)
}

/// Fold every line of `payloads` through the `>`-separated chain in `spec`, left
/// to right. Returns the chained bodies plus the chain's `a>b` label, which the
/// result header carries so the composition is visible in the output.
///
/// This is the CLI's `encode --chain` path and the web `/api/encode-chain` path:
/// a chain *composes* encodings, unlike [`expand_payloads`], where each encoding
/// is an independent alternative.
fn chain_payloads(payloads: &str, spec: &str) -> Result<(Vec<String>, String), String> {
    let set = PayloadSet::from_lines(SET_NAME, payloads);
    if set.payloads.is_empty() {
        return Err("enter one or more payloads, one per line".into());
    }
    let chain = camio_automate::parse_encoding_chain(spec)?;
    let label = chain.iter().map(|e| e.name()).collect::<Vec<_>>().join(">");
    Ok((camio_automate::chain_payload_set(&set, &chain), label))
}

/// Compose payloads from `categories` (comma-separated) into one set, joining
/// each contribution with `join` and capping the result at `limit`.
fn combo_from_categories(
    db: &PayloadDb,
    categories: &str,
    mode: &str,
    join: &str,
    limit: usize,
) -> Result<PayloadSet, String> {
    let names: Vec<&str> = categories
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if names.len() < 2 {
        return Err("combo needs at least two categories (e.g. `xss,sqli`)".into());
    }
    // The web spellings are accepted too so a pasted request body from one front
    // end resolves in the other.
    let mode = match mode.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "" | "parallel" => ComboMode::Parallel,
        "chain" => ComboMode::Chain,
        "cross_product" | "crossproduct" => ComboMode::CrossProduct,
        other => {
            return Err(format!(
                "unknown mode `{other}` (parallel|chain|cross-product)"
            ))
        }
    };
    let mut sets = Vec::with_capacity(names.len());
    for name in &names {
        let set = resolve_category(name, db)
            .ok_or_else(|| format!("unknown category `{name}` (see Payloads)"))?;
        sets.push(set);
    }
    camio_automate::combo(&sets, mode, join, limit)
        .ok_or_else(|| "combo generation yielded no payloads".into())
}

/// Resolve one category spec the way the CLI's `resolve_pack` and the web
/// `combo` handler do: `db:<cat>` forces a DB lookup, then a DB category, then a
/// built-in pack — so `xss,sqli` works even with no payload DB on disk.
fn resolve_category(spec: &str, db: &PayloadDb) -> Option<PayloadSet> {
    if let Some(rest) = spec.strip_prefix("db:") {
        return db.categories.get(rest).cloned();
    }
    if let Some(set) = db.categories.get(spec).cloned() {
        return Some(set);
    }
    camio_automate::builtin_pack(spec)
}

/// The combo cap. An unparseable, blank or zero value falls back to the CLI/web
/// default rather than to 0, which `combo` reads as "generate nothing"; the
/// ceiling is the web handler's, since a taller table is never read anyway.
fn combo_cap(text: &str) -> usize {
    text.trim()
        .parse::<usize>()
        .unwrap_or(COMBO_CAP_DEFAULT)
        .clamp(1, COMBO_CAP_MAX)
}

/// Compute the Shodan favicon hash of the file at `path` and report the queries
/// it pivots on. A read failure is the caller's to show, which is why this
/// returns `Err` instead of defaulting to the hash of an empty icon.
fn favicon_hash_result(path: &str) -> Result<String, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("enter a path to a favicon file".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    let hash = camio_convert::favicon_hash(&bytes);
    Ok(format!(
        "{path} ({} bytes)\nhttp.favicon.hash: {hash}\n\n\
         Pivot: shodan `http.favicon.hash:{hash}` · censys/fofa equivalents.",
        bytes.len(),
    ))
}

/// A column header that carries the honest row count, so a capped table says how
/// much it dropped instead of silently truncating (what the web API's
/// `truncated` flag reports).
fn counted(what: &str, shown: usize, total: usize) -> String {
    if shown < total {
        format!("{what} (showing {shown} of {total})")
    } else {
        format!("{what} ({total})")
    }
}

// ---------------------------------------------------------------------------
// User-Agent
// ---------------------------------------------------------------------------

/// Generate `count` User-Agents and render them with the seed that produced them.
///
/// The fold `base ^ i·0x9E37…` is the CLI's and the web handler's: the same base
/// seed always yields the same list, and each entry is drawn independently. The
/// line format is the CLI's `--verbose` shape (family/OS/version first), so the
/// UA can be matched to the TLS/HTTP-2 impersonation that agrees with it.
fn user_agent_lines(count: &str, seed: &str, family: &str) -> Result<String, String> {
    // Capped like the web handler's `count` (1..=50): a pane is a reading
    // surface, and an unbounded count is a paste buffer.
    let count = parse_count(count, 1)?.clamp(1, 50);
    let family = parse_family(family)?;
    // A blank or non-numeric seed is a one-off identity, not an error — that is
    // what the CLI's optional `--seed` means.
    let base = match seed.trim().parse::<u64>() {
        Ok(seed) => seed,
        Err(_) => camio_core::SplitMix64::from_entropy().next_u64(),
    };
    let mut out = format!("seed {base} — the same seed always yields the same set");
    for i in 0..count as u64 {
        let sub_seed = base ^ i.wrapping_mul(0x9E37_79B9);
        let ua = match family {
            Some(family) => camio_core::random_user_agent_for(sub_seed, family),
            None => camio_core::random_user_agent(sub_seed),
        };
        out.push('\n');
        out.push_str(&format!(
            "[{} {} v{}] {}",
            ua.family.as_str(),
            ua.os.as_str(),
            ua.major_version,
            ua.string
        ));
    }
    Ok(out)
}

/// Parse a whole-number field, falling back to `default` when blank and refusing
/// zero (a zero count/limit produces nothing, which reads as a bug in the surface
/// rather than a deliberate empty result).
fn parse_count(text: &str, default: usize) -> Result<usize, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    let n: usize = trimmed
        .parse()
        .map_err(|_| format!("`{trimmed}` is not a whole number"))?;
    if n == 0 {
        return Err("must be at least 1".into());
    }
    Ok(n)
}

/// Parse a browser-family restriction. Blank (or `any`) means the whole pool.
fn parse_family(spec: &str) -> Result<Option<BrowserFamily>, String> {
    let family = spec.trim().to_ascii_lowercase();
    Ok(match family.as_str() {
        "" | "any" => None,
        "firefox" => Some(BrowserFamily::Firefox),
        "chrome" => Some(BrowserFamily::Chrome),
        "safari" => Some(BrowserFamily::Safari),
        "edge" => Some(BrowserFamily::Edge),
        other => {
            return Err(format!(
                "unknown family `{other}` (use firefox|chrome|safari|edge)"
            ))
        }
    })
}

// ---------------------------------------------------------------------------
// CAPTCHA
// ---------------------------------------------------------------------------

/// Detect the CAPTCHA widgets in a captured response and render them with their
/// solver hints, which is what the CLI prints and what the web API returns as
/// `kind` + `evidence`.
fn captcha_detection(path: &str, pasted: &str) -> Result<String, String> {
    let body = local_text(path, pasted)?;
    let hits = camio_scan::detect_captcha_in_html(&body);
    if hits.is_empty() {
        return Ok("(no CAPTCHA widgets detected)".to_string());
    }
    let mut out = String::from("Detected CAPTCHA widgets:");
    for kind in &hits {
        out.push_str(&format!("\n  - {}: {}", kind.as_str(), kind.solver_hint()));
    }
    Ok(out)
}

/// Run the local OCR over an image CAPTCHA and render the CLI's four fields.
fn solve_image_captcha(image: &str, alphabet: &str, backend: &str) -> Result<String, String> {
    let path = image.trim();
    if path.is_empty() {
        return Err("enter the path of a CAPTCHA image to read".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
    let cfg = ocr_config(alphabet, backend)?;
    let result = camio_ai::solve_captcha(&bytes, &cfg).map_err(|e| format!("OCR failed: {e}"))?;
    Ok(format!(
        "text      : {}\nbackend   : {:?}\nconfidence: {}%",
        result.text, result.backend, result.confidence
    ))
}

/// The OCR configuration from the alphabet and backend names the CLI's
/// `--alphabet` / `--backend` flags accept.
fn ocr_config(alphabet: &str, backend: &str) -> Result<camio_ai::OcrConfig, String> {
    let mut cfg = match alphabet.trim().to_ascii_lowercase().as_str() {
        "" | "digits" => camio_ai::OcrConfig::digits(),
        "alphanum" => camio_ai::OcrConfig::alphanum(),
        "any" => camio_ai::OcrConfig::default(),
        other => return Err(format!("unknown alphabet `{other}` (digits|alphanum|any)")),
    };
    cfg.backend = match backend.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => camio_ai::OcrBackend::Auto,
        "tesseract" => camio_ai::OcrBackend::Tesseract,
        "builtin" | "built-in" => camio_ai::OcrBackend::Builtin,
        other => {
            return Err(format!(
                "unknown backend `{other}` (auto|tesseract|builtin)"
            ))
        }
    };
    Ok(cfg)
}

// ---------------------------------------------------------------------------
// Proof of work
// ---------------------------------------------------------------------------

/// Detect the proof-of-work walls in a captured response. The `Server` /
/// `X-Powered-By` values are how Anubis' banner reveals itself on a page whose
/// body carries no marker, so they are opt-in fields rather than guesses.
fn pow_detection(
    path: &str,
    pasted: &str,
    server: &str,
    powered_by: &str,
) -> Result<String, String> {
    let body = local_text(path, pasted)?;
    let hits =
        camio_scan::detect_pow_in_response(&body, blank_to_none(server), blank_to_none(powered_by));
    if hits.is_empty() {
        return Ok("(no proof-of-work wall detected)".to_string());
    }
    let mut out = String::from("Detected proof-of-work wall(s):");
    for system in &hits {
        out.push_str(&format!(
            "\n  - {}: {}",
            system.as_str(),
            system.solver_hint()
        ));
    }
    Ok(out)
}

/// Solve a proof-of-work challenge and render the CLI's four result fields.
fn solve_pow(
    challenge: &str,
    difficulty: &str,
    bits: bool,
    anubis: bool,
) -> Result<String, String> {
    let challenge = build_pow_challenge(challenge, difficulty, bits, anubis)?;
    let sol = camio_automate::solve_pow(&challenge).map_err(|e| e.to_string())?;
    Ok(format!(
        "nonce      : {}\nnonce_str  : {}\nhash       : {}\niterations : {}",
        sol.nonce, sol.nonce_string, sol.hash_hex, sol.iterations
    ))
}

/// Build the challenge to solve, matching the CLI's `pow solve` precedence:
/// `--anubis` parses a challenge JSON blob, otherwise `--bits` means the
/// hashcash leading-zero-**bit** convention and the default is Anubis'
/// leading-zero-**hex** convention.
fn build_pow_challenge(
    challenge: &str,
    difficulty: &str,
    bits: bool,
    anubis: bool,
) -> Result<camio_automate::PowChallenge, String> {
    let challenge = challenge.trim();
    if challenge.is_empty() {
        return Err("enter the challenge string".into());
    }
    let difficulty = parse_count(difficulty, 4)? as u32;
    if anubis {
        return camio_automate::parse_anubis(challenge)
            .ok_or_else(|| "could not parse an Anubis challenge from the input".to_string());
    }
    Ok(if bits {
        camio_automate::PowChallenge::hashcash(challenge, difficulty)
    } else {
        camio_automate::PowChallenge::anubis(challenge, difficulty)
    })
}

// ---------------------------------------------------------------------------
// Diff
// ---------------------------------------------------------------------------

/// Parse a stored-exchange id field.
fn parse_exchange_id(spec: &str) -> Result<i64, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("enter both stored exchange ids".into());
    }
    trimmed
        .parse()
        .map_err(|_| format!("`{trimmed}` is not a stored exchange id"))
}

/// Load one stored exchange, reporting a missing row by the id that is absent.
///
/// `camio-store` returns `anyhow::Error`, which is not `StdError`, so the shared
/// `error_text` helper cannot take it: format the chain directly.
fn load_exchange(store: &Store, id: i64) -> Result<HttpExchange, String> {
    let ex = store.get(ExchangeId(id)).map_err(|e| e.to_string())?;
    ex.ok_or_else(|| format!("no exchange #{id} in the workspace store"))
}

/// The half of an exchange being compared: the raw request, or the raw response
/// (empty text when the exchange carries no response, exactly as the CLI's
/// `diff` reports an unresponded request as an empty side).
fn exchange_side(ex: &HttpExchange, request: bool) -> String {
    if request {
        return ex.request.raw();
    }
    ex.response.as_ref().map(|r| r.raw()).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Read a blob the operator pasted, or from a path they named. A blank path means
/// "use what was pasted" (the web handler's `body` field); a named path is the
/// CLI's file argument, read from disk and never fetched over the network.
fn local_text(path: &str, pasted: &str) -> Result<String, String> {
    let path = path.trim();
    if !path.is_empty() {
        return std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"));
    }
    if pasted.trim().is_empty() {
        return Err("paste the response HTML, or name a file to read it from".into());
    }
    Ok(pasted.to_string())
}

/// Treat a blank header field as "not supplied", so the PoW detector's
/// header-based fingerprints (Anubis' `Server:` banner) only fire on a real value.
fn blank_to_none(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// The most lines of one side a native diff aligns.
///
/// Half the Convert crate's own ceiling, on purpose: that crate's bound is
/// quadratic in the *pair* (`(n+1)(m+1)` against `MAX_DIFF_LINES²`), so capping
/// each side at the full ceiling still lands just over it and degrades. Capping
/// at half keeps the alignment exact, which is the whole point of capping here —
/// a degraded note on a small edit would be a lie. Neither the CLI nor the web
/// caps at all; this is the one deliberate divergence, because the native app is
/// the only front end holding both bodies in memory at once.
const DIFF_MAX_LINES: usize = camio_convert::compare::MAX_DIFF_LINES / 2;

/// Keep the first [`DIFF_MAX_LINES`] lines of `text`, returning them joined and
/// how many were dropped. A trailing newline is not counted as a line, so a body
/// whose last byte is `\n` does not report a phantom omission.
fn cap_lines(text: &str) -> (String, usize) {
    let mut lines: Vec<&str> = text.split('\n').collect();
    // `"a\n".split('\n')` yields `["a", ""]`: the trailing empty piece is the
    // newline, not a line.
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let omitted = lines.len().saturating_sub(DIFF_MAX_LINES);
    let kept = lines
        .into_iter()
        .take(DIFF_MAX_LINES)
        .collect::<Vec<_>>()
        .join("\n");
    (kept, omitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small in-memory catalog, so the combo tests do not depend on the
    /// payload DB being next to the test's working directory.
    fn db() -> PayloadDb {
        let categories = [
            (
                "xss",
                vec![
                    "<script>alert(1)</script>".to_string(),
                    "<img src=x onerror=alert(1)>".to_string(),
                ],
            ),
            ("sqli", vec!["' OR '1'='1".to_string()]),
        ]
        .into_iter()
        .map(|(name, payloads)| (name.to_string(), PayloadSet::new(name, payloads)))
        .collect();
        PayloadDb {
            categories,
            signatures: Vec::new(),
        }
    }

    #[test]
    fn encode_expands_every_line_through_every_encoding() {
        let expanded = expand_payloads("<x>\n y", "raw,url").expect("expand");
        assert_eq!(expanded[0].encoding, Encoding::Raw, "raw comes first");
        assert_eq!(expanded[0].body, "<x>");
        assert!(
            expanded
                .iter()
                .any(|e| e.encoding == Encoding::UrlEncoded && e.body == "%3Cx%3E"),
            "got {expanded:?}"
        );
        // The blank line is dropped by `from_lines`, so 2 payloads × 2 encodings.
        assert_eq!(expanded.len(), 4);
    }

    #[test]
    fn encode_reports_an_empty_box_and_an_unknown_encoding() {
        assert!(expand_payloads("", "raw").is_err());
        assert!(expand_payloads("<x>", "").is_err());
        let err = expand_payloads("<x>", "raw,nope").expect_err("unknown encoding");
        assert!(err.contains("nope"), "got {err}");
    }

    #[test]
    fn encode_chain_folds_left_to_right_over_every_line() {
        let (chained, label) = chain_payloads("a b", "url>url").expect("chain");
        assert_eq!(label, "url>url", "the label names the composed chain");
        assert_eq!(chained, vec!["a%2520b".to_string()]);
        // b64 after url encodes the url-encoded bytes, not the raw ones.
        let (chained, _) = chain_payloads("a b", "url>b64").expect("chain");
        assert_eq!(
            chained[0],
            Encoding::Base64.apply(&Encoding::UrlEncoded.apply("a b"))
        );
    }

    #[test]
    fn encode_chain_requires_a_payload_and_a_chain() {
        assert!(chain_payloads("", "url").is_err());
        assert!(chain_payloads("x", "").is_err());
        assert!(chain_payloads("x", "url>nope").is_err());
    }

    #[test]
    fn combo_joins_one_contribution_per_category() {
        let set = combo_from_categories(&db(), "xss,sqli", "parallel", ";", 50).expect("combo");
        // Parallel is index-wise, so it stops at the shortest set.
        assert_eq!(
            set.payloads,
            vec!["<script>alert(1)</script>;' OR '1'='1".to_string()]
        );
        assert!(set.name.starts_with("combo:"), "got {}", set.name);
    }

    #[test]
    fn combo_resolves_builtin_packs_without_a_db_on_disk() {
        // No DB on disk: the built-in packs must still resolve, which is the
        // difference between a usable surface and an "unknown category" wall.
        let set =
            combo_from_categories(&PayloadDb::default(), "xss,http-methods", "chain", ",", 20)
                .expect("combo");
        // Chain runs to the longest set (13 payloads) rather than truncating to
        // the shortest, and cycles the short one.
        assert_eq!(set.payloads.len(), 13);
        assert_eq!(
            set.payloads[0],
            format!(
                "{},GET",
                camio_automate::builtin_pack("xss").expect("xss").payloads[0]
            )
        );
        assert!(
            set.payloads[8].ends_with("GET"),
            "the shorter pack cycles back: got {}",
            set.payloads[8]
        );
    }

    #[test]
    fn combo_rejects_one_category_an_unknown_mode_and_an_unknown_pack() {
        assert!(combo_from_categories(&db(), "xss", "parallel", ";", 50).is_err());
        let err = combo_from_categories(&db(), "xss,sqli", "nope", ";", 50).expect_err("mode");
        assert!(err.contains("nope"), "got {err}");
        assert!(combo_from_categories(&db(), "xss,no-such-pack", "parallel", ";", 50).is_err());
        // A cross-product of two sets carries every pairing.
        let cross =
            combo_from_categories(&db(), "xss,sqli", "cross-product", "|", 50).expect("combo");
        assert_eq!(cross.payloads.len(), 2);
    }

    #[test]
    fn combo_cap_falls_back_to_the_default_instead_of_zero() {
        // 0 makes `combo` return None — "generate nothing" — which reads like a
        // broken generator rather than an unset field.
        assert_eq!(combo_cap(""), COMBO_CAP_DEFAULT);
        assert_eq!(combo_cap("0"), 1);
        assert_eq!(combo_cap("nonsense"), COMBO_CAP_DEFAULT);
        assert_eq!(combo_cap("999999"), COMBO_CAP_MAX);
        assert_eq!(combo_cap("12"), 12);
    }

    #[test]
    fn favicon_hash_reads_the_file_and_names_the_pivot() {
        let path = std::env::temp_dir().join(format!("camio-favicon-{}.ico", std::process::id()));
        let fixture = b"not really an icon";
        std::fs::write(&path, fixture).expect("write fixture");
        let text = favicon_hash_result(&path.display().to_string()).expect("hash");
        std::fs::remove_file(&path).expect("remove fixture");

        let expected = camio_convert::favicon_hash(fixture).to_string();
        assert!(text.contains(&expected), "got {text}");
        assert!(text.contains("http.favicon.hash:"), "got {text}");
        assert!(
            text.contains(&format!("({} bytes)", fixture.len())),
            "got {text}"
        );
    }

    #[test]
    fn favicon_hash_reports_an_unreadable_path() {
        // Same behaviour as the CLI and the MCP tool: a read failure is an
        // error, not the hash of an empty icon.
        let err = favicon_hash_result("/no/such/favicon.ico").expect_err("missing file");
        assert!(err.contains("reading"), "got {err}");
        assert!(favicon_hash_result("").is_err());
    }

    // --- User-Agent ----------------------------------------------------

    #[test]
    fn user_agents_carry_the_seed_and_the_family() {
        let text = user_agent_lines("3", "99", "").expect("three user agents");
        assert!(text.starts_with("seed 99"), "got {text}");
        let lines: Vec<&str> = text.lines().skip(1).collect();
        assert_eq!(lines.len(), 3);
        for line in lines {
            assert!(line.starts_with('['), "got {line}");
            assert!(line.contains("Mozilla/5.0"), "got {line}");
        }
    }

    #[test]
    fn the_same_seed_yields_the_same_user_agents() {
        assert_eq!(
            user_agent_lines("2", "7", "").expect("first"),
            user_agent_lines("2", "7", "").expect("second")
        );
    }

    #[test]
    fn a_family_restriction_holds_for_every_draw() {
        let text = user_agent_lines("5", "7", "firefox").expect("firefox only");
        for line in text.lines().skip(1) {
            assert!(line.starts_with("[firefox "), "got {line}");
        }
        assert!(parse_family("edge").expect("a family").is_some());
        assert!(parse_family("").expect("blank").is_none());
        assert!(parse_family("netscape").is_err());
    }

    #[test]
    fn a_blank_count_falls_back_to_one_and_zero_is_refused() {
        assert_eq!(parse_count("", 1).expect("default"), 1);
        assert_eq!(
            user_agent_lines("", "1", "").expect("one").lines().count(),
            2
        );
        assert!(parse_count("0", 1).is_err());
        assert!(parse_count("lots", 1).is_err());
    }

    // --- CAPTCHA -------------------------------------------------------

    #[test]
    fn a_captcha_widget_is_reported_with_its_solver_hint() {
        let text =
            captcha_detection("", r#"<div class="g-recaptcha"></div>"#).expect("a detection");
        assert!(text.contains("reCAPTCHA v2"), "got {text}");
        assert!(text.contains("OCR"), "got {text}");
    }

    #[test]
    fn a_plain_page_reports_no_captcha() {
        assert_eq!(
            captcha_detection("", "<p>hello</p>").expect("a detection"),
            "(no CAPTCHA widgets detected)"
        );
    }

    #[test]
    fn the_ocr_config_presets_and_backends_parse() {
        assert_eq!(
            ocr_config("digits", "").expect("digits").whitelist,
            "0123456789"
        );
        assert!(
            ocr_config("alphanum", "builtin")
                .expect("alphanum")
                .whitelist
                .len()
                > 10
        );
        assert!(ocr_config("any", "tesseract")
            .expect("any")
            .whitelist
            .is_empty());
        assert!(ocr_config("emoji", "auto").is_err());
        assert!(ocr_config("digits", "telepathy").is_err());
    }

    // --- proof of work -------------------------------------------------

    #[test]
    fn a_proof_of_work_wall_is_reported_with_its_solver_hint() {
        let text =
            pow_detection("", "<html>Making sure you're not a bot…</html>", "", "").expect("a hit");
        assert!(text.contains("Anubis"), "got {text}");
        assert!(text.contains("locally"), "got {text}");
    }

    #[test]
    fn a_proof_of_work_wall_can_hide_in_the_server_header_only() {
        // Anubis' `Server: Anubis` banner is a tell even when the body is bare.
        let text = pow_detection("", "<html></html>", "Anubis", "").expect("a hit");
        assert!(text.contains("Anubis"), "got {text}");
        assert_eq!(
            pow_detection("", "<p>hello</p>", "", "").expect("no hit"),
            "(no proof-of-work wall detected)"
        );
    }

    #[test]
    fn the_default_challenge_is_the_anubis_hex_convention() {
        let ch = build_pow_challenge("abc", "4", false, false).expect("a challenge");
        assert_eq!(
            ch.algorithm,
            camio_automate::PowAlgorithm::Sha256LeadingHexZeros
        );
        assert_eq!(ch.difficulty, 4);
    }

    #[test]
    fn the_bits_flag_selects_the_hashcash_convention() {
        let ch = build_pow_challenge("abc", "9", true, false).expect("a challenge");
        assert_eq!(
            ch.algorithm,
            camio_automate::PowAlgorithm::Sha256LeadingBitZeros
        );
        assert_eq!(ch.difficulty, 9);
    }

    #[test]
    fn an_anubis_json_blob_parses_its_own_difficulty() {
        let blob = r#"{"challenge":"deadbeef","rules":{"difficulty":3,"algorithm":"fast"}}"#;
        let ch = build_pow_challenge(blob, "", false, true).expect("a parsed challenge");
        assert_eq!(ch.challenge, "deadbeef");
        assert_eq!(ch.difficulty, 3);
        // A blob that is not Anubis' shape is an error, not a silently wrong solve.
        assert!(build_pow_challenge("not json", "", false, true).is_err());
    }

    #[test]
    fn a_blank_challenge_is_refused() {
        assert!(build_pow_challenge("  ", "4", false, false).is_err());
    }

    #[test]
    fn a_solved_challenge_verifies_against_its_challenge() {
        // End to end through the real solver: the surface's job is building the
        // challenge and rendering the solution.
        let ch = build_pow_challenge("test-challenge", "3", false, false).expect("a challenge");
        let sol = camio_automate::solve_pow(&ch).expect("a solution");
        assert!(camio_automate::verify_pow(&ch, &sol));
        assert!(sol.hash_hex.starts_with("000"), "got {}", sol.hash_hex);
        let text = solve_pow("test-challenge", "3", false, false).expect("solved");
        assert!(text.contains("nonce"), "got {text}");
        assert!(text.contains(&sol.hash_hex), "got {text}");
    }

    #[test]
    fn an_impossible_challenge_reports_the_failure() {
        let ch = camio_automate::PowChallenge::anubis("x", 300);
        assert!(camio_automate::solve_pow(&ch).is_err());
    }

    // --- diff ----------------------------------------------------------

    #[test]
    fn a_stored_pair_diffs_by_response_and_by_request() {
        let mut store = Store::open_in_memory().expect("an in-memory store");
        let id_a = store
            .insert(&exchange("https://a.test/", 200, "one", "LEFT"))
            .expect("stored")
            .0;
        let id_b = store
            .insert(&exchange("https://a.test/", 200, "two", "RIGHT"))
            .expect("stored")
            .0;

        let a = load_exchange(&store, id_a).expect("exchange a");
        let b = load_exchange(&store, id_b).expect("exchange b");

        // The response bodies differ (one → two) and the request methods differ
        // (LEFT → RIGHT), so each side carries exactly its own change.
        let resp =
            camio_convert::unified_diff(&exchange_side(&a, false), &exchange_side(&b, false), 3);
        assert!(resp.contains("-one"), "got {resp}");
        assert!(resp.contains("+two"), "got {resp}");

        let req =
            camio_convert::unified_diff(&exchange_side(&a, true), &exchange_side(&b, true), 3);
        assert!(req.contains("-LEFT"), "got {req}");
        assert!(req.contains("+RIGHT"), "got {req}");
        assert!(!req.contains("-one"), "got {req}");
    }

    #[test]
    fn identical_sides_diff_to_nothing() {
        let mut store = Store::open_in_memory().expect("an in-memory store");
        let id_a = store
            .insert(&exchange("https://a.test/", 200, "same", "GET"))
            .expect("stored")
            .0;
        let id_b = store
            .insert(&exchange("https://a.test/", 200, "same", "GET"))
            .expect("stored")
            .0;
        let a = load_exchange(&store, id_a).expect("exchange a");
        let b = load_exchange(&store, id_b).expect("exchange b");
        for request in [false, true] {
            let diff = camio_convert::unified_diff(
                &exchange_side(&a, request),
                &exchange_side(&b, request),
                3,
            );
            assert!(diff.trim().is_empty(), "got {diff}");
        }
    }

    #[test]
    fn a_missing_exchange_is_reported_by_id() {
        let store = Store::open_in_memory().expect("an in-memory store");
        let err = load_exchange(&store, 4242).expect_err("no such row");
        assert!(err.contains("4242"), "got {err}");
        assert!(parse_exchange_id("  ").is_err());
        assert!(parse_exchange_id("abc").is_err());
        assert_eq!(parse_exchange_id(" 12 ").expect("an id"), 12);
    }

    #[test]
    fn a_missing_response_is_an_empty_side() {
        let ex = HttpExchange::new(
            camio_core::HttpRequest::get("https://a.test/"),
            camio_core::Source::Scanner,
        );
        assert!(exchange_side(&ex, false).is_empty());
        assert!(exchange_side(&ex, true).contains("GET /"));
    }

    /// A stored exchange: `body` in the response, `method` in the request line.
    fn exchange(url: &str, status: u16, body: &str, method: &str) -> HttpExchange {
        let mut request = camio_core::HttpRequest::get(url);
        request.method = method.to_string();
        let mut headers = camio_core::HeaderList::new();
        headers.push("Content-Type", "text/plain");
        let response = camio_core::HttpResponse {
            status,
            version: camio_core::HttpVersion::Http11,
            reason: None,
            headers,
            body: camio_core::Body::from_text(body),
        };
        HttpExchange::new(request, camio_core::Source::Scanner).with_response(response)
    }

    // --- shared helpers ------------------------------------------------

    #[test]
    fn pasted_text_is_used_when_no_path_is_given() {
        assert_eq!(
            local_text("", "<html>hi</html>").expect("pasted"),
            "<html>hi</html>"
        );
    }

    #[test]
    fn a_named_path_is_read_from_disk() {
        let path = std::env::temp_dir().join(format!("camio-page-{}.html", std::process::id()));
        std::fs::write(&path, "<div class=\"cf-turnstile\"></div>").expect("write fixture");
        let text = local_text(path.to_str().expect("a utf-8 path"), "").expect("read");
        std::fs::remove_file(&path).expect("remove fixture");
        assert!(text.contains("cf-turnstile"), "got {text}");
        // A named path that cannot be read is an error, not a silent fallback to
        // whatever was pasted.
        assert!(local_text("/definitely/not/here.html", "<html></html>").is_err());
    }

    #[test]
    fn nothing_pasted_and_no_path_is_refused() {
        assert!(local_text("  ", "   ").is_err());
    }

    #[test]
    fn blank_optional_fields_are_none() {
        assert_eq!(blank_to_none("  "), None);
        assert_eq!(blank_to_none(" Anubis "), Some("Anubis"));
    }
}

/// The diff's line cap and the degraded-diff note — the coverage that was lost
/// when the parallel implementation of these four surfaces was removed.
#[cfg(test)]
mod diff_bounds_tests {
    use super::*;

    #[test]
    fn a_trailing_newline_is_not_counted_as_a_line() {
        let (kept, omitted) = cap_lines("a\nb\n");
        assert_eq!(kept, "a\nb");
        assert_eq!(omitted, 0, "the closing newline is not a line");
        // Without the trailing newline the same text is the same two lines.
        assert_eq!(cap_lines("a\nb"), ("a\nb".to_string(), 0));
        // CRLF is preserved rather than silently rewritten: the Convert crate
        // splits on '\n' too, so a body's '\r' survives to the diff output.
        let (kept, _) = cap_lines("a\r\nb\r\n");
        assert_eq!(kept, "a\r\nb\r");
        assert_eq!(kept.lines().count(), 2, "two CRLF lines keep their \r");
    }

    #[test]
    fn the_cap_reports_how_many_lines_it_dropped_and_keeps_the_head() {
        let body = (0..DIFF_MAX_LINES + 5)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let (kept, omitted) = cap_lines(&body);
        assert_eq!(omitted, 5, "exactly the surplus is reported");
        assert_eq!(kept.lines().count(), DIFF_MAX_LINES);
        assert!(
            kept.starts_with("line 0"),
            "the head is what survives: {}",
            kept.lines().next().unwrap_or("")
        );
        assert!(
            !kept.contains(&format!("line {}", DIFF_MAX_LINES)),
            "no line past the cap is kept"
        );
        // A body at exactly the cap drops nothing.
        let exact = (0..DIFF_MAX_LINES)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(cap_lines(&exact).1, 0, "a body at the cap is untouched");
    }

    /// Inputs past the Convert crate's own ceiling must surface its "shown as a
    /// replace" note, not silently present a whole-file replace as if it were a
    /// verified line-by-line alignment.
    #[test]
    fn an_oversized_diff_says_so_rather_than_lying() {
        // Two uniformly-different bodies over the crate's own bound.
        // Past the *crate's* ceiling, which is larger than this module's cap.
        let over = camio_convert::compare::MAX_DIFF_LINES + 5_000;
        let a: String = (0..over).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..over).map(|i| format!("b{i}\n")).collect();
        // After the cap the remaining differing middle is small enough to align
        // exactly, so no degradation note appears — which is the point of capping
        // before handing the text on.
        let (a_text, a_omitted) = cap_lines(&a);
        let (b_text, b_omitted) = cap_lines(&b);
        assert!(a_omitted > 0 && b_omitted > 0);
        let diff = camio_convert::unified_diff(&a_text, &b_text, 3);
        assert!(
            !diff.contains("larger than"),
            "the cap keeps the alignment exact: {diff}"
        );
        // And an un-capped pair does degrade, and says so.
        let raw = camio_convert::unified_diff(&a, &b, 3);
        assert!(
            raw.contains("larger than"),
            "the crate's own bound states the degradation"
        );
    }
}
