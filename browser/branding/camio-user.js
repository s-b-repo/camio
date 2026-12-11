// camio-user.js — baseline Firefox prefs baked into the camio-browser fork.
//
// This mirrors the stealth defaults that camio-core's `FingerprintProfile`
// writes at launch, so even a profile Camio hasn't touched (a human-started
// first run, a secondary profile) still comes up with the same hardened
// baseline the Camio launcher would apply. Camio's launcher still overwrites
// `user.js` at run-time with the operator's chosen persona, so this file is
// the "no app yet" baseline, not the source of truth.
//
// Shape: each line is `user_pref("<key>", <value>);` so Firefox's stock
// profile-startup pref loader (not just the autoconfig .cfg) picks them up.
// The camio.cfg file adds `lockPref` lines where locking is intentional.

// --- Identity (Firefox-158 Windows persona; aligns with ALIGNED_FIREFOX_MAJOR) -
user_pref("general.useragent.override", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0");
user_pref("intl.accept_languages", "en-US,en;q=0.5");

// --- Mozilla omnibus RFP + letterbox-less balanced defaults ------------------
user_pref("privacy.resistFingerprinting", true);
// false = randomized canvas readback (Randomize mode), not a blank one.
user_pref("privacy.resistFingerprinting.autoDeclineNoUserInputCanvasPrompts", false);
user_pref("privacy.spoof_english", 2);

// --- WebRTC leak protection (keeps WebRTC working, blocks host candidates) ---
user_pref("media.peerconnection.ice.default_address_only", true);
user_pref("media.peerconnection.ice.no_host", true);
user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);

// --- Automation-tell hidden; Marionette stays available via -marionette ------
// (dom.webdriver.enabled is the real pref; the ChromeDriver-only
// `useAutomationExtension` capability is NOT a Firefox pref, so it is omitted.)
user_pref("dom.webdriver.enabled", false);

// --- Extended stealth (matches FingerprintPolicy::balanced in camio-core) ----
user_pref("dom.battery.enabled", false);
user_pref("geo.enabled", false);
user_pref("geo.provider.network.url", "");
user_pref("dom.netinfo.enabled", false);
user_pref("dom.gamepad.enabled", false);
user_pref("media.webspeech.synth.enabled", false);
user_pref("beacon.enabled", false);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.predictor.enabled", false);
user_pref("webgl.enable-debug-renderer-info", false);

// --- Timer precision reduction (Tor-browser-grade: 2ms + jitter) -------------
user_pref("privacy.reduceTimerPrecision", true);
user_pref("privacy.resistFingerprinting.reduceTimerPrecision.jitter", true);
user_pref("privacy.resistFingerprinting.reduceTimerPrecision.microseconds", 2000);

// --- Tracking protection + cookie partitioning -------------------------------
user_pref("privacy.trackingprotection.enabled", true);
user_pref("privacy.trackingprotection.fingerprinting.enabled", true);
user_pref("privacy.trackingprotection.cryptomining.enabled", true);
user_pref("privacy.trackingprotection.socialtracking.enabled", true);
user_pref("network.cookie.cookieBehavior", 5);

// --- Camio brand + phone-home lockdown ---------------------------------------
// GENERATED from `camio_core::FingerprintPolicy::brand_prefs()` — the same code
// `camio fingerprint show --format brand` renders and the same layer the app
// writes into every profile's user.js. Do not hand-edit: run
//   camio fingerprint show --format brand >> browser/branding/camio-user.js
// to refresh, so a fork baseline cannot drift from the launcher's output.
//
// This is what makes the browser present as a stock install rather than a
// fork: no telemetry ping carrying a client id, no Normandy rollout channel, no
// crash report with a build id, no first-run welcome page, and no Mozilla/Camoufox
// hosted home page. Two goals — rebrand to Camio, and stop phoning home.

user_pref("toolkit.telemetry.server", "");
user_pref("toolkit.telemetry.bhrPing.server", "");
user_pref("app.normandy.api_url", "");
user_pref("app.normandy.dev-server-url", "");
user_pref("app.update.url", "");
user_pref("app.update.url.override", "");
user_pref("app.update.url.details", "");
user_pref("app.update.background.url", "");
user_pref("breakpad.reportURL", "");
user_pref("browser.ping-centre.telemetry.url", "");
user_pref("datareporting.policy.firstRunURL", "");
user_pref("browser.aboutHomeSnippets.updateUrl", "");
user_pref("browser.uitour.url", "");
user_pref("browser.mozillaupdates.url", "");
user_pref("startup.homepage_override_url", "");
user_pref("startup.homepage_welcome_url", "");
user_pref("startup.homepage_welcome_url.additional", "");
user_pref("browser.safebrowsing.provider.mozilla.updateURL", "");
user_pref("browser.safebrowsing.provider.mozilla.gethashURL", "");
user_pref("browser.safebrowsing.provider.mozilla.reportURL", "");
user_pref("browser.safebrowsing.provider.google.advisoryURL", "");
user_pref("browser.safebrowsing.provider.google.updateURL", "");
user_pref("browser.safebrowsing.provider.google.gethashURL", "");
user_pref("browser.safebrowsing.provider.google.reportURL", "");
user_pref("browser.safebrowsing.provider.google4.updateURL", "");
user_pref("browser.safebrowsing.provider.google4.gethashURL", "");
user_pref("browser.safebrowsing.provider.google4.reportURL", "");
user_pref("urlclassifier.malwareTable", "");
user_pref("urlclassifier.phishTable", "");
user_pref("urlclassifier.blockedTable", "");
user_pref("urlclassifier.trackingTable", "");
user_pref("extensions.pocket.api", "");
user_pref("extensions.pocket.oAuthConsumerKey", "");
user_pref("extensions.pocket.site", "");
user_pref("browser.selfsupport.url", "");
user_pref("browser.newtabpage.activity-stream.endespipes.apiUrl", "");
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("toolkit.telemetry.archive.enabled", false);
user_pref("toolkit.telemetry.bhrPing.enabled", false);
user_pref("toolkit.telemetry.shutdownPingSender.enabled", false);
user_pref("toolkit.telemetry.newProfilePing.enabled", false);
user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);
user_pref("app.normandy.enabled", false);
user_pref("app.normandy.firstRun", false);
user_pref("app.shield.optoutstudy.enabled", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.healthreport.service.enabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", false);
user_pref("browser.crashReports.unsubmittedCheck.autoSubmit2", false);
user_pref("browser.crashReports.requestedPermission", false);
user_pref("browser.tabs.crashReporting.sendReport", false);
user_pref("app.update.auto", false);
user_pref("app.update.checkInstallTime", false);
user_pref("app.update.staging.enabled", false);
user_pref("app.update.silent", false);
user_pref("app.update.doorhanger", false);
user_pref("extensions.update.autoUpdateDefault", false);
user_pref("extensions.update.enabled", false);
user_pref("extensions.getAddons.cache.enabled", false);
user_pref("extensions.getAddons.showPane", false);
user_pref("services.sync.enabled", false);
user_pref("services.sync.telemetry.enabled", false);
user_pref("services.sync.prefs.sync.browser.startup.homepage", false);
user_pref("identity.fxaccounts.enabled", false);
user_pref("extensions.pocket.enabled", false);
user_pref("browser.topsites.contile.enabled", false);
user_pref("browser.topsites.useRemoteSetting", false);
user_pref("browser.discovery.enabled", false);
user_pref("browser.preferences.moreFromMozilla", false);
user_pref("browser.newtabpage.activity-stream.showSponsored", false);
user_pref("browser.newtabpage.activity-stream.showSponsoredTopSites", false);
user_pref("browser.newtabpage.activity-stream.feeds.section.topstories", false);
user_pref("browser.newtabpage.activity-stream.feeds.topsites", false);
user_pref("browser.newtabpage.activity-stream.asrouter.system", false);
user_pref("browser.newtabpage.activity-stream.asrouter.providers.cache", false);
user_pref("browser.aboutHomeSnippets.enabled", false);
user_pref("browser.search.update", false);
user_pref("browser.search.suggest.enabled", false);
user_pref("browser.search.rustRemoteSettings", false);
user_pref("geo.enabled", false);
user_pref("network.trr.mode", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("browser.safebrowsing.downloads.remote.enabled", false);
user_pref("browser.safebrowsing.downloads.enabled", false);
user_pref("browser.safebrowsing.reaperEnabled", false);
user_pref("camoufox.firstrun", false);
user_pref("camoufox.telemetry", false);
user_pref("camoufox.update", false);
user_pref("camoufox.crashReporter", false);
user_pref("camoufox.messaging-system", false);
user_pref("camoufox.onboarding", false);
user_pref("camoufox.sponsored", false);
user_pref("camoufox.topSites.sponsored", false);
user_pref("camoufox.remoteSettings", false);
user_pref("camoufox.experiments", false);
user_pref("camoufox.uitour", false);
user_pref("camoufox.mozillaupdates", false);
user_pref("camoufox.pocket", false);
user_pref("camoufox.accounts", false);
user_pref("camoufox.sync", false);
user_pref("camoufox.easySetup", false);
user_pref("camoufox.handoff", false);
user_pref("camoufox.osAuthentication", false);
user_pref("camoufox.iban", false);
user_pref("camoufox.manifest", false);
user_pref("camoufox.showGetAddons", false);
user_pref("camoufox.showMoreFromMozilla", false);
user_pref("camoufox.geolocation", false);
user_pref("camoufox.dnsOverHttps", false);
user_pref("camoufox.connectivity", false);
user_pref("camoufox.fallbackProfile", false);
user_pref("camoufox.AuDbg", false);
user_pref("camoufox.allowCert", false);
user_pref("camoufox.showConsoleSender", false);
user_pref("camoufox.geckoProfiler", false);
user_pref("camoufox.remoteAgent", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.messaging-system.askForEnable", false);
user_pref("browser.messaging-system.whatsNewPanel.enabled", false);
user_pref("browser.startup.homepage_override.mstone", false);
user_pref("termsofuse.firstrun", false);
user_pref("browser.ssb.enabled", false);
user_pref("browser.rights.3.shown", true);
user_pref("browser.sessionstore.resume_from_crash", true);
user_pref("browser.startup.page", 0);
user_pref("browser.startup.homepage", "about:blank");
user_pref("browser.startup.homepage_override.buildID", "");
user_pref("browser.newtabpage.url", "about:blank");
user_pref("general.appname.override", "camio");
user_pref("camoufox.brand.name", "Camio");

// --- Theme (enables Camio's userChrome.css shipped at the profile root) -----
user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true);
user_pref("browser.theme.toolbar-theme", 0);  // dark toolbars
user_pref("browser.in-content.dark-mode", true);
user_pref("ui.systemUsesDarkTheme", 1);

// --- About:newtab identity (hide Pocket/sponsored; keep the surface quiet) ---
user_pref("browser.newtabpage.activity-stream.showSponsored", false);
user_pref("browser.newtabpage.activity-stream.showSponsoredTopSites", false);
user_pref("browser.newtabpage.activity-stream.feeds.section.topstories", false);
user_pref("extensions.pocket.enabled", false);
