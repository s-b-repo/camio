# Suggesting Camio for Kali Linux

This document makes Camio turnkey to propose for inclusion in Kali Linux. It
covers Kali's inclusion criteria, how Camio meets them, the packaging that ships
in this repo, and a ready-to-send request.

> Kali's exact submission mechanism changes over time. Always confirm the current
> process at <https://www.kali.org/docs/> ("Submitting tools to Kali" / the Kali
> policy pages) and on Kali's packaging GitLab at
> <https://gitlab.com/kalilinux/packages>. As of writing, new-tool requests are
> made by opening an issue / packaging request on Kali's GitLab, ideally with the
> requester helping with packaging.

## 1. Does Camio qualify?

Kali accepts tools that are free/open-source, useful for security work, actively
maintained, and reasonably packageable. Camio's fit:

| Kali criterion | Camio |
|---|---|
| **Free / open source (DFSG)** | MPL-2.0 (see `LICENSE`), a DFSG-free license already used in Debian/Kali (Firefox, Camoufox). |
| **Security relevance** | A web-security testing workbench (Repeater/Intruder/Scanner/Decoder/Comparer/Sequencer-class tools, Burp/HAR import, MCP) — core offensive-web tooling. |
| **Not a duplicate / adds value** | Unique differentiator: fingerprint-transparent tool traffic (matched BoringSSL engine pinned to the browser), plus a native UI, a web UI, and a built-in MCP server. |
| **Maintained** | Active repo, CI (build/test/clippy) and a weekly security audit (`cargo-deny`); pinned, audited dependencies. |
| **Packageable** | Rust workspace producing two binaries (`camio` CLI, `camio-app` desktop); ships man pages for both, a `.desktop` entry, an icon, `debian/watch`, and a `debian/` tree that builds and passes `lintian` with no errors. |
| **Lawful / honest** | Authorized-use framing throughout; measures fingerprint parity, never claims undetectability; safe defaults (SSRF guard, confirmations, active checks off by default). |

## 2. What ships for packaging

- `LICENSE` — full MPL-2.0 text.
- `man/camio.1` — manual page for the `camio` binary; `man/camio-app.1` for the
  desktop binary. Debian policy requires one per binary.
- `packaging/camio.desktop` — menu entry (Development;Security;Network), with the
  matching `browser/branding/camio-logo.svg` installed as the `camio` hicolor icon
  so the entry resolves rather than showing a broken image.
- `debian/` — `control` (two binary packages), `rules`, `changelog`,
  `copyright` (DEP-5), `source/format`, `watch`, `camio.manpages`,
  `camio-gui.manpages`, `camio-gui.install`.
- `scripts/check-debian-version.sh` — CI guard that fails when
  `debian/changelog` and `Cargo.toml` name different versions (Kali's template
  asks for a version that matches a tagged release, and a hand-edited changelog
  silently drifts after every release).
- `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`.
- CI: `.github/workflows/ci.yml` (fmt, clippy `-D warnings`, bad-pattern audit,
  the version guard, `lintian` on the built package, tests) and `security.yml`.

## 3. Packaging notes (the honest parts)

- **Vendoring.** Debian/Kali package builds are network-isolated, and `cargo`
  wants crates.io. Generate a vendored tree with

      cargo vendor --versioned-dirs vendor

  which writes both `vendor/` and the `.cargo/config.toml` that points cargo at
  it; ship both in the source tarball. `debian/rules` detects the *config file*
  (not the directory — this repo already has a `vendor/` meaning the Camoufox
  engine download, and matching on that forced `--offline` with nothing vendored,
  which broke every build) and adds `--offline` when it is present. Without it
  the build falls back to the registry and only works where crates.io is
  reachable.
- **Two packages, one runtime dependency surface each.** `camio` is the CLI, its
  MCP server and the engine — no display stack, no desktop session. `camio-gui`
  is the native desktop workbench (`camio-app`), which pulls those in. Users on
  a server or in a container install `camio` alone. Both are always built from
  one `cargo build` (they share the workspace crates; building them separately
  would compile those crates twice), so the display build-deps sit in the
  source stanza rather than being split.
- **Tests do not run at package-build time.** The suite binds ephemeral loopback
  ports to boot real servers, which is precisely what an isolated buildd does not
  offer for reasons unrelated to the code. CI runs the full suite on every push
  and tag; opt back in at build time with `DEB_BUILD_OPTIONS=test`.
- **The browser engine is separate.** Camoufox/LibreWolf is a large native engine
  managed outside the Rust dependency set; `Recommends: camoufox | librewolf`.
- **MSRV.** Current dependencies (rusqlite 0.42) need a recent `rustc`; Kali's
  toolchain satisfies this. Adjust the `rustc` Build-Depends version to match.

## 4. Pre-submission checklist

- [x] Tagged releases exist (`v0.1.0` … `v0.7.0`), each producing binaries.
- [x] `debian/changelog` matches `Cargo.toml` (`scripts/check-debian-version.sh`
      fails CI otherwise).
- [ ] `cargo build --release -p camio-cli` produces a working `camio`.
- [ ] `cargo test --workspace`, `cargo clippy -D warnings`, `cargo deny check` pass.
- [x] `LICENSE`, man pages for both binaries, `.desktop` + icon, and `debian/`
      are present.
- [x] `dpkg-buildpackage` completes and `lintian --fail-on=error` is clean
      (checked in CI on every push).
- [ ] README states authorized-use scope and the measured-not-asserted claim.

## 5. Draft request (copy/paste)

> **Tool suggestion: Camio — fingerprint-transparent web security workbench**
>
> **Homepage / source:** https://github.com/s-b-repo/camio
> **License:** MPL-2.0 (DFSG-free)
> **Language:** Rust (single `camio` binary; optional native GUI)
>
> Camio is a free, local-first web security testing workbench built around the
> Camoufox anti-detect Firefox engine. Its differentiator is *fingerprint
> transparency*: tool-originated traffic (Replay, Intruder-class fuzzing,
> Scanner, MCP) is sent through a BoringSSL-based client whose JA3/JA4 and HTTP/2
> fingerprint is derived from and pinned to the same profile the managed browser
> uses — so authorized testing isn't blocked or distorted *because of the tool*.
>
> It includes a CamioQL (HTTPQL-compatible) query language, a passive scanner,
> bounded Intruder-class campaigns, Convert/Decoder/Comparer, Burp items XML and
> HAR import, a sequencer, a native desktop app and a loopback web UI, a plugin
> system, and a built-in MCP server — all under one shared scope + authorization
> policy with an SSRF guard and off-by-default active checks.
>
> It is FOSS, actively maintained, has CI plus a weekly `cargo-deny` security
> audit, and ships a man page, a `.desktop` entry, and a `debian/` packaging
> skeleton. I'm happy to help with packaging.

*Author's note:* before sending, confirm Camio builds from a clean checkout on the
target Kali release and that you are comfortable maintaining it, since Kali
expects tools to be kept current.
