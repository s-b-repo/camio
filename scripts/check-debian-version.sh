#!/usr/bin/env bash
# Fail when `debian/changelog` and `Cargo.toml` name different versions.
#
# Kali's new-tool template asks which version should be packaged, and it must
# match a tagged release. `debian/changelog` is a hand-maintained file, so after
# every release it is silently behind until somebody notices — and the notice
# arrives from a distro reviewer rather than from CI. This makes the drift a
# build failure with both numbers printed.
#
# Exit codes: 0 in sync, 1 out of sync or unreadable.

set -euo pipefail

cd "$(dirname "$0")/.."

crate_version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
debian_version="$(dpkg-parsechangelog -S Version 2>/dev/null || true)"

if [[ -z "$crate_version" ]]; then
    echo "check-debian-version: could not read the crate version from Cargo.toml" >&2
    exit 1
fi
if [[ -z "$debian_version" ]]; then
    echo "check-debian-version: could not read the version from debian/changelog (is dpkg-dev installed?)" >&2
    exit 1
fi

# `0.7.0` (crate) and `0.7.0-1` (Debian) are the same release: the Debian
# revision is the packaging revision, not the upstream one. Only the upstream
# part has to agree.
debian_upstream="${debian_version%%-*}"

if [[ "$debian_upstream" != "$crate_version" ]]; then
    cat >&2 <<EOF
check-debian-version: out of sync
  Cargo.toml         : $crate_version
  debian/changelog   : $debian_version (upstream part: $debian_upstream)

Fix: update the top entry of debian/changelog to ${crate_version}-1, e.g.

  dch --newversion ${crate_version}-1 --distribution kali-dev \\
      --create -M 'Sync with release v${crate_version}'

EOF
    exit 1
fi

echo "check-debian-version: in sync ($crate_version / $debian_version)"