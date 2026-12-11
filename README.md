# RADO

An early antivirus for Windows, written in Rust. It reads files and never runs them, and it
can quarantine what it finds. It does not replace Microsoft Defender or a commercial
antivirus.

| Folder | What it is |
| --- | --- |
| [app](app) | desktop app, detection engine, background service and kernel drivers |

## Download

Releases are listed on the [Releases](https://github.com/cerbiss/rado-app/releases) page. The
installer contains the desktop app only, not the background service or the drivers. Remove it
from Windows Settings, under Apps.

To build it yourself, see [app/README.md](app/README.md).

## Code signing policy

Releases are **not signed yet**, so Windows warns before running them. RADO is applying to
SignPath Foundation. Once accepted, signed releases will carry: free code signing provided by
[SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

- Author, reviewer and approver: [cerbiss](https://github.com/cerbiss)
- Changes from anyone else are reviewed before they are merged.
- Installers are built from this repository by GitHub Actions.
- Every signing request is approved by hand.
- The kernel drivers are not part of the releases.

## Privacy

See [PRIVACY.md](PRIVACY.md).

## Licence

GPL-3.0: see [LICENSE](LICENSE). Material from other projects is listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
