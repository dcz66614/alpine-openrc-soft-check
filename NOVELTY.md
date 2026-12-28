# P194 Novelty search (2026-12-28, before classification)

Mechanism: Alpine Linux OpenRC service scripts (`*.initd` in
aports) whose soft dependency/ordering declarations
(`use` / `after` / `before` / `want` inside `depend()`) name a
service that no Alpine package provides — not an init script name
in aports, not a literal `provide` virtual name, not an OpenRC
upstream base service. OpenRC soft keywords are explicitly
non-failing: `use` starts the target first only if it is in the
runlevel, `after`/`before` are ordering-only, `want` tries but
does not care. A renamed/removed target therefore leaves boot
green with the intended ordering silently lost; nothing warns
that the name resolves to nothing at all.

Searches run 2026-12-28 (web search, non-exhaustive):

- "OpenRC depend after use service does not exist silently
  ignored ordering" — OpenRC service script guide
  (https://git.hydrar.de/jmarya/knowledge/raw/commit/32803e7ed49cb33fa02d91c256ed6b2a944e476d/technology/linux/openrc%20Service%20Script.md):
  `use` is soft ("if dns, logger or netmount is in this runlevel
  start it before, but we don't care if it's not"), `after`
  declares ordering "without creating a dependency", `want`
  tries to start the target "but we don't care if it starts",
  `provide` offers virtual names such as `cron`. No check that
  a soft target name exists anywhere.
- "Alpine OpenRC initd depend after use nonexistent service
  silently ignored audit" — general OpenRC architecture pages
  only; no frozen-frame audit of dead soft-ordering names found.
- "rc_depend depend() OpenRC lint check service exists aports"
  — no aports lint for soft-target existence found; neighbouring
  hard field `need` fails loudly when its target cannot start,
  the soft fields are not policed.

Rejected candidate mechanisms (outcome-blind, before freeze):

- Arduino Library Manager `depends=`: a name absent from the
  index makes installation fail (`No valid dependencies
  solution found` in Arduino CLI; IDE 2.x fails silently but
  the library does not install) — not a green-install silent
  contract, and arduino-lint already flags unavailable items.
- Open VSX / VS Code `extensionPack` dangling references:
  already measured by Bloom Security "Extension Resurrection"
  (2026-08-13; Open VSX 94/321 packs, VS Code Marketplace
  677/4,179) and both marketplaces have since added checks.
- QGIS `plugin_dependencies`: official repository
  `plugins.xml` (4,875 plugins, retrieved 2026-12-28) does not
  carry the field, so no frozen frame without downloading
  every plugin zip; install prompts the user about
  dependencies, so a dead name is not fully silent.
- Grafana catalog `dependencies.plugins`: only 10 declarants
  among 391 catalog plugins (per-plugin API count,
  2026-12-28) — pool-infeasible.
- MacPorts: P193, excluded by tasking.

Factory-internal non-duplication: soft-field pilots already run
include AUR/Arch/MSYS2 optdepends, CRUX Optional (P190),
DokuWiki similar (P191), Gentoo optfeature (P192), MacPorts
default_variants (P193), Debian/Fedora/openSUSE weak deps,
CRAN/Composer/Scoop/opam/Jenkins/Factorio/Luanti/Modrinth/
CKAN/Hangar/ESOUI/Foundry/TYPO3/Flarum optional fields,
Source Mage optional_depends, Alpine install_if (P188),
Ember ordering, FreeBSD default-off option-helper dependencies
(P187), Homebrew formula conflicts (P174), AUR conflicts
(P175), Julia weakdeps (P161), Hex optional (P170), conda
run_constrained (P167). Alpine install_if measured package
metadata; P194 measures OpenRC service-ordering names, a
different field in a different resolution universe (service
names + `provide` virtuals + OpenRC base services). No prior
factory pilot audited init-system soft-ordering names.

Outcome-blind feasibility (pool/format counts only, no target
resolution inspected, 2026-12-28): aports snapshot 997
`*.initd` files; 706 with a soft-keyword line; 703 static
eligible under the protocol definition; 3 files with a
dynamic soft token. OpenRC upstream 0.64.3 tarball (the
version Alpine packages, per main/openrc/APKBUILD) supplies
the base-service universe.

Conclusion: no prior frozen-frame prevalence measurement of
dead OpenRC soft-ordering service names in Alpine found
(non-exhaustive search).
