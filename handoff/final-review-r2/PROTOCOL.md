# P194 Pilot Protocol (frozen 2026-12-28, before classification)

## Mechanism

Alpine Linux packages ship OpenRC service scripts as `*.initd`
files in aports, installed to `/etc/init.d/<name>`. A script's
`depend()` function declares relationships with other services:
`need` (hard), `use` (soft: start first only if in the
runlevel), `want` (try to start if installed, do not care if
it fails), `after`/`before` (ordering only, no dependency),
and `provide` (offer a virtual service name such as `net`,
`dns`, `logger`, `cron`). OpenRC service script guide, read
2026-12-28:
https://git.hydrar.de/jmarya/knowledge/raw/commit/32803e7ed49cb33fa02d91c256ed6b2a944e476d/technology/linux/openrc%20Service%20Script.md

Nothing resolves a soft keyword's target name against the set
of services that exist. If the target service was renamed or
removed from Alpine, the declaration silently does nothing:
boot stays green, the intended start ordering is lost, and no
tool warns. This is soft-ordering name rot, distinct from
optional-dependency suggestion fields (P146–P193) and from
Alpine package metadata `install_if` (P188). The neighbouring
hard field `need` fails loudly and is measured only as
context, never pooled with the soft estimand.

Outcome-blind feasibility (before freeze, pool/format counts
only, no target resolution inspected): aports snapshot 997
`*.initd` files, 706 soft-keyword declarants, 703 static
eligible (below). Rejected candidate mechanisms are listed in
NOVELTY.md (Arduino depends — install fails; Open VSX
extensionPack — already measured by Bloom Security 2026 and
since policed; QGIS plugin_dependencies — field absent from
the repository index; Grafana dependencies.plugins — 10
declarants, pool-infeasible).

## Snapshot

- `raw/aports-master.tar.gz`, 14,934,668 bytes, SHA-256
  `df52823251b1e8a87705c513d764f106981cc0d234bad2cca65ee76dcf016c88`,
  from
  `https://gitlab.alpinelinux.org/alpine/aports/-/archive/master/aports-master.tar.gz`,
  retrieved 2026-12-28.
- `raw/openrc-0.64.3.tar.gz`, 277,775 bytes, SHA-256
  `bc956613454ef09b53d8080e6d1d2634d19276ab3c2195ef7fbcfda56e5b9f75`,
  from `https://github.com/OpenRC/openrc/archive/0.64.3.tar.gz`,
  retrieved 2026-12-28. Version matches Alpine's packaged
  OpenRC (`main/openrc/APKBUILD` pkgver=0.64.3 in the aports
  snapshot); used only for the base-service universe.
- Init scripts and APKBUILDs are text-parsed only, never
  executed.

## Frame, universe, eligibility

- Unit = one `*.initd` file in the aports snapshot, path
  `<repo>/<pkg>/<file>.initd` (repo in main/community/testing
  etc. as present). Frame = 997 units. Duplicate basenames in
  different packages are separate units (they are separate
  declarants); the resolution universe deduplicates names.
- Parsing: full-line comments stripped. A soft declaration is
  a line whose first command is `use`, `after`, `before` or
  `want` (any indent, any context — counted as declared).
  Tokens are the whitespace-separated words after the command,
  cut at a `#` comment word or `;`. Supported token:
  `^[A-Za-z0-9][A-Za-z0-9._+-]*$`. A line whose tokens include
  anything else (variables, quotes, substitutions) is dynamic.
- Eligible declarant: at least one supported soft token and
  no dynamic soft declaration. Pool gate: eligible >= 276
  (probe: 703).
- Order: ascending `sha256("p194:" + path)` hex, where path
  is the snapshot-relative path without the leading
  `aports-master/`. Pilot = first 36 eligible; additional =
  next 240 eligible (context only, no pooling into the pilot
  estimand). Surplus eligible beyond 276 are not classified.

## Classification

Resolution universe (present set), built from the whole
snapshot, not only eligible units:

1. Basename of every `*.initd` file in aports, minus the
   `.initd` suffix.
2. Every literal `provide` token in any aports `*.initd`
   file (same token grammar).
3. Basename of every `init.d/*.in` file in the OpenRC 0.64.3
   tarball, minus the `.in` suffix (base services such as
   `localmount`, `bootmisc`, `hostname`, `swap`, `root`).
4. Every literal `provide` token in those upstream
   `init.d/*.in` files.

A soft token is present if it is in the present set, exact
case; dead otherwise. A unit is F if any soft token is dead,
else N. U = 0 by eligibility construction; conclusive =
F + N. Bounds [F/36, F/36].

Known conservative/inflating choices, disclosed: basename
presence counts even if that initd file is installed under a
different name by its APKBUILD (understates dead names);
conversely a service installed under a name that is no
initd basename anywhere (APKBUILD rename, upstream-installed
script) counts dead at classification and is resolved only
in the taxonomy audit (overstates F, not genuine). Dotted
instance names (e.g. `agetty.tty1`, `net.eth0`) count dead
at classification unless literally present; the taxonomy
audit treats a present prefix as a resolution channel.

Context (not pooled): hard `need` tokens in pilot units,
classified against the same present set, reported separately
as the policed-field contrast.

## Taxonomy / genuine (frozen before classification)

For pilot F units, every dead token is audited against hidden
resolution channels before any genuine conclusion:

(a) case-insensitive match to a present-set name;
(b) APKBUILD channel: any APKBUILD in the snapshot installs
    a service under the token name (`etc/init.d/<token>` as
    install target, with `$pkgname`/`${pkgname}` expansion),
    or the token's package ships an upstream init script
    installed by its build system (manual re-read of that
    package's APKBUILD);
(c) instance channel: token contains `.` and its prefix
    before the first dot is in the present set, or the token
    is a present-set name plus a version/instance suffix
    pattern documented in the audit;
(d) dynamic provide channel: a `provide` declaration with
    variables/loops in some initd file that generates the
    token (manual search of snapshot provide lines);
(e) package-name channel (reported, not excluded): token
    equals an aports package directory name that ships no
    initd service — the ordering target still does not exist
    as a service on Alpine;
(f) external/generic channel (reported): token is a generic
    role name or a service from outside Alpine that the
    declaration plausibly targets for forward compatibility.

A dead token is genuine if none of (a)–(d) resolves it.
Genuine-strict additionally excludes tokens explained by
(f). A unit is genuine-F if it has at least one genuine dead
token; genuine-strict-F likewise. Taxonomy categories are
assigned per dead token with priority (a) > (b) > (c) > (d)
> (f) > plain, and must partition the pilot dead tokens.

## Gate

GO to main study iff genuine-F >= 3/36 in the pilot.
Otherwise NO-GO, reported honestly with the taxonomy
explanation. Additional-240 context is reported either way
but never rescues a failed pilot gate.
