# P194 Results — Alpine OpenRC soft-ordering dead names

Date: 2026-12-28. Deterministic scripts only; init scripts and
APKBUILDs text-parsed, never executed. Snapshot: aports master
tarball SHA-256 df52823251b1e8a87705c513d764f106981cc0d234bad2cca65ee76dcf016c88,
OpenRC 0.64.3 tarball SHA-256 bc956613454ef09b53d8080e6d1d2634d19276ab3c2195ef7fbcfda56e5b9f75
(retrieved 2026-12-28; see PROTOCOL.md). The frozen tarballs are
included in raw/ in this repository.

## Mechanism

Alpine OpenRC scripts (`*.initd` in aports) declare soft relationships
in `depend()` with `use` / `after` / `before` / `want`. All four are
non-failing: the target is used or ordered against only if it exists,
and nothing checks that the name resolves to any service. A renamed
or removed target leaves boot green with the ordering silently lost.

## Headline (census, no sampling interval)

- Frame 997 `*.initd` files; eligible soft declarants 704.
- Present set 1,069 names: components 983 initd basenames + 29 aports
  `provide` virtuals + 63 OpenRC upstream base services + 10 upstream
  provide = 1,085, minus 16 pairwise overlaps (listed in summary.json
  universe.pairwise_overlaps) = 1,069.
- Raw F **83/704 (11.79%)**, N 621/704, U 0.
- **Genuine-F 73/704 (10.37%)** after the taxonomy audit resolves
  20 of 126 dead-token instances through hidden channels.
- Genuine-strict-F **71/704 (10.09%)** excluding 3 generic tokens
  (dhcp, X, lo; 4 instances).
- Dead tokens: 126 instances (deduplicated per unit; 127 raw
  occurrences — udevmon declares dev-settle under both want and
  after), 55 distinct; genuine 106 instances, 45 distinct.
  Frame breakdown: 704 eligible + 2 soft-dynamic excluded
  (bordeaux, kdump) + 291 with no static soft declaration = 997. Top genuine: mysql 10, checkfs 9, ypbind 9,
  coldplug 7, quota 5, hotplug 4, lm_sensors 4.

## Slices (continuity only)

Pilot F 6/36, genuine 6/36; additional-240 F 26/240, genuine 21/240;
surplus-428 F 51/428, genuine 46/428, strict 44/428. The census is
the headline; slices are not pooled estimates.

## Per keyword (declarants / F / genuine-F; keywords overlap)

use 285 / 30 / 28; after 529 / 36 / 32; before 88 / 24 / 20;
want 16 / 3 / 3.

## Per repo (genuine-F / eligible; raw F)

main 47/194 (F 48), community 21/363 (F 27), testing 5/147 (F 8).
Main-repo scripts carry most of the rot, consistent with older
Gentoo-derived init scripts.

## Hard-field contrast

Static-only rule applied symmetrically: just as soft-dynamic units
are ineligible, the 5 need-dynamic units (pulseaudio, distccd,
nfs, nfsclient, nfsmount) are excluded from the need contrast.
Full frame: static `need` declarants 714; raw dead-need units 8,
genuine dead-need **2/714** (redis-openvas, udev-settle) after the
same (a)-(d) channels resolve udev (4 units), avahi-daemon and
nut-upsd (community/nut APKBUILD installs etc/init.d/nut-upsd).
Including the need-dynamic units: 2/719 (sensitivity, summary.json).
Soft-eligible subset only: genuine dead-need 1/554. Soft genuine
73/704 vs hard genuine 2/714: the policed field is clean, the
silent fields rot. If the udev upstream-(b) call were reversed,
full-frame genuine dead-need would rise to 6/714; reversing
all six upstream-(b) calls (udev 4 units + avahi-daemon 1 unit)
would raise it to **7/714**.

## Taxonomy summary

126 dead instances partition: (b) APKBUILD/upstream-installed 19
(9 distinct in the soft census; channel (b) holds 10 distinct
incl. need-only nut-upsd = 4 APKBUILD install-target hits
re-derived from the snapshot (ip6tables, spamd, libvirtd,
nut-upsd) + 6 upstream-installed tokens on recorded evidence
(avahi-daemon, cloud-init, cloud-init-local, zfs-import,
zfs-mount, udev), each applied only when its evidencing
package is in the snapshot and the token is dead in
this snapshot; the four install-rename tokens additionally
require their destination-exact install line in that APKBUILD
-- all ten recorded tokens meet these conditions here),
(c) instance-prefix 1, (e) package-name 9,
(f) generic 4, plain 93. (e) is reported only when no earlier
channel resolves: cloud-init is both a package name and
(b)-resolved, counted (b), with package_dir_exists recorded in
taxonomy.json. (a) case and (d) dynamic-provide resolve nothing
(re-derived in run_main.py over aports initd AND OpenRC upstream
init.d/*.in: zero case matches, zero dynamic provide templates).
Install-target scan covers all 57 dead tokens in the full frame
(soft + need) including $pkgname/${pkgname} expansion: hits only
ip6tables, spamd, libvirtd, nut-upsd; $pkgname-expansion hits none.
Full per-token audit: TAXONOMY_AUDIT.md.

## Limitations

Basename presence counts even if installed under another name
(understates dead); the six upstream-installed (b) calls
(avahi-daemon, cloud-init, cloud-init-local, zfs-import, zfs-mount,
udev) rest on APKBUILD build-system evidence plus Alpine/Gentoo
documentation, not on unpacking those upstream tarballs — reversing
all six raises genuine-F to at most 78/704, udev alone does not move
soft genuine-F but raises genuine dead-need 2/714 to 6/714.
rpc.rquotad (c) resolution is a frozen-rule call with a recorded
semantic caveat (rpc is a virtual, not an instance family): counting
it genuine would make genuine tokens 107 instances / 46 distinct,
unit genuine-F unchanged (nfs genuine via quota/ypbind). Dynamic soft declarations are ineligible by construction
(incl. makedumpfile/kdump `before *` after the r1 parser correction;
see AMENDMENT.md). Parser counts only depend() declarations,
including chained/continued commands; declarations built via
eval, source/. of another file, or indirect variable expansion
are outside the static grammar (such units are dynamic/ineligible
when the token is non-literal, and a sourced depend() is not
followed). The present set counts every OpenRC upstream
init.d/*.in basename (63) without filtering to the subset
Alpine's openrc package actually installs on Linux; that can
only overstate presence and understate dead names (conservative
for genuine-F), and is disclosed rather than modelled. Channel (d) template matching is exact and
limited to the frozen dead-token grammar: a dynamic span matches
only [A-Za-z0-9._+-]+ (never '/'), POSIX bracket classes are
modelled, an invalid range such as [z-a] resolves nothing and
cannot crash the classifier, and (d) resolves dead tokens only
(no templates exist in this snapshot). Channel (b) install-target
re-derivation is destination-exact (four boundaries): the
etc/init.d/<token> path must be the destination operand, not a
source (install/cp from it, an ln -s target, or mv away from it
do not resolve); the destination basename must be exactly the
token (etc/init.d/ip6tables-save and .../ip6tables.initd do not
resolve ip6tables -- negative example; a directory destination
etc/init.d/ resolves only a source whose basename is exactly the
token); placement commands count at command position after
then/do/else, in a subshell, after a pipe, or behind
command/sudo/doas/env prefixes, while heredoc bodies, comments
and mere mentions do not; and $pkgname expansion applies in the
destination only with the exact-suffix rule. Estimand is name resolvability in the frozen
snapshot, not observed boot impact.

## Reproduce

`python3 scripts/run_main.py` regenerates summary.json / units.json /
taxonomy.json; `python3 scripts/verify.py` checks them;
`python3 src/alpine_openrc_soft_check.py raw/aports-master.tar.gz
raw/openrc-0.64.3.tar.gz` prints F 83/704, genuine-F 73/704,
genuine-strict-F 71/704 plus flagged units, exit 1 (genuine-F>0). Parser controls 36/36, tests 68/68, verify 122/122.
