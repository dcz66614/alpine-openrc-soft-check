# P194 Results — Alpine OpenRC soft-ordering dead names

Date: 2026-12-28. Deterministic scripts only; init scripts and
APKBUILDs text-parsed, never executed. Snapshot: aports master
tarball SHA-256 df52823251b1e8a87705c513d764f106981cc0d234bad2cca65ee76dcf016c88,
OpenRC 0.64.3 tarball SHA-256 bc956613454ef09b53d8080e6d1d2634d19276ab3c2195ef7fbcfda56e5b9f75
(retrieved 2026-12-28; see PROTOCOL.md). raw/ is a symlink to the
pilot snapshot directory.

## Mechanism

Alpine OpenRC scripts (`*.initd` in aports) declare soft relationships
in `depend()` with `use` / `after` / `before` / `want`. All four are
non-failing: the target is used or ordered against only if it exists,
and nothing checks that the name resolves to any service. A renamed
or removed target leaves boot green with the ordering silently lost.

## Headline (census, no sampling interval)

- Frame 997 `*.initd` files; eligible soft declarants 703.
- Present set 1,069 names (983 initd basenames + 29 aports `provide`
  virtuals + 63 OpenRC upstream base services + 10 upstream provide).
- Raw F **81/703 (11.52%)**, N 622/703, U 0.
- **Genuine-F 71/703 (10.10%)** after the taxonomy audit resolves
  20 of 114 dead-token instances through hidden channels.
- Genuine-strict-F **69/703 (9.82%)** excluding 3 generic tokens
  (dhcp, X, lo; 4 instances).
- Dead tokens: 114 instances, 49 distinct; genuine 94 instances,
  39 distinct. Top genuine: mysql 10, checkfs 9, ypbind 9,
  coldplug 7, quota 5, hotplug 4, lm_sensors 4.

## Slices (continuity only)

Pilot F 6/36, genuine 6/36; additional-240 F 25/240, genuine 20/240;
surplus-427 F 50/427, genuine 45/427, strict 43/427. The census is
the headline; slices are not pooled estimates.

## Per keyword (declarants / F / genuine-F; keywords overlap)

use 283 / 28 / 26; after 528 / 36 / 32; before 88 / 24 / 20;
want 16 / 3 / 3.

## Per repo (genuine-F / eligible; raw F)

main 46/193 (F 47), community 20/363 (F 26), testing 5/147 (F 8).
Main-repo scripts carry most of the rot, consistent with older
Gentoo-derived init scripts.

## Hard-field contrast

Census `need` declarants 557; raw dead-need units 3, genuine
dead-need **1/557** (redis-openvas) after the same (b) channel
resolves udev and the nut-upsd rename install. Soft genuine
71/703 vs hard genuine 1/557 in the same scripts: the policed
field is clean, the silent fields rot.

## Taxonomy summary

114 dead instances partition: (b) APKBUILD/upstream-installed 19,
(c) instance-prefix 1, (e) package-name 9, (f) generic 4,
plain 81. (a) case and (d) dynamic-provide resolve nothing
(re-derived in run_main.py: zero case matches, zero dynamic
provide lines). Full per-token audit: TAXONOMY_AUDIT.md.

## Limitations

Basename presence counts even if installed under another name
(understates dead); upstream-installed (b) calls for avahi-daemon,
cloud-init(-local), zfs-import/mount rest on APKBUILD build-system
evidence plus Alpine/Gentoo documentation, not on unpacking those
upstream tarballs; rpc.rquotad (c) resolution is a frozen-rule call
with a recorded semantic caveat and does not affect any unit's
genuine status. Dynamic soft declarations (3 files) are ineligible
by construction. Estimand is name resolvability in the frozen
snapshot, not observed boot impact.

## Reproduce

`python3 scripts/run_main.py` regenerates summary.json / units.json /
taxonomy.json; `python3 scripts/verify.py` checks them;
`python3 src/alpine_openrc_soft_check.py raw/aports-master.tar.gz
raw/openrc-0.64.3.tar.gz` prints F 81/703, genuine-F 71/703,
genuine-strict-F 69/703. Parser controls 12/12.
