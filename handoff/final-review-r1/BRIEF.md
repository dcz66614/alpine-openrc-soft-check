# P194 Brief — final review r1

Study: dead soft-ordering service names in Alpine OpenRC scripts.
Pilot genuine-F 6/36 passed the frozen >=3/36 gate (PROTOCOL.md);
main study is a census of all 703 eligible declarants (AMENDMENT.md).

Headline: raw F 81/703 (11.52%), **genuine-F 71/703 (10.10%)**,
genuine-strict-F 69/703 (9.82%). Dead tokens 114 instances /
49 distinct; taxonomy partition (b) 19, (c) 1, (e) 9, (f) 4,
plain 81. Hard `need` contrast: genuine dead-need 1/557 declarants
vs soft genuine 71/703. Per keyword genuine-F: use 26/283,
after 32/528, before 20/88, want 3/16 (overlap). Per repo genuine:
main 46/193, community 20/363, testing 5/147.

Attached (10 flat files): BRIEF.md, RESULTS.md, TAXONOMY_AUDIT.md,
summary.json, units.json, taxonomy.json, run_main.py, soft_lib.py,
verify.py, paper.tex. PROTOCOL.md/NOVELTY.md not attached: protocol
hash is in summary.json; novelty conclusion — no prior frozen-frame
measurement of dead OpenRC soft-ordering names in Alpine found
(non-exhaustive search 2026-12-28); rejected mechanisms Arduino
depends, Open VSX extensionPack (already measured), QGIS
plugin_dependencies, Grafana dependencies.plugins. Snapshot
tarballs not attached (raw/ symlink to pilot snapshot; SHA-256 in
summary.json and RESULTS.md). CLI/tests not attached; verify.py
counts and runs tests only in the full tree.

Please challenge independently: recompute every number from
units.json/taxonomy.json/summary.json; attack the (b)
upstream-installed calls (avahi-daemon, cloud-init(-local),
zfs-import/mount, udev), the (c) rpc.rquotad call, (f) generic
scope, parser completeness (first-command lines only, dynamic
exclusions), present-set construction, and whether census
headline + need contrast are honestly framed. Give the strongest
counter-argument and minimum revisions. End with a literal
FINAL_VERDICT: PASS / REVISE / FAIL line, then one sentence on
whether a standalone checker plugin/CLI is justified vs upstream
aports/OpenRC lint. Please use Google Drive and any plugins you
need, if you already have them that is fine.
