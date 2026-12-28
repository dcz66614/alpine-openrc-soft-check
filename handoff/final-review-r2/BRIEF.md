# P194 Brief — final review r2

Study: dead soft-ordering service names in Alpine OpenRC scripts.
Pilot genuine-F 6/36 passed the frozen >=3/36 gate (PROTOCOL.md);
main study is a census of all 704 eligible declarants (AMENDMENT.md).

r1 was FAIL; corrections applied and disclosed in AMENDMENT.md:
parser now counts only depend() declarations (brace same/next line),
including semicolon/&&-chained and backslash-continued commands;
chained glob marks dynamic. e2guardian/dansguardian became eligible,
makedumpfile/kdump became dynamic. Eligible 703->704, F 81->83,
genuine-F 71->73, strict 69->71. Hard need contrast is now
full-frame 2/719 (subset 1/559 labelled). nut-upsd (b) evidence
recorded and re-derived. Channel (d) dynamic-provide template
matching implemented (zero templates in snapshot). Upstream-(b)
tokens are six incl. udev; reversing udev alone does not move soft
genuine-F but raises full-frame genuine dead-need to 6/719.

Headline: raw F 83/704 (11.79%), **genuine-F 73/704 (10.37%)**,
genuine-strict-F 71/704 (10.09%). Dead tokens 126 instances /
55 distinct; taxonomy partition (b) 19, (c) 1, (e) 9, (f) 4,
plain 93. Hard `need` contrast full-frame: genuine dead-need
2/719 declarants vs soft genuine 73/704. Per keyword genuine-F:
use 28/285, after 32/529, before 20/88, want 3/16 (overlap).
Per repo genuine: main 47/194, community 21/363, testing 5/147.
Parser controls 18/18, tests 20/20.

Attached (10 flat files): BRIEF.md, RESULTS.md, TAXONOMY_AUDIT.md,
PROTOCOL.md, AMENDMENT.md, summary.json, soft_lib.py, run_main.py,
test_cli.py, paper.tex. units.json/taxonomy.json/verify.py/README.md
not attached due to 10-file cap; summary.json carries census,
slices, per-keyword/repo, need full-frame and taxonomy audit
aggregates, and run_main.py regenerates units/taxonomy from the
snapshot (SHA-256 in summary.json/RESULTS.md; tarballs not attached).
Novelty: no prior frozen-frame measurement found (non-exhaustive
search 2026-12-28); rejected Arduino depends, Open VSX
extensionPack (already measured), QGIS plugin_dependencies,
Grafana dependencies.plugins.

Please challenge independently: recompute every number; attack the
six upstream-(b) calls, (c) rpc.rquotad, (f) generic scope, parser
completeness after correction, present-set construction, and
whether census headline + need contrast are honestly framed.
Give the strongest counter-argument and minimum revisions. End
with a literal FINAL_VERDICT: PASS / REVISE / FAIL line, then one
sentence on whether a standalone checker plugin/CLI is justified
vs upstream aports/OpenRC lint. 请使用谷歌云盘以及任何需要的插件，如果有了的话就算了。
