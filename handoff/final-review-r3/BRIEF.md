# P194 Brief — final review r3

Study: dead soft-ordering service names in Alpine OpenRC scripts.
Pilot genuine-F 6/36 passed the frozen >=3/36 gate (PROTOCOL.md,
SHA-256 in summary.json protocol_sha256); main study is a census
of all 704 eligible declarants (AMENDMENT.md).

r1 FAIL and r2 FAIL corrections are disclosed in AMENDMENT.md.
r2 fixes (headline unchanged): need contrast is now static-only,
symmetric with soft eligibility — 5 need-dynamic units excluded,
full-frame genuine dead-need 2/714 (including-dynamic sensitivity
2/719), subset 1/554. Parser: whole-word keywords, shell quote
removal, $(...)/backticks never split, comment/quote braces
ignored, last depend() wins (snapshot max 1/file). Channel (b)
scan covers all 57 full-frame dead tokens with $pkgname expansion
(hits unchanged, expansion hits none; RESOLVED_B 10 distinct =
4 install + 6 upstream incl. udev, 9 in soft census). Channel (d)
templates also from OpenRC upstream init.d/*.in (none). Channels
(c)/(e) are pure rules, no token lists; (b) over (e) for
cloud-init documented. summary.json records frame breakdown
704+2+291=997, raw dead occurrences 127 vs 126 dedup-per-unit,
present-set 1,085-16 overlaps=1,069, rpc.rquotad sensitivity
107/46 genuine tokens (unit genuine-F unchanged).

Headline: raw F 83/704 (11.79%), **genuine-F 73/704 (10.37%)**,
genuine-strict-F 71/704 (10.09%). Dead tokens 126 instances /
55 distinct; taxonomy partition (b) 19, (c) 1, (e) 9, (f) 4,
plain 93. Hard `need` contrast full-frame static-only: genuine
dead-need 2/714 vs soft genuine 73/704. Per keyword genuine-F:
use 28/285, after 32/529, before 20/88, want 3/16 (overlap).
Per repo genuine: main 47/194, community 21/363, testing 5/147.
Parser controls 25/25, tests 30/30, verify 83/83.

Attached (10 flat files, units/taxonomy/verify prioritised):
BRIEF.md, RESULTS.md, AMENDMENT.md, summary.json, units.json,
taxonomy.json, verify.py, soft_lib.py, run_main.py, test_cli.py.
Not attached (10-file cap): PROTOCOL.md (SHA in summary.json),
TAXONOMY_AUDIT.md (per-token table; taxonomy.json is the machine
record), paper.tex, README.md, snapshot tarballs (SHA-256 and
sizes in summary.json/RESULTS.md). units.json + taxonomy.json +
summary.json allow full recomputation of 73/704 and verify.py's
83 checks from the attachments alone (snapshot-hash and
snapshot-test checks need raw/, disclosed in verify.py).

Please challenge independently: recompute every number from
units/taxonomy/summary; attack the six upstream-(b) calls,
(c) rpc.rquotad, (f) generic scope, parser completeness,
present-set construction, need static-only framing, and whether
census headline + need contrast are honestly framed.
Give the strongest counter-argument and minimum revisions. End
with a literal FINAL_VERDICT: PASS / REVISE / FAIL line, then one
sentence on whether a standalone checker plugin/CLI is justified
vs upstream aports/OpenRC lint. 请使用谷歌云盘以及任何需要的插件，如果有了的话就算了。
