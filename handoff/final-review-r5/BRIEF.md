# P194 Brief — final review r5 (last round, same conversation)
Study: dead soft-ordering names in Alpine OpenRC scripts. Pilot
genuine-F 6/36 passed frozen >=3/36; main census 704 eligible.
Headline unchanged every round since r1 correction: raw F 83/704
(11.79%), genuine-F 73/704 (10.37%), strict 71/704 (10.09%).
Dead 126 instances/55 distinct; taxonomy (b)19 (c)1 (e)9 (f)4
plain93. Hard need static-only genuine dead-need 2/714 full-frame
(719 incl. 5 need-dynamic), 1/554 census subset. Per keyword
genuine use 28/285 after 32/529 before 20/88 want 3/16. Per repo
main 47/194 community 21/363 testing 5/147.
r4 FAIL fixes (AMENDMENT.md r4 correction): context-stack scanner
-- separators only at top level, never inside quotes/backticks/
$(...)/${...}; provide svc-${name}, use ${a:-b c} dns,
need ${extra} broken_svc parse whole; quotes restart inside
substitutions, per-opener nesting. Controls 33/33, tests 32/32,
verify 102/102. load() restricted to main/community/testing
(counts unchanged). paper.tex: static-need declarants 714,
rpc.rquotad sensitivity 107/46, citation = frozen OpenRC 0.64.3
service-script-guide.md (no personal mirror). TAXONOMY_AUDIT:
$pkgname targets corrected 363->400 (summary.json recorded),
table sorted, full-frame need audit added. CLI re-derives (b)
install hits from APKBUILDs, prints flagged, exits 1 if
genuine-F>0. wilson()/false assert comment removed.
Attached 10: BRIEF.md AMENDMENT.md summary.json soft_lib.py
run_main.py test_cli.py verify.py paper.tex TAXONOMY_AUDIT.md
alpine_openrc_soft_check.py. Not attached (cap; seen r3/r4,
unchanged or count-lines only): units.json, taxonomy.json,
RESULTS.md (controls/tests 33/32, CLI exit note), PROTOCOL.md
(SHA in summary), README, snapshot tarballs (SHA in summary).
Challenge independently; strongest counter-argument; minimum
revisions. End literal FINAL_VERDICT: PASS / REVISE / FAIL, then
one sentence checker plugin/CLI vs upstream lint. 请使用谷歌云盘以及任何需要的插件，如果有了的话就算了。
