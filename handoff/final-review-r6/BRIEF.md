# P194 Brief — final review, new conversation (overall r6)
Study: dead soft-ordering names in Alpine OpenRC scripts.
Mechanism: depend() soft keywords use/after/before/want are
non-failing in OpenRC; a renamed/removed target leaves boot green
with ordering silently lost, and nothing validates the name.
Pilot (frozen protocol, genuine>=3/36 gate): genuine-F 6/36.
Main: census of all 704 eligible declarants in frozen aports
snapshot (997 *.initd frame; snapshot/protocol SHA-256 in
summary.json; raw tarballs not attached, size). Headline:
raw F 83/704 (11.79%), genuine-F 73/704 (10.37%), strict
71/704 (10.09%). Dead 126 instances/55 distinct; taxonomy
(b)19 (c)1 (e)9 (f)4 plain93, (a)/(d) resolve nothing.
Hard need static-only genuine dead-need 2/714 full-frame
(719 incl. 5 need-dynamic), 1/554 census subset. Per keyword
genuine use 28/285 after 32/529 before 20/88 want 3/16.
Per repo main 47/194 community 21/363 testing 5/147.
Prior conversation r1-r5 (same study, AMENDMENT.md): r1 FAIL
parser depend()-scope (703->704, genuine 71->73); r2 FAIL
need denominator/parser hardening; r3/r5 INCONCLUSIVE and
r4 FAIL on attachment rotation and residual parser defects.
r5 fixes (AMENDMENT r5 correction): $((...))/nested-paren
substitutions consumed whole (paren depth per frame);
(a) case scan covers all 57 full-frame dead tokens incl.
need-only; recorded (b) evidence applied only when its
evidencing APKBUILD is in the snapshot (nothing preset;
all ten present here); verify genuine excludes (a)/(b)/(c)/(d),
no-d and none-skipped checks. Controls 36/36, tests 35/35,
verify 105/105 (author-run; verify/tests need raw/ + omitted
files, so not fully rerunnable from this pack alone).
Regenerated units.json/taxonomy.json byte-identical to r5.
Attached 10 (units/taxonomy/results prioritised after r5):
BRIEF.md RESULTS.md AMENDMENT.md units.json taxonomy.json
summary.json soft_lib.py verify.py test_cli.py paper.tex.
Not attached (10-file cap, rotate next round if needed):
run_main.py, TAXONOMY_AUDIT.md, alpine_openrc_soft_check.py,
PROTOCOL.md (SHA in summary), README.md, snapshot tarballs
(SHA in summary). Do not claim to have read omitted files.
Challenge independently; strongest counter-argument; minimum
revisions. End literal FINAL_VERDICT: PASS / REVISE / FAIL,
then one sentence checker plugin/CLI vs upstream lint. 请使用谷歌云盘以及任何需要的插件，如果有了的话就算了。
