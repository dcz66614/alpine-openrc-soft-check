# P194 Brief — final review (overall r15)
Study: dead soft-ordering names in Alpine OpenRC scripts.
Mechanism: depend() soft keywords use/after/before/want are
non-failing in OpenRC; a renamed/removed target leaves boot green
with ordering silently lost, and nothing validates the name.
Pilot (frozen protocol, genuine>=3/36 gate): genuine-F 6/36.
Main: census of all 704 eligible declarants in frozen aports
snapshot (997 *.initd frame; snapshot/protocol SHA-256 in
summary.json; frozen raw tarballs included in raw/ in this repo). Headline:
raw F 83/704 (11.79%), genuine-F 73/704 (10.37%), strict
71/704 (10.09%). Dead 126 instances/55 distinct; taxonomy
(b)19 (c)1 (e)9 (f)4 plain93, (a)/(d) resolve nothing.
Hard need static-only genuine dead-need 2/714 full-frame
(719 incl. 5 need-dynamic), 1/554 census subset; reversing
all six upstream-(b) calls raises dead-need to 7/714
(udev alone 6/714). Channel (b) = 4 APKBUILD install-target
hits re-derived from snapshot + 6 upstream recorded-evidence
tokens, each gated on its evidencing package being present.
Boundaries: present set counts all 63 OpenRC init.d/*.in
basenames unfiltered by Alpine/Linux install subset
(conservative: overstates presence); eval/source/indirect-
variable-built declarations are outside the static grammar. Per keyword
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
all ten recorded tokens are dead here and meet
the r13 dead-set + install-evidence conditions); verify genuine excludes (a)/(b)/(c)/(d),
no-d and none-skipped checks. Controls 36/36, tests 73/73,
verify 123/123 (rerunnable from this repo: raw/ tarballs included;
r8 adds raw-127 recompute, CLI resolved_b==10, 7/714 doc
guard, raw full-frame reload).
Regenerated units.json/taxonomy.json byte-identical to r5.
r11 fixes: exact D2 dead-grammar template matching (dynamic
span [A-Za-z0-9._+-]+, POSIX classes, invalid [z-a] safe, (d)
dead tokens only); ip6tables negative (ip6tables-save/.initd
destinations do not resolve); D6 four boundaries
(destination-only, exact basename/dir-dest, command position
incl. then/subshell/pipe/command with heredoc excluded,
$pkgname destination-only); paper limitations completed
(eval/source/indirect, 63 unfiltered, dynamic ineligible).
r13 fixes (Gemini r12 REVISE): recorded (b) limited to the
snapshot dead set; four install-rename tokens require their
destination-exact install line in the evidencing APKBUILD
(main/iptables/APKBUILD alone does not resolve ip6tables);
D6 shell boundaries extended (case-arm, brace group, if/time
prefixes, trailing redirections not operands); RESULTS
wording clarified.
r14 fixes (Gemini r13 REVISE B2-B5): destination-exact matching
after shell quote removal (ip6tables"-save", ip6tables$suffix,
xetc/ do not resolve; subshell directory destination does);
quote-aware segment splitting, wrapper arguments (sudo -u
root), redirections after -- and multi-char forms, glued
-tDIR; heredoc delimiters ignored in quotes/comments and
escaped/hyphenated forms stripped; mixed POSIX bracket classes
and [!]] templates. Tests 73/73, verify 123/123.
r15 fixes (Gemini r14 REVISE N1-N5): run_main/derive/CLI share
one destination-exact install_target_scan (summary/taxonomy
sync, $pkgname placement targets 391 not 400 regex mentions);
install -m755/-m 755/--mode -d is directory creation; >| and
<& redirections do not split segments; bogus POSIX classes
[[:bogus:]] are literal. Tests 73/73, verify 123/123.
Headline unchanged genuine-F 73/704.
Repo https://github.com/dcz66614/alpine-openrc-soft-check
(public, raw/ tarballs included). Attached 10 for r15 re-review: BRIEF.md soft_lib.py test_cli.py verify.py run_main.py RESULTS.md paper.tex alpine_openrc_soft_check.py PROTOCOL.md README.md (CLI/protocol/readme swapped in; TAXONOMY_AUDIT.md/summary.json/taxonomy.json/units.json in repo). Do not claim to have read
files neither attached nor actually imported/read.
Challenge independently; strongest counter-argument; minimum
revisions. End literal FINAL_VERDICT: PASS / REVISE / FAIL,
then one sentence checker plugin/CLI vs upstream lint. 请使用谷歌云盘以及任何需要的插件，如果有了的话就算了。
