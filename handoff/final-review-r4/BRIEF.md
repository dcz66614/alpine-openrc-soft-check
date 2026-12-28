# P194 Brief — final review r4
Study: dead soft-ordering service names in Alpine OpenRC scripts.
Pilot genuine-F 6/36 passed frozen >=3/36; main census 704 eligible.
Headline: raw F 83/704 (11.79%), genuine-F 73/704 (10.37%),
strict 71/704 (10.09%). Dead 126/55; taxonomy (b)19 (c)1 (e)9
(f)4 plain93. Hard need static-only genuine dead-need 2/714
full-frame, 1/554 census subset (need_dynamic now per-unit in
units.json). Per keyword genuine use 28/285 after 32/529 before
20/88 want 3/16. Per repo main 47/194 community 21/363 testing 5/147.
Controls 28/28, tests 30/30, verify 92/92 (verify.py/test_cli.py
attached in r3, rotated out this round for paper/taxonomy/CLI;
counts are author-run, not recomputable from this pack alone).
r3 fixes: $(...)/${...} tokens never whitespace-split; { use dns; }
groups parsed; quoted $pkgname expansion (hits none); package (e)
universe main/community/testing only; verify adds per-keyword F,
per-repo F/strict, (d), need recomputation. Headline unchanged.
Attached 10: BRIEF.md RESULTS.md AMENDMENT.md summary.json units.json
taxonomy.json paper.tex TAXONOMY_AUDIT.md
alpine_openrc_soft_check.py soft_lib.py.
Not attached: PROTOCOL.md (SHA in summary), verify.py, test_cli.py,
run_main.py, README, snapshot tarballs (SHA in summary/RESULTS).
Challenge independently, strongest counter-argument, minimum
revisions. End literal FINAL_VERDICT: PASS / REVISE / FAIL, then one
sentence checker plugin/CLI vs upstream lint. 请使用谷歌云盘以及任何需要的插件，如果有了的话就算了。
