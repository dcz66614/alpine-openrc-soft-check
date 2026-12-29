# P194 Amendment — main census (2026-12-28)

Pilot protocol frozen in PROTOCOL.md; pilot genuine-F 6/36 passed the
>=3/36 gate. Main study, as suggested in the pilot RESULTS and adopted
here before main classification was inspected beyond the pilot's
additional-240 context counts:

1. Census of all 703 eligible declarants (no sampling; headline is a
   census proportion, no sampling interval). Pilot/additional/surplus
   slices are reported for continuity only, never pooled or headlined.
2. Taxonomy audit of every distinct dead token in the census (49),
   channels (a)-(f) and priority exactly as frozen in PROTOCOL.md,
   applied uniformly. Channel (b) includes APKBUILD install-target
   renames re-derived from the snapshot plus upstream-installed scripts
   evidenced per token in TAXONOMY_AUDIT.md.
3. Headline = census genuine-F / 703; genuine-strict-F (excluding
   (f) generic) reported alongside. Raw F / 703 also reported.
4. Hard `need` contrast extended to the census with the same (b)
   channel (including the nut-upsd rename install).
5. Per-keyword (use/after/before/want) and per-repo breakdowns.
   Per-keyword genuine-F counts a declarant if a genuine dead token
   appears under that keyword; keywords overlap, do not sum.

## r1 correction (2026-12-28, after Gemini r1 FAIL)

Parser corrected: declarations count only inside `depend()` (brace on
same or next line); semicolon/&&-chained and backslash-continued
declarations inside `depend()` count; a glob/dynamic token in a chained
command marks the unit dynamic. Effect on the frozen snapshot:
e2guardian/dansguardian become eligible (continuation tokens
bfilter/mman/junkbuster/oops/polipo/wwwoffled dead in both),
makedumpfile/kdump becomes dynamic (`before *`) and ineligible.
Eligible 703 -> 704, F 81 -> 83, genuine-F 71 -> 73, strict 69 -> 71.
Pilot first-36 unchanged (genuine 6/36); additional/surplus slices
recomputed. Hard `need` contrast now reported full-frame (all 997
units: genuine dead-need 2/719) with the soft-eligible subset
(1/559) labelled as subset only. nut-upsd (b) evidence recorded
(community/nut APKBUILD install target) and re-derived in run_main.py.
Channel (d) implemented as dynamic-provide template matching; zero
templates in this snapshot. Upstream-installed (b) tokens are six,
not five: avahi-daemon, cloud-init, cloud-init-local, zfs-import,
zfs-mount, udev.

## r2 correction (2026-12-28, after Gemini r2 FAIL)

Headline unchanged (F 83/704, genuine-F 73/704, strict 71/704);
hard-field denominator corrected and parser/classifier hardened:

1. Need contrast now static-only, symmetric with soft eligibility:
   5 need-dynamic units (pulseaudio, distccd, nfs, nfsclient,
   nfsmount) excluded. Full-frame genuine dead-need 2/719 -> 2/714;
   soft-eligible subset 1/559 -> 1/554; including-dynamic 2/719 kept
   as sensitivity in summary.json.
2. Parser: keyword must be a whole word (use-foo/after_x are not
   declarations); shell quote removal ("dns" is static, "${needs}"
   stays dynamic); $(...)/backticks never split and mark dynamic;
   braces in comments/quotes ignored; last depend() wins (snapshot
   max 1 per file, recorded). None of these move any snapshot count.
3. Channel (b) scan now covers all 57 full-frame dead tokens (soft +
   need) with $pkgname/${pkgname} expansion: install hits unchanged
   (ip6tables, spamd, libvirtd, nut-upsd), expansion hits none.
   RESOLVED_B = 10 distinct (4 install + 6 upstream incl. udev);
   9 in the soft census. Channel (d) templates also extracted from
   OpenRC upstream init.d/*.in: none. Channels (c)/(e) are now pure
   rules (dotted prefix / package membership), no token lists;
   (b) priority over (e) documented (cloud-init).
4. Recorded in summary.json: frame breakdown 704 + 2 soft-dynamic
   + 291 no-static-soft = 997; raw dead occurrences 127 vs 126
   deduplicated per unit (udevmon dev-settle twice); present-set
   components 1,085 minus 16 pairwise overlaps = 1,069;
   rpc.rquotad semantic sensitivity 107/46 genuine tokens.
5. Tests 20 -> 30 incl. real CLI on a synthetic snapshot, channel
   (a), dynamic-provide extraction, need logic; snapshot test skips
   when raw/ absent. Controls 18 -> 25.

## r3 correction (INCONCLUSIVE)
Parser: $(...)/${...}/backtick tokens never whitespace-split; { ...; }
command groups parsed. $pkgname expansion also matches quoted forms
(hits still none). Package-dir (e) universe limited to
main/community/testing. units.json records need_dynamic per unit so
1/554 recomputes from units alone. verify.py 92/92 adds per-keyword F,
per-repo F/strict, (d) templates, need recomputation. Headline
unchanged 83/704, genuine 73/704, strict 71/704; controls 28/28.

## r4 correction (after Gemini r4 FAIL; headline unchanged)
Parser: _split_commands/_split_tokens/depend_body/comment-strip now
share a context-stack scanner -- {/} group separators and all
separators count only at top level, never inside quotes, backticks,
$(...) or ${...}; quotes restart inside substitutions; nested
$(...${...}...) / ${a:-$(...)} tracked per-opener (no single depth).
Unquoted provide svc-${name}, use ${a:-b c} dns and
need ${extra} broken_svc now parse whole (dynamic marked, following
static tokens kept); controls 28->33, tests 30->32. load() frame
restricted to main/community/testing for units/APKBUILDs/packages
(snapshot counts unchanged: all 997 initd / 12,870 APKBUILDs were
already in the three repos). paper.tex: static-need declarants
714 (719 incl. need-dynamic), rpc.rquotad sensitivity 107/46
stated, personal-mirror citation replaced by the frozen OpenRC
0.64.3 service-script-guide.md. TAXONOMY_AUDIT: $pkgname target
count corrected 363 -> 400 occurrences (recorded in summary.json;
363 was unsupported), table sorted instances-desc/token, full-frame
need dead-token audit added (also summary.json). CLI re-derives (b)
install hits from APKBUILDs (only six upstream tokens use recorded
evidence), prints flagged units, exits 1 when genuine-F>0.
Dead wilson() and a false 'asserts' comment removed. Headline
unchanged: F 83/704, genuine-F 73/704, strict 71/704.

## r5 correction (after Gemini r5 INCONCLUSIVE; headline unchanged)
Parser: plain parentheses inside $(...) increment that frame's
depth, so arithmetic $((1 + (2))) and subshell/nested-paren
substitutions $( (echo a); echo b ) are consumed whole and never
pop the frame early or drop following static tokens; controls
33->36, tests 32->35. Channel (a) case scan now covers all 57
full-frame dead tokens (soft + need-only), recorded as
case_matches_a_scanned in summary.json (still zero matches).
Recorded (b) evidence is no longer preset unconditionally:
taxonomy_category/unit_record default to no (b) resolution, and
run_main/CLI pass soft_lib.resolved_b_for(apkbuilds), which
applies a recorded token only when its evidencing APKBUILD is in
the snapshot (all ten are, on the frozen snapshot; CLI synthetic
test: `use udev` is genuine-dead without udev-init-scripts,
resolved with it). verify.py 102->105: genuine recomputation now
excludes (d) dynamic-provide as well as (a)/(b)/(c), explicit
no-d-anywhere and category-distinct checks, case-scan scope
check, exact unittest count with none skipped. Headline
unchanged: F 83/704, genuine-F 73/704, strict 71/704; regenerated
units.json/taxonomy.json byte-identical to r5, summary.json
changed only in controls and case_matches_a_scanned.


## r6 correction (Gemini link review)

Channel (d) dynamic-provide templates now match via the context-stack scanner (nested $(...)/${...}/backticks consumed whole; old [^)]*/[^}]* regex truncated them). load() strips a generic tarball top-level directory instead of hardcoding aports-master/. Headline unchanged: F 83/704, genuine-F 73/704, strict 71/704. Controls 36/36, tests 42/42, verify 112/112.

## r7 correction (Gemini r7 REVISE, P1 regression)

run_main passed only soft_lib.resolved_b_for(apkbuilds) (recorded
(b) evidence) while the CLI additionally re-derived APKBUILD
install-target hits, so census and CLI could diverge on a
snapshot whose install hits are not already recorded. Both now
call the shared soft_lib.derive_resolved_b(units, present,
apkbuilds). verify.py now recomputes parser controls via
run_main.controls() instead of only trusting summary.json.
Headline unchanged: F 83/704, genuine-F 73/704, strict 71/704.
Controls 36/36, tests 43/43, verify 113/113.

## r8 correction (2026-12-28, Gemini REVISE)

Documentation/verify only; no count changes (genuine-F 73/704).
RESULTS/BRIEF/TAXONOMY_AUDIT/paper now state: reversing all six
upstream-(b) calls raises full-frame genuine dead-need to 7/714
(udev alone 6/714); channel (b) splits 4 APKBUILD install-target
hits re-derived from the snapshot + 6 upstream recorded-evidence
tokens, each gated on its evidencing package; the present set
counts all 63 OpenRC init.d/*.in basenames unfiltered by the
Alpine/Linux install subset (conservative for genuine-F);
eval/source/indirect-variable-built declarations are outside the
static grammar. verify 113 -> 117 checks: raw dead-token
occurrences 127 recomputed from units, CLI --json
len(resolved_b)==10, 7/714 present in RESULTS/BRIEF, and raw
full-frame reload (997 frame / 704 eligible / 1069 present /
resolved_b 10) from the frozen tarballs. Tests 43/43.

## r9 correction (2026-12-28, Gemini REVISE D2/D6/paper)

Channel-(d) template matching: quote delimiters are shell quote
removal, not dynamic spans -- a quoted plain template ('svc-x')
previously compiled to .+ matching any token; single-quoted
$var and escaped \* are now literal, $1-style positional
parameters are dynamic, double-quoted $var stays dynamic.
derive_resolved_b strips APKBUILD shell comments before
searching install targets, so a commented-out etc/init.d/<tok>
line no longer resolves a dead token. Paper/BRIEF/RESULTS
counts updated. Headline unchanged on the frozen snapshot
(no dynamic provide templates, no comment-only install hits):
F 83/704, genuine-F 73/704, strict 71/704. Controls 36/36,
tests 48/48, verify 118/118.

## r10 correction (2026-12-28, Gemini REVISE D2/D6/paper/RESULTS/verify)

Channel-(d) extraction keeps raw quoting: single-quoted
'svc-$name' and double-quoted "svc-*" are literal, not dynamic
templates (outer-quote stripping previously made them wildcards).
Unquoted ? / [..] bracket globs and {a,b} brace expansion are
modelled (single char / character class / alternation, not .+).
derive_resolved_b counts only file-placement commands
(install/cp/ln/mv at command position, continuations joined):
rm/echo/assignment mentions of etc/init.d/<tok> no longer
resolve, and $pkgnamefoo is a different variable than
$pkgname (only ${pkgname}<suffix> or $pkgname[-.+...] expand).
Paper/RESULTS/BRIEF counts updated. Headline unchanged on the
frozen snapshot (no dynamic provide templates; the four
install hits are install-command lines): F 83/704,
genuine-F 73/704, strict 71/704. Controls 36/36,
tests 53/53, verify 119/119.

## r11 correction (2026-12-28, Gemini REVISE exact D2/ip6tables/D6/paper/RESULTS/verify)

Channel (d) template matching is exact and limited to the frozen
dead-token grammar: dynamic spans ($var, $(...), ${...},
backticks, unquoted *) match [A-Za-z0-9._+-]+ instead of .+,
unquoted ? matches one grammar character, POSIX bracket classes
([[:alpha:]] etc.) are modelled, an invalid range such as [z-a]
resolves nothing and cannot crash the classifier, and (d)
resolves dead tokens only. Channel (b) re-derivation is
destination-exact under four boundaries: (1) destination operand
only -- etc/init.d/<tok> as a source (install/cp from it, ln -s
target, mv away from it) does not resolve; (2) exact basename --
etc/init.d/ip6tables-save and .../ip6tables.initd do not resolve
ip6tables (negative example), and a directory destination
etc/init.d/ (or -t etc/init.d) resolves only a source whose
basename is exactly the token; (3) command position --
install/cp/ln/mv after then/do/else, in a subshell, after a
pipe, or behind command/sudo/doas/env/VAR=val prefixes counts,
heredoc bodies/comments/mentions do not; (4) $pkgname expansion
in the destination only, exact-suffix rule unchanged. Paper
limitations completed (eval/source/indirect-variable grammar,
63 upstream init.d/*.in unfiltered, dynamic ineligible, D2/D6
exactness, rpc.rquotad); RESULTS limitations state the same
boundaries. verify adds one r11 guard (exact D2, ip6tables
negative, D6 mv-away, paper limitations, doc counts).
Headline unchanged on the frozen snapshot (no dynamic provide
templates; the four install hits are exact destination lines):
F 83/704, genuine-F 73/704, strict 71/704. Controls 36/36,
tests 68/68, verify 122/122. Antigravity Neon xhigh consulted
for the boundary design.


## r15 correction (2026-12-29, Gemini REVISE N1-N5)
N1 run_main's regex install scan replaced by shared
soft_lib.install_target_scan (destination-exact, $pkgname
expansion) used by derive_resolved_b/CLI; summary/taxonomy
regenerated from it, $pkgname placement targets 391 (was 400
regex mentions). N2 install -m755/-m 755/--mode -d directory
mode. N3 >| and <& redirections do not split segments (and
_REDIR operator order). N4 bogus POSIX [[:bogus:]] literal.
N5 docs counts. Headline unchanged genuine-F 73/704.
Tests 73/73, verify 123/123.
