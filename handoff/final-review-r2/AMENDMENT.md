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
