# alpine-openrc-soft-check

Measures dead soft-ordering service names (`use`/`after`/`before`/
`want` in OpenRC `depend()`) in Alpine aports init scripts: names
that resolve to no service Alpine provides, so the intended start
ordering silently never happens.

Frozen-snapshot census: F 83/704 eligible declarants,
**genuine-F 73/704 (10.37%)** after taxonomy audit,
genuine-strict-F 71/704. Hard `need` contrast full-frame (static-need only): 2/714.

Run: `python3 src/alpine_openrc_soft_check.py
raw/aports-master.tar.gz raw/openrc-0.64.3.tar.gz`
Verify: `python3 scripts/verify.py` · Tests:
`python3 -m unittest discover -s tests`
See RESULTS.md, TAXONOMY_AUDIT.md, PROTOCOL.md, AMENDMENT.md.
