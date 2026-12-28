#!/usr/bin/env python3
"""P194 main census: all eligible declarants + taxonomy audit.

Regenerates summary.json, units.json, taxonomy.json from the frozen
snapshot in raw/ (symlink to p194-silent-contract/raw). Deterministic.
"""
import collections
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
import soft_lib


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def controls():
    cases = [
        ("depend() {\n use dns logger\n}", {'use': ['dns', 'logger']}, False),
        ("depend() {\n after localmount net\n}", {'after': ['localmount', 'net']}, False),
        ("# use foo\ndepend() {\n use bar\n}", {'use': ['bar']}, False),
        ("depend() {\n use $FOO\n}", {}, True),
        ("depend() {\n want coolservice # comment\n}", {'want': ['coolservice']}, False),
        ("depend() {\n before display-manager; use dns\n}", {'before': ['display-manager'], 'use': ['dns']}, False),
        ("depend() {\n need net\n use dns\n}", {'use': ['dns']}, False),
        ("depend() {\n use agetty.tty1\n}", {'use': ['agetty.tty1']}, False),
        ('depend() {\n use "dns"\n}', {}, True),
        ("start() {\n use dns\n}", {}, False),
        ("depend() {\n after\n}", {}, False),
        ("depend() {\n use dns\n use logger\n}", {'use': ['dns', 'logger']}, False),
        ("depend()\n{\n after modemmanager\n}", {'after': ['modemmanager']}, False),
        ("depend() {\n use dns \\\n squid apache2\n}", {'use': ['dns', 'squid', 'apache2']}, False),
        ("depend() {\n after net && before logger\n}", {'after': ['net'], 'before': ['logger']}, False),
        ("depend() {\n ( cd /etc/init.d && before *; )\n}", {}, True),
        ("depend() {\n if true; then use dns; fi\n}", {'use': ['dns']}, False),
        ("use dns\ndepend() {\n after net\n}\nstart() {\n want foo\n}", {'after': ['net']}, False),
    ]
    ok = 0
    for txt, want, want_dyn in cases:
        decls, dyn = soft_lib.parse_decls(txt, soft_lib.SOFT)
        got = {k: v for k, v in decls.items() if v}
        ok += (got == want and dyn == want_dyn)
    return ok, len(cases)


def main():
    aports = os.path.join(ROOT, 'raw/aports-master.tar.gz')
    openrc = os.path.join(ROOT, 'raw/openrc-0.64.3.tar.gz')
    units, present, universe, apkbuilds, packages = soft_lib.load(aports, openrc)
    eligible = soft_lib.eligible_order(units)
    dyn_templates = sorted({tpl for txt in units.values()
                            for tpl in soft_lib.dynamic_provide_templates(txt)})
    recs = [soft_lib.unit_record(p, units[p], present, packages, dyn_templates)
            for p in eligible]

    # --- taxonomy audit re-derivation (channels a, b-install, d, e) ---
    dead_counter = collections.Counter(t for r in recs for t in r['dead_tokens'])
    apk_install_hits = {}
    for t in sorted(set(dead_counter) | {x for r in recs for x in r['need_dead_tokens']}):
        hits = [p for p, txt in apkbuilds.items()
                if re.search(r'etc/init\.d/' + re.escape(t) + r'(?![A-Za-z0-9._+-])', txt)]
        if hits:
            apk_install_hits[t] = sorted(hits)
    dynamic_provide_lines = len(dyn_templates)
    lower_present = {x.lower() for x in present}
    case_matches = sorted(t for t in dead_counter if t.lower() in lower_present)

    taxonomy = {}
    for t, count in sorted(dead_counter.items()):
        taxonomy[t] = {
            'instances': count,
            'category': soft_lib.taxonomy_category(t, present, packages, dyn_templates),
            'package_dir_exists': t in packages,
            'apkbuild_install_hits': apk_install_hits.get(t, []),
            'units': sorted(r['path'] for r in recs if t in r['dead_tokens']),
        }
    cat_instances = collections.Counter()
    cat_distinct = collections.Counter()
    for t, info in taxonomy.items():
        cat_instances[info['category']] += info['instances']
        cat_distinct[info['category']] += 1

    def kw_stats():
        out = {}
        for kw in soft_lib.SOFT:
            decl = [r for r in recs if r['soft'].get(kw)]
            dead_kw = [r for r in decl
                       if any(t not in present for t in r['soft'][kw])]
            gen_kw = [r for r in decl
                      if any(t in r['genuine_tokens'] for t in r['soft'][kw])]
            out[kw] = {'declarants': len(decl), 'F': len(dead_kw),
                       'genuine_F': len(gen_kw)}
        return out

    def repo_stats():
        out = {}
        for repo in sorted({r['path'].split('/')[0] for r in recs}):
            sub = [r for r in recs if r['path'].split('/')[0] == repo]
            out[repo] = soft_lib.slice_stats(sub)
        return out

    need_declarants = [r for r in recs if r['need_tokens']]
    all_recs = [soft_lib.unit_record(p, units[p], present, packages, dyn_templates)
                for p in sorted(units)]
    need_all = [r for r in all_recs if r['need_tokens']]
    summary = {
        'protocol_sha256': sha256_file(os.path.join(ROOT, 'PROTOCOL.md')),
        'snapshot': {
            'aports_sha256': sha256_file(aports),
            'aports_bytes': os.path.getsize(aports),
            'openrc_sha256': sha256_file(openrc),
            'openrc_bytes': os.path.getsize(openrc),
        },
        'frame_initd_files': len(units),
        'universe': universe,
        'eligible': len(eligible),
        'census': soft_lib.slice_stats(recs),
        'pilot36': soft_lib.slice_stats(recs[:36]),
        'additional240': soft_lib.slice_stats(recs[36:276]),
        'surplus': soft_lib.slice_stats(recs[276:]),
        'per_keyword': kw_stats(),
        'per_repo': repo_stats(),
        'need_context_census': {
            'scope': 'soft-eligible census subset only',
            'declarants': len(need_declarants),
            'units_with_dead_need_raw': sum(1 for r in recs if r['need_dead_tokens']),
            'units_with_genuine_dead_need': sum(1 for r in recs if r['need_genuine_dead_tokens']),
            'genuine_dead_need_tokens': sorted({t for r in recs for t in r['need_genuine_dead_tokens']}),
        },
        'need_context_full_frame': {
            'scope': 'all 997 frame units',
            'declarants': len(need_all),
            'units_with_dead_need_raw': sum(1 for r in all_recs if r['need_dead_tokens']),
            'units_with_genuine_dead_need': sum(1 for r in all_recs if r['need_genuine_dead_tokens']),
            'genuine_dead_need_tokens': sorted({t for r in all_recs for t in r['need_genuine_dead_tokens']}),
            'dead_need_units': sorted(r['path'] for r in all_recs if r['need_dead_tokens']),
        },
        'taxonomy_audit': {
            'distinct_dead_tokens': len(dead_counter),
            'dead_token_instances': sum(dead_counter.values()),
            'category_instances': dict(sorted(cat_instances.items())),
            'category_distinct': dict(sorted(cat_distinct.items())),
            'case_matches_a': case_matches,
            'dynamic_provide_templates_d': dyn_templates,
            'dynamic_provide_lines_d': dynamic_provide_lines,
            'apkbuild_install_hits_b': apk_install_hits,
        },
        'controls': '%d/%d' % controls(),
    }
    with open(os.path.join(ROOT, 'summary.json'), 'w') as fh:
        json.dump(summary, fh, indent=1, sort_keys=True)
    with open(os.path.join(ROOT, 'units.json'), 'w') as fh:
        json.dump(recs, fh, indent=1, sort_keys=True)
    with open(os.path.join(ROOT, 'taxonomy.json'), 'w') as fh:
        json.dump(taxonomy, fh, indent=1, sort_keys=True)
    print(json.dumps({k: summary[k] for k in
          ('frame_initd_files', 'universe', 'eligible', 'census',
           'pilot36', 'additional240', 'surplus', 'per_keyword',
           'need_context_census', 'need_context_full_frame', 'taxonomy_audit', 'controls')}, indent=1))


if __name__ == '__main__':
    main()
