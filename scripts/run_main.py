#!/usr/bin/env python3
"""P194 main census: all eligible declarants + taxonomy audit.

Regenerates summary.json, units.json, taxonomy.json from the frozen
snapshot in raw/ (frozen tarballs included in this repository). Deterministic.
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
        ('depend() {\n use "dns"\n}', {'use': ['dns']}, False),
        ("depend() {\n use 'dns'\n}", {'use': ['dns']}, False),
        ('depend() {\n use-foo bar\n use dns\n}', {'use': ['dns']}, False),
        ('depend() {\n after_x bar\n after net\n}', {'after': ['net']}, False),
        ('depend() {\n use $(echo dns)\n}', {}, True),
        ('depend() {\n use `echo dns`\n}', {}, True),
        ('depend() {\n use dns # } not a brace\n use logger\n}', {'use': ['dns', 'logger']}, False),
        ('depend() {\n use a\n}\ndepend() {\n use b\n}', {'use': ['b']}, False),
        ("start() {\n use dns\n}", {}, False),
        ("depend() {\n after\n}", {}, False),
        ("depend() {\n use dns\n use logger\n}", {'use': ['dns', 'logger']}, False),
        ("depend()\n{\n after modemmanager\n}", {'after': ['modemmanager']}, False),
        ("depend() {\n use dns \\\n squid apache2\n}", {'use': ['dns', 'squid', 'apache2']}, False),
        ("depend() {\n after net && before logger\n}", {'after': ['net'], 'before': ['logger']}, False),
        ("depend() {\n ( cd /etc/init.d && before *; )\n}", {}, True),
        ("depend() {\n if true; then use dns; fi\n}", {'use': ['dns']}, False),
        ("use dns\ndepend() {\n after net\n}\nstart() {\n want foo\n}", {'after': ['net']}, False),
        ('depend() {\n { use dns; }\n}', {'use': ['dns']}, False),
        ('depend() {\n use $(echo a b) dns\n}', {'use': ['dns']}, True),
        ('depend() {\n use "${svc} dns" logger\n}', {'use': ['logger']}, True),
        ('depend() {\n use ${a:-b c} dns\n}', {'use': ['dns']}, True),
        ('depend() {\n provide svc-${name}\n use dns\n}', {'use': ['dns']}, False),
        ('depend() {\n need ${extra} broken_svc\n use dns\n}', {'use': ['dns']}, False),
        ('depend() {\n use $(echo "a b") dns\n}', {'use': ['dns']}, True),
        ('depend() {\n use ${a:-$(echo b c)} dns\n}', {'use': ['dns']}, True),
        ('depend() {\n use $((1 + (2))) dns\n}', {'use': ['dns']}, True),
        ('depend() {\n use $( (echo a); echo b ) dns\n}', {'use': ['dns']}, True),
        ('depend() {\n use $(echo (foo) bar) dns\n}', {'use': ['dns']}, True),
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
                            for tpl in soft_lib.dynamic_provide_templates(txt)}
                           | set(universe['upstream_dynamic_provide_templates']))
    # Full channel (b): recorded evidence applicable to this
    # snapshot plus re-derived APKBUILD install hits -- the same
    # derive_resolved_b the CLI calls (r7 P1 parity fix).
    resolved_b = soft_lib.derive_resolved_b(units, present, apkbuilds)
    recs = [soft_lib.unit_record(p, units[p], present, packages, dyn_templates,
                                 resolved_b)
            for p in eligible]

    all_recs = [soft_lib.unit_record(p, units[p], present, packages, dyn_templates,
                                     resolved_b)
                for p in sorted(units)]
    # --- taxonomy audit re-derivation (channels a, b-install, d, e) ---
    # Install-target scan covers EVERY dead token in the full frame
    # (soft census + need, eligible or not), with $pkgname/${pkgname}
    # expansion per PROTOCOL.md channel (b): an APKBUILD in package
    # directory <pkg> installing etc/init.d/$pkgname[-suffix] installs
    # a service named <pkg>[-suffix].
    dead_counter = collections.Counter(t for r in recs for t in r['dead_tokens'])
    all_dead = sorted(set(dead_counter)
                      | {x for r in all_recs for x in r['dead_tokens']}
                      | {x for r in all_recs for x in r['need_dead_tokens']})
    apk_install_hits = {}
    pkgname_hits = {}
    for tok in all_dead:
        hits = [p for p, txt in apkbuilds.items()
                if re.search(r'etc/init\.d/' + re.escape(tok) + r'(?![A-Za-z0-9._+-])', txt)]
        if hits:
            apk_install_hits[tok] = sorted(hits)
    for path, txt in apkbuilds.items():
        pkg = path.split('/')[1]
        for m in re.finditer(r'etc/init\.d/["\']?(?:\$\{pkgname\}|\$pkgname)([A-Za-z0-9._+-]*)["\']?', txt):
            cand = pkg + m.group(1)
            if cand in all_dead:
                pkgname_hits.setdefault(cand, []).append(path)
    pkgname_hits = {k: sorted(set(v)) for k, v in sorted(pkgname_hits.items())}
    pkgname_targets = sum(len(re.findall(
        r'etc/init\.d/["\']?(?:\$\{pkgname\}|\$pkgname)([A-Za-z0-9._+-]*)["\']?', txt))
        for txt in apkbuilds.values())
    dynamic_provide_lines = len(dyn_templates)
    lower_present = {x.lower() for x in present}
    # (a) scan covers every full-frame dead token (soft + need-only),
    # not just the soft census (r5 correction).
    case_matches = sorted(t for t in all_dead if t.lower() in lower_present)

    taxonomy = {}
    for t, count in sorted(dead_counter.items()):
        taxonomy[t] = {
            'instances': count,
            'category': soft_lib.taxonomy_category(t, present, packages, dyn_templates, resolved_b),
            'package_dir_exists': t in packages,
            'also_e_package_name': t in packages and soft_lib.taxonomy_category(t, present, packages, dyn_templates, resolved_b) != 'e_package_name',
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

    # Symmetric static-only rule: just as soft-dynamic units are
    # ineligible, need-dynamic units are excluded from the need
    # contrast headline (their static need tokens are reported only
    # in the including-dynamic sensitivity).
    need_dynamic = sorted(p for p, txt in units.items()
                          if soft_lib.parse_decls(txt, ('need',))[1])
    need_declarants = [r for r in recs if r['need_tokens'] and r['path'] not in need_dynamic]
    need_all = [r for r in all_recs if r['need_tokens'] and r['path'] not in need_dynamic]
    need_all_incl = [r for r in all_recs if r['need_tokens']]
    # frame breakdown + parser facts, recorded not asserted in prose
    soft_dynamic, no_soft = [], []
    for path, txt in units.items():
        decls, dyn = soft_lib.parse_decls(txt, soft_lib.SOFT)
        toks = [x for kw in soft_lib.SOFT for x in decls.get(kw, [])]
        if dyn:
            soft_dynamic.append(path)
        elif not toks:
            no_soft.append(path)
    max_depend = max(len(re.findall(r'(?m)^[ \t]*depend[ \t]*\([ \t]*\)', txt))
                     for txt in units.values())
    raw_dead_occ = sum(1 for r in recs for kw in soft_lib.SOFT
                       for tok in r['soft'].get(kw, []) if tok not in present)
    need_dead_counter = collections.Counter(
        t for r in need_all for t in r['need_dead_tokens'])
    need_audit = {t: {'instances': n,
                      'category': soft_lib.taxonomy_category(t, present, packages, dyn_templates, resolved_b),
                      'units': sorted(r['path'] for r in need_all if t in r['need_dead_tokens'])}
                  for t, n in sorted(need_dead_counter.items())}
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
        'frame_breakdown': {
            'frame': len(units), 'eligible': len(eligible),
            'soft_dynamic_excluded': sorted(soft_dynamic),
            'no_static_soft_declaration': len(no_soft),
            'max_depend_definitions_per_file': max_depend,
            'raw_dead_token_occurrences': raw_dead_occ,
            'dead_token_instances_dedup_per_unit': sum(dead_counter.values()),
        },
        'need_context_census': {
            'scope': 'soft-eligible census subset, static-need only (need-dynamic excluded, symmetric with soft eligibility)',
            'declarants': len(need_declarants),
            'units_with_dead_need_raw': sum(1 for r in need_declarants if r['need_dead_tokens']),
            'units_with_genuine_dead_need': sum(1 for r in need_declarants if r['need_genuine_dead_tokens']),
            'genuine_dead_need_tokens': sorted({t for r in need_declarants for t in r['need_genuine_dead_tokens']}),
        },
        'need_context_full_frame': {
            'scope': 'all 997 frame units, static-need only (need-dynamic excluded)',
            'declarants': len(need_all),
            'units_with_dead_need_raw': sum(1 for r in need_all if r['need_dead_tokens']),
            'units_with_genuine_dead_need': sum(1 for r in need_all if r['need_genuine_dead_tokens']),
            'genuine_dead_need_tokens': sorted({t for r in need_all for t in r['need_genuine_dead_tokens']}),
            'dead_need_units': sorted(r['path'] for r in need_all if r['need_dead_tokens']),
            'dead_need_token_audit': need_audit,
            'need_dynamic_excluded': need_dynamic,
            'sensitivity_including_need_dynamic': {
                'declarants': len(need_all_incl),
                'units_with_genuine_dead_need': sum(1 for r in need_all_incl if r['need_genuine_dead_tokens']),
            },
        },
        'rpc_rquotad_sensitivity': {
            'note': 'frozen (c) prefix rule resolves rpc.rquotad; semantically rpc is a virtual, so counting it genuine adds 1 genuine token instance/distinct, unit genuine-F unchanged (nfs genuine via quota/ypbind)',
            'genuine_token_instances_if_counted': sum(len(r['genuine_tokens']) for r in recs) + 1,
            'distinct_genuine_tokens_if_counted': len({t for r in recs for t in r['genuine_tokens']}) + 1,
        },
        'taxonomy_audit': {
            'distinct_dead_tokens': len(dead_counter),
            'dead_token_instances': sum(dead_counter.values()),
            'category_instances': dict(sorted(cat_instances.items())),
            'category_distinct': dict(sorted(cat_distinct.items())),
            'case_matches_a': case_matches,
            'case_matches_a_scanned': all_dead,
            'dynamic_provide_templates_d': dyn_templates,
            'dynamic_provide_lines_d': dynamic_provide_lines,
            'apkbuild_install_hits_b': apk_install_hits,
            'pkgname_expansion_hits_b': pkgname_hits,
            'apkbuild_files_scanned': len(apkbuilds),
            'pkgname_install_targets_scanned': pkgname_targets,
            'all_frame_dead_tokens_scanned': all_dead,
            'resolved_b_distinct_total': len(resolved_b),
            'resolved_b_soft_census_distinct': cat_distinct.get('b_apkbuild_upstream', 0),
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
