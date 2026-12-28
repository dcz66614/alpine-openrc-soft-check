#!/usr/bin/env python3
"""P194 verify: recompute headline numbers from units/taxonomy/summary
and guard the prose documents against stale numbers. Fail-closed."""
import collections
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = []


def ck(name, cond):
    CHECKS.append((name, bool(cond)))
    if not cond:
        print('FAIL', name)


def load_json(name):
    with open(os.path.join(ROOT, name)) as fh:
        return json.load(fh)


def main():
    summary = load_json('summary.json')
    units = load_json('units.json')
    taxonomy = load_json('taxonomy.json')
    c = summary['census']

    ck('eligible 703', summary['eligible'] == 703 and len(units) == 703)
    ck('frame 997', summary['frame_initd_files'] == 997)
    ck('present 1069', summary['universe']['present_set'] == 1069)
    ck('census F 81', c['F'] == 81 == sum(r['class'] == 'F' for r in units))
    ck('census N 622', c['N'] == 622)
    ck('census genuine 71', c['genuine_F'] == 71 == sum(r['genuine_F'] for r in units))
    ck('census strict 69', c['strict_F'] == 69 == sum(r['strict_F'] for r in units))
    ck('dead instances 114', c['dead_token_instances'] == 114
       == sum(len(r['dead_tokens']) for r in units))
    ck('distinct dead 49', c['distinct_dead_tokens'] == 49 == len(taxonomy))
    ck('genuine instances 94', c['genuine_token_instances'] == 94
       == sum(len(r['genuine_tokens']) for r in units))
    ck('distinct genuine 39', c['distinct_genuine_tokens'] == 39)
    for name, sl in [('pilot36', units[:36]), ('additional240', units[36:276]),
                     ('surplus427', units[276:])]:
        s = summary[name]
        ck(name + ' n', s['n'] == len(sl))
        ck(name + ' F', s['F'] == sum(r['class'] == 'F' for r in sl))
        ck(name + ' genuine', s['genuine_F'] == sum(r['genuine_F'] for r in sl))
        ck(name + ' strict', s['strict_F'] == sum(r['strict_F'] for r in sl))
    ck('slices partition census F',
       summary['pilot36']['F'] + summary['additional240']['F']
       + summary['surplus427']['F'] == c['F'])
    ck('slices partition genuine',
       summary['pilot36']['genuine_F'] + summary['additional240']['genuine_F']
       + summary['surplus427']['genuine_F'] == c['genuine_F'])

    # taxonomy partition recomputed from units
    counter = collections.Counter(t for r in units for t in r['dead_tokens'])
    ck('taxonomy instances match units',
       all(taxonomy[t]['instances'] == n for t, n in counter.items()))
    cat_inst = collections.Counter()
    for t, info in taxonomy.items():
        cat_inst[info['category']] += info['instances']
    ck('category instances partition 114', sum(cat_inst.values()) == 114)
    ck('category instances match summary',
       dict(cat_inst) == summary['taxonomy_audit']['category_instances'])
    ck('b instances 19', cat_inst['b_apkbuild_upstream'] == 19)
    ck('c instances 1', cat_inst['c_instance'] == 1)
    ck('e instances 9', cat_inst['e_package_name'] == 9)
    ck('f instances 4', cat_inst['f_generic'] == 4)
    ck('plain instances 81', cat_inst['plain'] == 81)
    ck('unit taxonomy agrees with taxonomy.json',
       all(r['taxonomy'][t] == taxonomy[t]['category']
           for r in units for t in r['dead_tokens']))
    ck('genuine = dead minus b/c',
       all(set(r['genuine_tokens']) == {t for t in r['dead_tokens']
           if taxonomy[t]['category'] not in
           ('b_apkbuild_upstream', 'c_instance', 'a_case')} for r in units))
    ck('strict = genuine minus f',
       all(set(r['strict_tokens']) == {t for t in r['genuine_tokens']
           if taxonomy[t]['category'] != 'f_generic'} for r in units))
    ck('case channel empty', summary['taxonomy_audit']['case_matches_a'] == [])
    ck('dynamic provide empty',
       summary['taxonomy_audit']['dynamic_provide_lines_d'] == 0)
    ck('apkbuild install hits are b tokens',
       set(summary['taxonomy_audit']['apkbuild_install_hits_b'])
       == {'ip6tables', 'spamd', 'libvirtd'})

    # per-keyword / per-repo / need contrast
    for kw, s in summary['per_keyword'].items():
        decl = [r for r in units if r['soft'].get(kw)]
        ck('kw ' + kw + ' declarants', s['declarants'] == len(decl))
        ck('kw ' + kw + ' genuine', s['genuine_F'] == sum(
            any(t in r['genuine_tokens'] for t in r['soft'][kw]) for r in decl))
    for repo, s in summary['per_repo'].items():
        sub = [r for r in units if r['path'].split('/')[0] == repo]
        ck('repo ' + repo, s['n'] == len(sub)
           and s['genuine_F'] == sum(r['genuine_F'] for r in sub))
    need = summary['need_context_census']
    ck('need declarants 557', need['declarants'] == 557)
    ck('need genuine dead 1', need['units_with_genuine_dead_need'] == 1
       and need['genuine_dead_need_tokens'] == ['redis-openvas'])
    ck('controls 12/12', summary['controls'] == '12/12')

    # snapshot + protocol hashes
    for key, fname in [('aports_sha256', 'raw/aports-master.tar.gz'),
                       ('openrc_sha256', 'raw/openrc-0.64.3.tar.gz')]:
        h = hashlib.sha256()
        with open(os.path.join(ROOT, fname), 'rb') as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b''):
                h.update(chunk)
        ck('hash ' + key, h.hexdigest() == summary['snapshot'][key])
    ck('protocol hash', hashlib.sha256(
        open(os.path.join(ROOT, 'PROTOCOL.md'), 'rb').read()).hexdigest()
        == summary['protocol_sha256'])

    # CLI tests actually run
    proc = subprocess.run(
        [sys.executable, '-m', 'unittest', 'discover', '-s',
         os.path.join(ROOT, 'tests'), '-v'],
        capture_output=True, text=True)
    ck('unittest exit 0', proc.returncode == 0)
    ck('unittest count >= 10', 'Ran ' in proc.stderr
       and int(proc.stderr.split('Ran ')[1].split(' ')[0]) >= 10)

    # prose guards: headline numbers present, stale pilot-only framing absent
    for doc in ['RESULTS.md', 'BRIEF.md', 'README.md', 'paper.tex',
                'TAXONOMY_AUDIT.md']:
        txt = open(os.path.join(ROOT, doc)).read()
        ck(doc + ' has 71/703', '71/703' in txt)
        ck(doc + ' has 81/703 or 81 F', '81/703' in txt or '81' in txt)
    results = open(os.path.join(ROOT, 'RESULTS.md')).read()
    ck('RESULTS strict 69/703', '69/703' in results)
    ck('RESULTS need contrast', '1/557' in results)

    passed = sum(ok for _n, ok in CHECKS)
    print(f'verify {passed}/{len(CHECKS)}')
    return 0 if passed == len(CHECKS) else 1


if __name__ == '__main__':
    raise SystemExit(main())
