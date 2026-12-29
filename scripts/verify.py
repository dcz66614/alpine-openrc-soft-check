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

    ck('eligible 704', summary['eligible'] == 704 and len(units) == 704)
    ck('frame 997', summary['frame_initd_files'] == 997)
    ck('present 1069', summary['universe']['present_set'] == 1069)
    ck('census F 83', c['F'] == 83 == sum(r['class'] == 'F' for r in units))
    ck('census N 621', c['N'] == 621 == sum(r['class'] == 'N' for r in units))
    ck('census genuine 73', c['genuine_F'] == 73 == sum(r['genuine_F'] for r in units))
    ck('census strict 71', c['strict_F'] == 71 == sum(r['strict_F'] for r in units))
    ck('dead instances 126', c['dead_token_instances'] == 126
       == sum(len(r['dead_tokens']) for r in units))
    ck('distinct dead 55', c['distinct_dead_tokens'] == 55 == len(taxonomy))
    ck('genuine instances 106', c['genuine_token_instances'] == 106
       == sum(len(r['genuine_tokens']) for r in units))
    ck('distinct genuine 45', c['distinct_genuine_tokens'] == 45
       == len({t for r in units for t in r['genuine_tokens']}))
    for name, sl in [('pilot36', units[:36]), ('additional240', units[36:276]),
                     ('surplus', units[276:])]:
        s = summary[name]
        ck(name + ' n', s['n'] == len(sl))
        ck(name + ' F', s['F'] == sum(r['class'] == 'F' for r in sl))
        ck(name + ' genuine', s['genuine_F'] == sum(r['genuine_F'] for r in sl))
        ck(name + ' strict', s['strict_F'] == sum(r['strict_F'] for r in sl))
    ck('slices partition census F',
       summary['pilot36']['F'] + summary['additional240']['F']
       + summary['surplus']['F'] == c['F'])
    ck('slices partition genuine',
       summary['pilot36']['genuine_F'] + summary['additional240']['genuine_F']
       + summary['surplus']['genuine_F'] == c['genuine_F'])

    # taxonomy partition recomputed from units
    counter = collections.Counter(t for r in units for t in r['dead_tokens'])
    ck('taxonomy instances match units',
       all(taxonomy[t]['instances'] == n for t, n in counter.items()))
    cat_inst = collections.Counter()
    for t, info in taxonomy.items():
        cat_inst[info['category']] += info['instances']
    ck('category instances partition 126', sum(cat_inst.values()) == 126)
    ck('category instances match summary',
       dict(cat_inst) == summary['taxonomy_audit']['category_instances'])
    cat_distinct = collections.Counter(info['category']
                                       for info in taxonomy.values())
    ck('category distinct match summary',
       dict(cat_distinct) == summary['taxonomy_audit']['category_distinct'])
    ck('no d_dynamic_provide anywhere',
       cat_inst.get('d_dynamic_provide', 0) == 0
       and cat_distinct.get('d_dynamic_provide', 0) == 0
       and summary['taxonomy_audit']['dynamic_provide_templates_d'] == []
       and summary['universe']['upstream_dynamic_provide_templates'] == [])
    ck('b instances 19', cat_inst['b_apkbuild_upstream'] == 19)
    ck('c instances 1', cat_inst['c_instance'] == 1)
    ck('e instances 9', cat_inst['e_package_name'] == 9)
    ck('f instances 4', cat_inst['f_generic'] == 4)
    ck('plain instances 93', cat_inst['plain'] == 93)
    ck('unit taxonomy agrees with taxonomy.json',
       all(r['taxonomy'][t] == taxonomy[t]['category']
           for r in units for t in r['dead_tokens']))
    ck('genuine = dead minus a/b/c/d',
       all(set(r['genuine_tokens']) == {t for t in r['dead_tokens']
           if taxonomy[t]['category'] not in
           ('a_case', 'b_apkbuild_upstream', 'c_instance',
            'd_dynamic_provide')} for r in units))
    ck('strict = genuine minus f',
       all(set(r['strict_tokens']) == {t for t in r['genuine_tokens']
           if taxonomy[t]['category'] != 'f_generic'} for r in units))
    ck('case channel empty, scanned all-frame 57 (soft+need)',
       summary['taxonomy_audit']['case_matches_a'] == []
       and summary['taxonomy_audit']['case_matches_a_scanned']
       == summary['taxonomy_audit']['all_frame_dead_tokens_scanned']
       and len(summary['taxonomy_audit']['case_matches_a_scanned']) == 57)
    ck('d templates empty', summary['taxonomy_audit']['dynamic_provide_templates_d'] == [])
    ck('dynamic provide empty',
       summary['taxonomy_audit']['dynamic_provide_lines_d'] == 0)
    ck('apkbuild install hits are b tokens',
       set(summary['taxonomy_audit']['apkbuild_install_hits_b'])
       == {'ip6tables', 'spamd', 'libvirtd', 'nut-upsd'})
    ck('pkgname expansion hits empty',
       summary['taxonomy_audit']['pkgname_expansion_hits_b'] == {})
    ck('all-frame dead scanned 57',
       len(summary['taxonomy_audit']['all_frame_dead_tokens_scanned']) == 57)
    ck('resolved b 10 total 9 soft',
       summary['taxonomy_audit']['resolved_b_distinct_total'] == 10
       and summary['taxonomy_audit']['resolved_b_soft_census_distinct'] == 9)
    ck('cloud-init also-e recorded',
       taxonomy['cloud-init']['package_dir_exists']
       and taxonomy['cloud-init']['also_e_package_name']
       and taxonomy['cloud-init']['category'] == 'b_apkbuild_upstream')
    fb = summary['frame_breakdown']
    ck('frame breakdown 704+2+291=997',
       fb['eligible'] + len(fb['soft_dynamic_excluded'])
       + fb['no_static_soft_declaration'] == fb['frame'] == 997)
    ck('raw occurrences 127 dedup 126',
       fb['raw_dead_token_occurrences'] == 127
       and fb['dead_token_instances_dedup_per_unit'] == 126)
    ck('max one depend per file', fb['max_depend_definitions_per_file'] == 1)
    ck('present overlap 16', summary['universe']['component_sum'] == 1085
       and summary['universe']['overlap_total'] == 16
       and summary['universe']['present_set'] == 1069)
    ck('upstream dynamic provide empty',
       summary['universe']['upstream_dynamic_provide_templates'] == [])
    ck('rpc sensitivity 107/46',
       summary['rpc_rquotad_sensitivity']['genuine_token_instances_if_counted'] == 107
       and summary['rpc_rquotad_sensitivity']['distinct_genuine_tokens_if_counted'] == 46)

    # per-keyword / per-repo / need contrast
    for kw, s in summary['per_keyword'].items():
        decl = [r for r in units if r['soft'].get(kw)]
        ck('kw ' + kw + ' declarants', s['declarants'] == len(decl))
        ck('kw ' + kw + ' genuine', s['genuine_F'] == sum(
            any(t in r['genuine_tokens'] for t in r['soft'][kw]) for r in decl))
        ck('kw ' + kw + ' F', s['F'] == sum(
            any(t in r['dead_tokens'] for t in r['soft'][kw]) for r in decl))
    for repo, s in summary['per_repo'].items():
        sub = [r for r in units if r['path'].split('/')[0] == repo]
        ck('repo ' + repo, s['n'] == len(sub)
           and s['genuine_F'] == sum(r['genuine_F'] for r in sub))
        ck('repo ' + repo + ' F/strict', s['F'] == sum(r['class'] == 'F' for r in sub)
           and s['strict_F'] == sum(r['strict_F'] for r in sub))
    need = summary['need_context_census']
    ck('need census declarants 554 static-only', need['declarants'] == 554
       == sum(1 for r in units if r['need_tokens'] and not r['need_dynamic']))
    ck('need census genuine recomputed from units',
       sum(1 for r in units if r['need_tokens'] and not r['need_dynamic']
           and r['need_genuine_dead_tokens']) == 1)
    ck('need genuine dead 1', need['units_with_genuine_dead_need'] == 1
       and need['genuine_dead_need_tokens'] == ['redis-openvas'])
    ck('controls 36/36', summary['controls'] == '36/36')
    sys.path.insert(0, os.path.join(ROOT, 'scripts'))
    import run_main as _rm
    ck('controls recomputed 36/36 (r7)',
       _rm.controls() == (36, 36)
       and summary['controls'] == '%d/%d' % _rm.controls())
    full = summary['need_context_full_frame']
    ck('need full-frame 2/714 static-only', full['declarants'] == 714 and full['units_with_genuine_dead_need'] == 2 and full['genuine_dead_need_tokens'] == ['redis-openvas', 'udev-settle'])
    ck('need dynamic excluded 5, sensitivity 2/719',
       len(full['need_dynamic_excluded']) == 5
       and full['sensitivity_including_need_dynamic'] == {'declarants': 719, 'units_with_genuine_dead_need': 2})
    ck('need full raw 8', full['units_with_dead_need_raw'] == 8)
    ck('need audit complete', set(full['dead_need_token_audit']) ==
       {'avahi-daemon', 'nut-upsd', 'redis-openvas', 'udev', 'udev-settle'}
       and full['dead_need_token_audit']['udev']['instances'] == 4
       and full['dead_need_token_audit']['redis-openvas']['category'] == 'plain')
    ck('apkbuild scanned 12870 pkgname targets 391',
       summary['taxonomy_audit']['apkbuild_files_scanned'] == 12870
       and summary['taxonomy_audit']['pkgname_install_targets_scanned'] == 391)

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
    ck('unittest count == 73', 'Ran ' in proc.stderr
       and int(proc.stderr.split('Ran ')[1].split(' ')[0]) == 73)
    ck('unittest none skipped (snapshot present)',
       'skipped=' not in proc.stderr and 'OK' in proc.stderr)

    # prose guards: headline numbers present, stale pilot-only framing absent
    for doc in ['RESULTS.md', 'BRIEF.md', 'README.md', 'paper.tex',
                'TAXONOMY_AUDIT.md']:
        txt = open(os.path.join(ROOT, doc)).read()
        ck(doc + ' has 73/704', '73/704' in txt)
        ck(doc + ' has 83/704', '83/704' in txt)
    results = open(os.path.join(ROOT, 'RESULTS.md')).read()
    ck('RESULTS strict 71/704', '71/704' in results)
    ck('RESULTS need contrast', '2/714' in results)
    paper = open(os.path.join(ROOT, 'paper.tex')).read()
    ck('paper need static 714 not 719 declarants',
       'static-\\texttt{need} declarants 714' in paper
       and 'declarants 719' not in paper)
    ck('paper rpc sensitivity 107/46', '107 genuine token' in paper)
    ck('paper no personal mirror', 'hydrar' not in paper)
    tax = open(os.path.join(ROOT, 'TAXONOMY_AUDIT.md')).read()
    ck('taxonomy pkgname 391 recorded', '391 $pkgname' in tax)
    ck('taxonomy need audit section', 'dead_need_token_audit' in tax)
    rows = [ln for ln in tax.splitlines() if ln.startswith('| `')]
    soft_rows = rows[:55]
    keys = [(-int(r.strip('|').split('|')[1]),
             r.strip('|').split('|')[0].strip().strip('`').lower())
            for r in soft_rows]
    ck('taxonomy table sorted', keys == sorted(keys) and len(soft_rows) == 55)
    cli = subprocess.run(
        [sys.executable, os.path.join(ROOT, 'src/alpine_openrc_soft_check.py'),
         os.path.join(ROOT, 'raw/aports-master.tar.gz'),
         os.path.join(ROOT, 'raw/openrc-0.64.3.tar.gz'), '--json'],
        capture_output=True, text=True)
    ck('CLI exit 1 genuine>0', cli.returncode == 1)
    import json as _json
    cout = _json.loads(cli.stdout) if cli.stdout else {}
    ck('CLI flagged 73 genuine 73/704',
       len(cout.get('flagged', [])) == 73
       and cout.get('census', {}).get('genuine_F') == 73)

    # Gemini r6 channel-(d) / prefix checks (7)
    sys.path.insert(0, os.path.join(ROOT, 'src'))
    import soft_lib as _sl
    ck('r6 d brace template', _sl.taxonomy_category('net.eth0', set(), set(), ['net.${iface}'], {}) == 'd_dynamic_provide')
    ck('r6 d nested paren template', _sl.taxonomy_category('svc-x', set(), set(), ['svc-$(echo (a) b)'], {}) == 'd_dynamic_provide')
    ck('r6 d nested brace template', _sl.taxonomy_category('svc-y', set(), set(), ['svc-${a:-$(echo b)}'], {}) == 'd_dynamic_provide')
    ck('r6 d backtick template', _sl.taxonomy_category('svc-z', set(), set(), ['svc-`echo x`'], {}) == 'd_dynamic_provide')
    ck('r6 d var/star templates', _sl.taxonomy_category('svc-q', set(), set(), ['svc-$name'], {}) == 'd_dynamic_provide' and _sl.taxonomy_category('svc-w', set(), set(), ['svc-*'], {}) == 'd_dynamic_provide')
    ck('r6 d plain not dynamic', _sl._template_pattern('plain') is None)
    ck('r6 load no hardcoded aports-master', "len('aports-master/')" not in open(os.path.join(ROOT,'src/soft_lib.py')).read())

    # Gemini r8 checks (4): raw-127, CLI resolved_b, 7/714, raw reload
    ck('r8 raw occurrences 127 recomputed from units',
       sum(1 for r in units for kw in ('use','after','before','want')
           for tok in r['soft'].get(kw, []) if tok in r['dead_tokens']) == 127)
    ck('r8 CLI resolved_b == 10', len(cout.get('resolved_b', {})) == 10)
    ck('r8 docs state 7/714',
       '7/714' in results and '7/714' in open(os.path.join(ROOT,'BRIEF.md')).read())
    _units, _present, _univ, _apk, _pkgs = _sl.load(
        os.path.join(ROOT,'raw/aports-master.tar.gz'),
        os.path.join(ROOT,'raw/openrc-0.64.3.tar.gz'))
    ck('r8 raw full-frame reload 997/704/1069/b10',
       len(_units) == 997 and len(_sl.eligible_order(_units)) == 704
       and len(_present) == 1069
       and len(_sl.derive_resolved_b(_units, _present, _apk)) == 10)

    # Gemini r9 check (1): template quoting fixed
    ck('r9 quoted template literal',
       _sl._template_pattern("'svc-x'") is None
       and _sl._template_pattern(r'svc-\*') is None)

    # Gemini r10 check (1): D2/D6 fixes
    ck('r10 D2/D6 quoted-literal + rm-mention',
       _sl.dynamic_provide_templates(
           "depend() {\n provide 'svc-$name' \"svc-*\"\n}") == []
       and 'svc-x' not in _sl.derive_resolved_b(
           {'main/a/a.initd': 'depend() {\n use svc-x\n}'}, set(),
           {'main/b/APKBUILD': 'rm "$pkgdir"/etc/init.d/svc-x\n'}))

    # Gemini r11 check (1): exact D2 dead-grammar, ip6tables
    # negative, D6 destination boundaries, paper limitations,
    # RESULTS/BRIEF/paper counts tests 73/73 verify 123/123.
    _u = {'main/a/a.initd': 'depend() {\n use ip6tables svc-x\n}'}
    ck('r11 exact D2/ip6tables-neg/D6/paper-limitations 73/123',
       'tests 73/73, verify 123/123' in paper
       and 'tests 73/73, verify 123/123' in results
       and 'tests 73/73' in open(os.path.join(ROOT, 'BRIEF.md')).read()
       and 'eval' in paper and '73' in paper
       and 'ip6tables-save' in results
       and _sl.taxonomy_category('svc-a/b', set(), set(),
                                 ['svc-*'], {}) == 'plain'
       and 'ip6tables' not in _sl.derive_resolved_b(
           _u, set(), {'main/b/APKBUILD':
                       'install -Dm755 x "$pkgdir"/etc/init.d/ip6tables-save\n'})
       and 'svc-x' not in _sl.derive_resolved_b(
           _u, set(), {'main/b/APKBUILD':
                       'mv "$pkgdir"/etc/init.d/svc-x "$pkgdir"/etc/init.d/svc-y\n'}))

    # Gemini r12->r13 check (1): dead-set limit, iptables path
    # alone negative, D6 case/brace/redirect, wording.
    ck('r13 dead-limit/iptables-neg/D6/wording 73/123',
       '-- all ten are here' not in results
       and _sl.resolved_b_for(
           {'main/iptables/APKBUILD': 'pkgname=iptables\n'},
           {'ip6tables'}) == {}
       and _sl.resolved_b_for(
           {'main/iptables/APKBUILD':
            'install -Dm755 x "$pkgdir"/etc/init.d/ip6tables\n'},
           set()) == {}
       and 'svc-x' in _sl.derive_resolved_b(
           {'main/a/a.initd': 'depend() {\n use svc-x\n}'}, set(),
           {'main/b/APKBUILD':
            'case x in y) install -Dm755 x "$pkgdir"/etc/init.d/svc-x;; esac\n'})
       and 'svc-x' in _sl.derive_resolved_b(
           {'main/a/a.initd': 'depend() {\n use svc-x\n}'}, set(),
           {'main/b/APKBUILD':
            'install -Dm755 x "$pkgdir"/etc/init.d/svc-x >/dev/null 2>&1\n'}))


    # Gemini r13->r14 check (1): B2-B5 parser boundaries.
    _u14 = {'main/a/a.initd': 'depend() {\n use svc-x ip6tables\n}'}
    def _d14(apk):
        return _sl.derive_resolved_b(_u14, set(), {'main/b/APKBUILD': apk})
    ck('r14 B2-B5 boundaries 73/123',
       'ip6tables' not in _d14('install x "$pkgdir"/etc/init.d/ip6tables"-save"\n')
       and 'ip6tables' not in _d14('install x "$pkgdir"/xetc/init.d/ip6tables\n')
       and 'svc-x' in _d14('sudo -u root install x "$pkgdir"/etc/init.d/svc-x\n')
       and 'svc-x' in _d14('install -- x "$pkgdir"/etc/init.d/svc-x >/dev/null\n')
       and 'svc-x' in _d14('echo "<<EOF"\ninstall x etc/init.d/svc-x\n')
       and 'svc-x' not in _d14('cat <<EOF-1\ninstall x etc/init.d/svc-x\nEOF-1\n')
       and _sl.taxonomy_category('svc-1', set(), set(),
                                 ['svc-[[:alpha:]0-9]'], {})
       == 'd_dynamic_provide')


    # Gemini r14->r15 check (1): N1 shared scan syncs summary/
    # taxonomy, N2 install -m755 -d, N3 >|/<& split, N4 bogus
    # POSIX, N5 docs counts 73/123.
    _hits, _pkg, _tgt = _sl.install_target_scan(
        _apk, set(summary['taxonomy_audit']['all_frame_dead_tokens_scanned']))
    _u15 = {'main/a/a.initd': 'depend() {\n use svc-x\n}'}
    def _d15(apk):
        return _sl.derive_resolved_b(_u15, set(), {'main/b/APKBUILD': apk})
    ck('r15 N1-N5 shared-scan/install-d/split/posix/docs 73/123',
       _hits == summary['taxonomy_audit']['apkbuild_install_hits_b']
       and _pkg == summary['taxonomy_audit']['pkgname_expansion_hits_b']
       and _tgt == summary['taxonomy_audit']['pkgname_install_targets_scanned'] == 391
       and all(taxonomy[t]['apkbuild_install_hits'] == _hits.get(t, [])
               for t in taxonomy)
       and 'svc-x' not in _d15('install -m 755 -d "$pkgdir"/etc/init.d/svc-x\n')
       and 'svc-x' in _d15('install x "$pkgdir"/etc/init.d/svc-x >| log\n')
       and 'svc-x' in _d15('install x "$pkgdir"/etc/init.d/svc-x <&0\n')
       and _sl._template_pattern('svc-[[:bogus:]]') is None
       and 'tests 73/73, verify 123/123' in paper
       and 'tests 73/73, verify 123/123' in results)

    passed = sum(ok for _n, ok in CHECKS)
    print(f'verify {passed}/{len(CHECKS)}')
    return 0 if passed == len(CHECKS) else 1


if __name__ == '__main__':
    raise SystemExit(main())
