#!/usr/bin/env python3
"""CLI: census dead OpenRC soft-ordering names in an aports snapshot.

Usage:
  alpine_openrc_soft_check.py APORTS.tar.gz OPENRC.tar.gz [--json]

Exit code 1 if any eligible unit is genuine-F (dead soft name not
resolved by taxonomy channels (a)-(d)), else 0. Channel (b)
install-target hits are re-derived from the snapshot APKBUILDs
(incl. $pkgname expansion); the recorded (b) evidence in soft_lib
(install + six upstream-installed tokens, see TAXONOMY_AUDIT.md)
applies only when the evidencing package is present in the
snapshot being checked -- nothing is preset unconditionally.
On the frozen P194 snapshot: F 83/704,
genuine-F 73/704, genuine-strict-F 71/704, exit 1.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import soft_lib


def derive_resolved_b(units, present, apkbuilds):
    dead = set()
    for txt in units.values():
        decls, _ = soft_lib.parse_decls(txt, soft_lib.SOFT + ('need',))
        dead.update(t for kw in decls for t in decls[kw] if t not in present)
    resolved = soft_lib.resolved_b_for(apkbuilds)
    for tok in sorted(dead):
        hits = sorted(p for p, txt in apkbuilds.items()
                      if re.search(r'etc/init\.d/' + re.escape(tok)
                                   + r'(?![A-Za-z0-9._+-])', txt))
        if hits:
            resolved[tok] = 'APKBUILD install target: ' + ', '.join(hits)
    for path, txt in apkbuilds.items():
        pkg = path.split('/')[1]
        for m in re.finditer(
                r'etc/init\.d/["\']?(?:\$\{pkgname\}|\$pkgname)'
                r'([A-Za-z0-9._+-]*)["\']?', txt):
            cand = pkg + m.group(1)
            if cand in dead and cand not in resolved:
                resolved[cand] = f'$pkgname expansion install target: {path}'
    return resolved


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('aports')
    ap.add_argument('openrc')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args(argv)
    units, present, universe, apkbuilds, packages = soft_lib.load(
        args.aports, args.openrc)
    eligible = soft_lib.eligible_order(units)
    dyn = sorted({tpl for txt in units.values()
                  for tpl in soft_lib.dynamic_provide_templates(txt)}
                 | set(universe['upstream_dynamic_provide_templates']))
    resolved_b = derive_resolved_b(units, present, apkbuilds)
    recs = [soft_lib.unit_record(p, units[p], present, packages, dyn,
                                 resolved_b) for p in eligible]
    stats = soft_lib.slice_stats(recs)
    flagged = [{'path': r['path'], 'genuine_tokens': r['genuine_tokens']}
               for r in recs if r['genuine_F']]
    out = {'frame_initd_files': len(units), 'universe': universe,
           'eligible': len(eligible), 'census': stats,
           'resolved_b': resolved_b, 'flagged': flagged}
    if args.json:
        print(json.dumps(out, indent=1, sort_keys=True))
    else:
        print(f"eligible {stats['n']}  F {stats['F']}/{stats['n']} "
              f"({stats['F_pct']}%)  genuine-F {stats['genuine_F']}/{stats['n']} "
              f"({stats['genuine_pct']}%)  genuine-strict-F "
              f"{stats['strict_F']}/{stats['n']} ({stats['strict_pct']}%)")
        for f in flagged:
            print(f"  {f['path']}: {', '.join(f['genuine_tokens'])}")
    return 1 if stats['genuine_F'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
