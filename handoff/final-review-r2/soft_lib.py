#!/usr/bin/env python3
"""P194: Alpine OpenRC soft-ordering dead service names.

Text-parse only; init scripts and APKBUILDs are never executed.
Protocol frozen in PROTOCOL.md (pilot) and AMENDMENT.md (main census).
"""
import collections
import hashlib
import math
import os
import re
import tarfile

TOK = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]*$')
SOFT = ('use', 'after', 'before', 'want')
ALL_KW = SOFT + ('need', 'provide')

# Taxonomy channel (b): service installed under the token name even though
# no aports *.initd file has that basename. Evidence is recorded in
# TAXONOMY_AUDIT.md; run_main.py re-derives the APKBUILD install-target
# hits from the snapshot and asserts the upstream-installed remainder.
RESOLVED_B = {
    'ip6tables': 'main/iptables APKBUILD installs etc/init.d/ip6tables',
    'spamd': 'main/spamassassin APKBUILD installs etc/init.d/spamd',
    'libvirtd': 'community/libvirt APKBUILD installs etc/init.d/libvirtd',
    'avahi-daemon': 'main/avahi --with-distro=gentoo upstream install + avahi-openrc subpackage',
    'cloud-init': 'community/cloud-init meson -Dinit_system=sysvinit_openrc upstream install + cloud-init-openrc',
    'cloud-init-local': 'community/cloud-init meson -Dinit_system=sysvinit_openrc upstream install + cloud-init-openrc',
    'zfs-import': 'main/zfs upstream install + zfs-openrc subpackage; Alpine wiki rc-update add zfs-import',
    'zfs-mount': 'main/zfs upstream install + zfs-openrc subpackage; Alpine wiki rc-update add zfs-mount',
    'udev': 'main/udev-init-scripts upstream make install ships init.d/udev (pilot audit)',
    'nut-upsd': 'community/nut APKBUILD: install -Dm755 "$srcdir"/upsd.initd "$pkgdir"/etc/init.d/nut-upsd',
}
# Channel (c): dotted instance whose prefix is present (frozen rule;
# semantic caveat for rpc.rquotad recorded in TAXONOMY_AUDIT.md).
RESOLVED_C = {'rpc.rquotad'}
# Channel (e): exact aports package directory exists but installs no
# service under the token name. Reported; still genuine.
PACKAGE_E = {'opensmtpd', 'device-mapper', 'chrony', 'avahi', 'adjtimex'}
# Channel (f): generic role/interface names. Genuine, but excluded from
# genuine-strict. Specific other-distribution service names (checkfs,
# mysql, quota, coldplug, ...) are NOT generic, per the pilot audit.
GENERIC_F = {'dhcp', 'X', 'lo'}


def depend_body(txt):
    """Return depend() body text, or '' if no depend() definition.

    Handles `depend() {`, `depend(){` and brace-on-next-line forms.
    Brace counting is textual; comments are stripped first.
    """
    lines = [ln for ln in txt.splitlines() if not ln.strip().startswith('#')]
    joined = '\n'.join(lines)
    m = re.search(r'(?m)^[ \t]*depend[ \t]*\([ \t]*\)[ \t]*\n?[ \t]*\{', joined)
    if not m:
        return ''
    start = m.end()
    depth = 1
    for i in range(start, len(joined)):
        if joined[i] == '{':
            depth += 1
        elif joined[i] == '}':
            depth -= 1
            if depth == 0:
                return joined[start:i]
    return joined[start:]


def _commands(body):
    # Join backslash continuations, strip trailing comments, then split
    # shell command separators so chained declarations are not lost.
    body = re.sub(r'\\\n', ' ', body)
    out = []
    for line in body.splitlines():
        line = re.split(r'(?:^|\s)#', line, maxsplit=1)[0]
        for cmd in re.split(r';|&&|\|\||\(|\)', line):
            cmd = cmd.strip()
            # Drop leading shell control words: `then use dns`, `do after x`
            cmd = re.sub(r'^(?:then|do|else)\s+', '', cmd)
            if cmd:
                out.append(cmd)
    return out


def parse_decls(txt, keywords):
    """Return (tokens_by_kw, dynamic_bool) from depend() only.

    Declarations outside depend() never count. Semicolon/&&-chained
    and backslash-continued declarations inside depend() do count.
    A token outside the frozen grammar marks the declaration dynamic.
    """
    out = collections.defaultdict(list)
    dynamic = False
    for cmd in _commands(depend_body(txt)):
        m = re.match(r'(use|after|before|want|need|provide)\b(.*)', cmd)
        if not m or m.group(1) not in keywords:
            continue
        rest = m.group(2).strip()
        if not rest:
            continue
        for tok in rest.split():
            if TOK.match(tok):
                out[m.group(1)].append(tok)
            else:
                dynamic = True
    return out, dynamic


def dynamic_provide_templates(txt):
    """Templates from dynamic provide commands in depend() (channel d).

    Each template is the raw token containing $/`/*; a dead token is
    resolved by (d) only if it matches a template with the dynamic
    part as a non-empty wildcard (see taxonomy_category).
    """
    templates = []
    for cmd in _commands(depend_body(txt)):
        m = re.match(r'provide\b(.*)', cmd)
        if not m:
            continue
        for tok in m.group(1).split():
            if not TOK.match(tok):
                templates.append(tok)
    return templates


def load(aports_path, openrc_path):
    """Load initd units, present set, APKBUILD texts and package dirs."""
    units = {}
    provide = set()
    basenames = set()
    apkbuilds = {}
    packages = set()
    tf = tarfile.open(aports_path)
    for m in tf.getmembers():
        if not m.isfile():
            continue
        path = m.name[len('aports-master/'):] if m.name.startswith('aports-master/') else m.name
        parts = path.split('/')
        if len(parts) >= 2:
            packages.add(parts[1])
        if path.endswith('/APKBUILD'):
            apkbuilds[path] = tf.extractfile(m).read().decode('utf-8', 'replace')
        elif path.endswith('.initd'):
            txt = tf.extractfile(m).read().decode('utf-8', 'replace')
            units[path] = txt
            basenames.add(os.path.basename(path)[:-len('.initd')])
            decls, _ = parse_decls(txt, ('provide',))
            provide.update(decls.get('provide', []))
    tf2 = tarfile.open(openrc_path)
    upstream = set()
    upstream_provide = set()
    for m in tf2.getmembers():
        if m.isfile() and re.search(r'/init\.d/[^/]+$', m.name) and m.name.endswith('.in'):
            upstream.add(os.path.basename(m.name)[:-len('.in')])
            txt = tf2.extractfile(m).read().decode('utf-8', 'replace')
            decls, _ = parse_decls(txt, ('provide',))
            upstream_provide.update(decls.get('provide', []))
    present = basenames | provide | upstream | upstream_provide
    universe = {
        'initd_basenames': len(basenames),
        'aports_provide_tokens': len(provide),
        'upstream_base_services': len(upstream),
        'upstream_provide_tokens': len(upstream_provide),
        'present_set': len(present),
    }
    return units, present, universe, apkbuilds, packages


def eligible_order(units):
    eligible = []
    for path, txt in units.items():
        decls, dynamic = parse_decls(txt, SOFT)
        toks = [t for kw in SOFT for t in decls.get(kw, [])]
        if toks and not dynamic:
            eligible.append(path)
    eligible.sort(key=lambda p: hashlib.sha256(('p194:' + p).encode()).hexdigest())
    return eligible


def taxonomy_category(token, present, packages, dynamic_templates=()):
    """Frozen priority (a) > (b) > (c) > (d) > (f) > plain; (e) reported.

    (a) case-insensitive and (d) dynamic-provide resolve nothing in this
    snapshot (asserted in run_main.py); they are implemented here so the
    classifier is complete, not snapshot-fitted.
    """
    lower = {x.lower() for x in present}
    if token.lower() in lower and token not in present:
        return 'a_case'
    if token in RESOLVED_B:
        return 'b_apkbuild_upstream'
    if token in RESOLVED_C or ('.' in token and token.split('.')[0] in present):
        return 'c_instance'
    for tpl in dynamic_templates:
        pat = re.escape(tpl)
        pat = re.sub(r'\\\$\{[^}]*\}|\\\$[A-Za-z_][A-Za-z0-9_]*|\\\*|\\`[^`]*\\`', '.+', pat)
        if pat != re.escape(tpl) and re.fullmatch(pat, token):
            return 'd_dynamic_provide'
    if token in GENERIC_F:
        return 'f_generic'
    if token in PACKAGE_E or token in packages:
        return 'e_package_name'
    return 'plain'


RESOLVED_CATEGORIES = {'a_case', 'b_apkbuild_upstream', 'c_instance', 'd_dynamic_provide'}


def unit_record(path, txt, present, packages, dynamic_templates=()):
    decls, _ = parse_decls(txt, SOFT + ('need',))
    soft = {kw: decls.get(kw, []) for kw in SOFT if decls.get(kw)}
    dead = sorted({t for kw in SOFT for t in decls.get(kw, []) if t not in present})
    cats = {t: taxonomy_category(t, present, packages, dynamic_templates) for t in dead}
    genuine = [t for t in dead if cats[t] not in RESOLVED_CATEGORIES]
    strict = [t for t in genuine if cats[t] != 'f_generic']
    need = decls.get('need', [])
    need_dead = sorted({t for t in need if t not in present})
    # Hard-field genuine: same taxonomy channels (a)-(d) as soft,
    # incl. nut-upsd, whose (b) evidence is in RESOLVED_B above.
    need_genuine = [t for t in need_dead
                    if taxonomy_category(t, present, packages,
                                         dynamic_templates)
                    not in RESOLVED_CATEGORIES]
    return {
        'path': path,
        'service': os.path.basename(path)[:-len('.initd')],
        'soft': soft,
        'dead_tokens': dead,
        'taxonomy': cats,
        'genuine_tokens': genuine,
        'strict_tokens': strict,
        'class': 'F' if dead else 'N',
        'genuine_F': bool(genuine),
        'strict_F': bool(strict),
        'need_tokens': need,
        'need_dead_tokens': need_dead,
        'need_genuine_dead_tokens': need_genuine,
    }


def wilson(k, n, z=1.959964):
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h) * 100, 2), round(min(1.0, c + h) * 100, 2)]


def slice_stats(recs):
    n = len(recs)
    f = sum(1 for r in recs if r['class'] == 'F')
    g = sum(1 for r in recs if r['genuine_F'])
    s = sum(1 for r in recs if r['strict_F'])
    return {
        'n': n, 'F': f, 'N': n - f, 'U': 0,
        'F_pct': round(100 * f / n, 2) if n else None,
        'genuine_F': g,
        'genuine_pct': round(100 * g / n, 2) if n else None,
        'strict_F': s,
        'strict_pct': round(100 * s / n, 2) if n else None,
        'dead_token_instances': sum(len(r['dead_tokens']) for r in recs),
        'distinct_dead_tokens': len({t for r in recs for t in r['dead_tokens']}),
        'genuine_token_instances': sum(len(r['genuine_tokens']) for r in recs),
        'distinct_genuine_tokens': len({t for r in recs for t in r['genuine_tokens']}),
    }
