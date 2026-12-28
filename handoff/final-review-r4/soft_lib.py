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
# Channel (c) is purely the frozen dotted-prefix rule (no token list);
# rpc.rquotad's semantic caveat is in TAXONOMY_AUDIT.md. Channel (e)
# is purely aports package-directory membership (no token list).
# Channel (f): generic role/interface names. Genuine, but excluded from
# genuine-strict. Specific other-distribution service names (checkfs,
# mysql, quota, coldplug, ...) are NOT generic, per the pilot audit.
GENERIC_F = {'dhcp', 'X', 'lo'}


def _strip_comment(line):
    """Cut a shell comment (# at start or after whitespace, unquoted)."""
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == quote:
                quote = None
            elif ch == '\\' and quote == '"':
                i += 1
        elif ch in '"\'':
            quote = ch
        elif ch == '#' and (i == 0 or line[i - 1] in ' \t;'):
            return line[:i]
        i += 1
    return line


def depend_body(txt):
    """Return the effective depend() body, or '' if none defined.

    Shell semantics: a later depend() definition replaces an earlier
    one, so the LAST definition wins (snapshot has at most one per
    file; recorded in summary.json). Brace counting ignores braces
    in comments and quoted strings.
    """
    cleaned = '\n'.join(_strip_comment(ln) for ln in txt.splitlines())
    bodies = []
    for m in re.finditer(r'(?m)^[ \t]*depend[ \t]*\([ \t]*\)[ \t]*\n?[ \t]*\{', cleaned):
        start = m.end()
        depth = 1
        quote = None
        i = start
        while i < len(cleaned) and depth:
            ch = cleaned[i]
            if quote:
                if ch == quote:
                    quote = None
                elif ch == '\\' and quote == '"':
                    i += 1
            elif ch in '"\'':
                quote = ch
            elif ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
            i += 1
        bodies.append(cleaned[start:i - 1] if depth == 0 else cleaned[start:])
    return bodies[-1] if bodies else ''


def _split_commands(body):
    """Split on ; && || and subshell parens, respecting quotes,
    $(...) command substitution and backticks (never split inside)."""
    cmds, cur = [], []
    quote = None
    subst = 0  # $( nesting depth
    i = 0
    while i < len(body):
        ch = body[i]
        two = body[i:i + 2]
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            elif ch == '\\' and quote == '"':
                if i + 1 < len(body):
                    cur.append(body[i + 1]); i += 1
        elif subst:
            cur.append(ch)
            if two == '$(':
                subst += 1; cur.append('('); i += 1
            elif ch == ')':
                subst -= 1
        elif two == '$(':
            subst = 1; cur.append(two); i += 1
        elif ch in '"\'`':
            quote = ch; cur.append(ch)
        elif two in ('&&', '||'):
            cmds.append(''.join(cur)); cur = []; i += 1
        elif ch in ';\n(){}':
            cmds.append(''.join(cur)); cur = []
        else:
            cur.append(ch)
        i += 1
    cmds.append(''.join(cur))
    return cmds


def _commands(body):
    body = re.sub(r'\\\n', ' ', body)
    out = []
    for raw in _split_commands(body):
        cmd = _strip_comment(raw).strip()
        cmd = re.sub(r'^(?:then|do|else)\s+', '', cmd)
        if cmd:
            out.append(cmd)
    return out


def _split_tokens(rest):
    """Whitespace split respecting quotes, $(...), ${...}, backticks."""
    toks, cur, quote, depth, i = [], [], None, 0, 0
    while i < len(rest):
        ch, two = rest[i], rest[i:i+2]
        if quote:
            cur.append(ch)
            if ch == quote: quote = None
            elif ch == '\\' and quote == '"' and i+1 < len(rest):
                cur.append(rest[i+1]); i += 1
        elif depth:
            cur.append(ch)
            if two in ('$(', '${'): depth += 1; cur.append(rest[i+1]); i += 1
            elif ch in ')}': depth -= 1
        elif two in ('$(', '${'):
            depth = 1; cur.append(two); i += 1
        elif ch in '"\'`':
            quote = ch; cur.append(ch)
        elif ch.isspace():
            if cur: toks.append(''.join(cur)); cur = []
        else: cur.append(ch)
        i += 1
    if cur: toks.append(''.join(cur))
    return toks


def _clean_token(tok):
    """Shell quote removal: "dns" / 'dns' is the static token dns.
    Anything still containing $, `, *, quotes etc. stays dynamic."""
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in '"\'':
        return tok[1:-1]
    return tok


def parse_decls(txt, keywords):
    """Return (tokens_by_kw, dynamic_bool) from depend() only.

    The keyword must be a whole word followed by whitespace or EOL
    (use-foo / after_x are not declarations). Chained/continued
    declarations count; a token outside the frozen grammar (after
    shell quote removal) marks the declaration dynamic. Dynamic is
    reported only for the requested keywords, so callers can apply
    the same static-only rule to soft fields and to `need`.
    """
    out = collections.defaultdict(list)
    dynamic = False
    for cmd in _commands(depend_body(txt)):
        m = re.match(r'(use|after|before|want|need|provide)(?:\s+(.*)|\s*)$', cmd, re.S)
        if not m or m.group(1) not in keywords:
            continue
        rest = (m.group(2) or '').strip()
        if not rest:
            continue
        for tok in _split_tokens(rest):
            tok = _clean_token(tok)
            if TOK.match(tok):
                out[m.group(1)].append(tok)
            else:
                dynamic = True
    return out, dynamic


def dynamic_provide_templates(txt):
    """Templates from dynamic provide commands in depend() (channel d).

    Each template is the raw token containing $/`/*; a dead token is
    resolved by (d) only if it matches a template with the dynamic
    part as a non-empty wildcard (see taxonomy_category). Applied to
    aports initd files AND OpenRC upstream init.d/*.in files.
    """
    templates = []
    for cmd in _commands(depend_body(txt)):
        m = re.match(r'provide(?:\s+(.*)|\s*)$', cmd, re.S)
        if not m:
            continue
        for tok in _split_tokens(m.group(1) or ''):
            tok = _clean_token(tok)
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
        if len(parts) >= 2 and parts[0] in ('main', 'community', 'testing'):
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
    upstream_templates = []
    for m in tf2.getmembers():
        if m.isfile() and re.search(r'/init\.d/[^/]+$', m.name) and m.name.endswith('.in'):
            upstream.add(os.path.basename(m.name)[:-len('.in')])
            txt = tf2.extractfile(m).read().decode('utf-8', 'replace')
            decls, _ = parse_decls(txt, ('provide',))
            upstream_provide.update(decls.get('provide', []))
            upstream_templates.extend(dynamic_provide_templates(txt))
    present = basenames | provide | upstream | upstream_provide
    comps = [('initd_basenames', basenames), ('aports_provide', provide),
             ('upstream_base', upstream), ('upstream_provide', upstream_provide)]
    overlaps = {}
    for i in range(len(comps)):
        for j in range(i + 1, len(comps)):
            inter = sorted(comps[i][1] & comps[j][1])
            if inter:
                overlaps[comps[i][0] + '&' + comps[j][0]] = inter
    universe = {
        'initd_basenames': len(basenames),
        'aports_provide_tokens': len(provide),
        'upstream_base_services': len(upstream),
        'upstream_provide_tokens': len(upstream_provide),
        'component_sum': sum(len(s) for _n, s in comps),
        'overlap_total': sum(len(s) for _n, s in comps) - len(present),
        'pairwise_overlaps': overlaps,
        'present_set': len(present),
        'upstream_dynamic_provide_templates': sorted(set(upstream_templates)),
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


def taxonomy_category(token, present, packages, dynamic_templates=(), resolved_b=None):
    """Frozen priority (a) > (b) > (c) > (d) > (f) > plain; (e) reported.

    (a) case-insensitive and (d) dynamic-provide resolve nothing in this
    snapshot (re-derived and recorded in summary.json by run_main.py);
    they are implemented here so the classifier is complete, not
    snapshot-fitted. (e) is reported only when no earlier channel
    resolves the token: a token can be both a package name and
    (b)-resolved (cloud-init); priority (b) wins and taxonomy.json
    records package_dir_exists separately for every token.
    """
    if resolved_b is None:
        resolved_b = RESOLVED_B
    lower = {x.lower() for x in present}
    if token.lower() in lower and token not in present:
        return 'a_case'
    if token in resolved_b:
        return 'b_apkbuild_upstream'
    if '.' in token and token.split('.')[0] in present:
        return 'c_instance'
    for tpl in dynamic_templates:
        pat = re.escape(tpl)
        pat = re.sub(r'\\\$\([^)]*\)|\\\$\{[^}]*\}|\\\$[A-Za-z_][A-Za-z0-9_]*|\\\*|\\`[^`]*\\`', '.+', pat)
        if pat != re.escape(tpl) and re.fullmatch(pat, token):
            return 'd_dynamic_provide'
    if token in GENERIC_F:
        return 'f_generic'
    if token in packages:
        return 'e_package_name'
    return 'plain'


RESOLVED_CATEGORIES = {'a_case', 'b_apkbuild_upstream', 'c_instance', 'd_dynamic_provide'}


def unit_record(path, txt, present, packages, dynamic_templates=()):
    decls, _dyn = parse_decls(txt, SOFT + ('need',))
    _nd, need_dynamic = parse_decls(txt, ('need',))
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
        'need_dynamic': need_dynamic,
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
