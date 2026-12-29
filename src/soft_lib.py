#!/usr/bin/env python3
"""P194: Alpine OpenRC soft-ordering dead service names.

Text-parse only; init scripts and APKBUILDs are never executed.
Protocol frozen in PROTOCOL.md (pilot) and AMENDMENT.md (main census).
"""
import collections
import hashlib
import os
import re
import tarfile

TOK = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]*$')
SOFT = ('use', 'after', 'before', 'want')
ALL_KW = SOFT + ('need', 'provide')

# Taxonomy channel (b): service installed under the token name even though
# no aports *.initd file has that basename. Evidence is recorded in
# TAXONOMY_AUDIT.md; run_main.py re-derives the APKBUILD install-target
# hits from the snapshot; the upstream-installed remainder is
# evidenced per token in TAXONOMY_AUDIT.md (not machine-asserted).
RESOLVED_B_INSTALL = {
    'ip6tables': 'main/iptables APKBUILD installs etc/init.d/ip6tables',
    'spamd': 'main/spamassassin APKBUILD installs etc/init.d/spamd',
    'libvirtd': 'community/libvirt APKBUILD installs etc/init.d/libvirtd',
    'nut-upsd': 'community/nut APKBUILD: install -Dm755 "$srcdir"/upsd.initd "$pkgdir"/etc/init.d/nut-upsd',
}
RESOLVED_B_UPSTREAM = {
    'avahi-daemon': 'main/avahi --with-distro=gentoo upstream install + avahi-openrc subpackage',
    'cloud-init': 'community/cloud-init meson -Dinit_system=sysvinit_openrc upstream install + cloud-init-openrc',
    'cloud-init-local': 'community/cloud-init meson -Dinit_system=sysvinit_openrc upstream install + cloud-init-openrc',
    'zfs-import': 'main/zfs upstream install + zfs-openrc subpackage; Alpine wiki rc-update add zfs-import',
    'zfs-mount': 'main/zfs upstream install + zfs-openrc subpackage; Alpine wiki rc-update add zfs-mount',
    'udev': 'main/udev-init-scripts upstream make install ships init.d/udev (pilot audit)',
}
RESOLVED_B = {**RESOLVED_B_INSTALL, **RESOLVED_B_UPSTREAM}
# Evidencing APKBUILD for each recorded (b) token. A token is only
# resolved on a snapshot that actually contains its evidencing
# package; nothing is preset unconditionally (r5 correction).
RESOLVED_B_EVIDENCE_PKG = {
    'ip6tables': 'main/iptables/APKBUILD',
    'spamd': 'main/spamassassin/APKBUILD',
    'libvirtd': 'community/libvirt/APKBUILD',
    'nut-upsd': 'community/nut/APKBUILD',
    'avahi-daemon': 'main/avahi/APKBUILD',
    'cloud-init': 'community/cloud-init/APKBUILD',
    'cloud-init-local': 'community/cloud-init/APKBUILD',
    'zfs-import': 'main/zfs/APKBUILD',
    'zfs-mount': 'main/zfs/APKBUILD',
    'udev': 'main/udev-init-scripts/APKBUILD',
}


def resolved_b_for(apkbuilds, dead):
    """Recorded (b) evidence applicable to this snapshot only.

    apkbuilds is the path->text dict from load(); dead is the
    snapshot's dead-token set (soft + need, not in present).
    r13: a recorded token resolves ONLY if (i) it is in dead --
    nothing is preset for tokens nobody declares dead -- and
    (ii) its evidencing package is in the snapshot. For the four
    install-rename tokens (RESOLVED_B_INSTALL) path presence is
    not enough: the evidencing APKBUILD must itself contain a
    destination-exact placement to etc/init.d/<tok> (so
    main/iptables/APKBUILD without the ip6tables install line
    does NOT resolve ip6tables). Upstream tokens keep the
    recorded build-system evidence gated on package presence.
    """
    out = {}
    for tok, ev in RESOLVED_B.items():
        if tok not in dead:
            continue
        path = RESOLVED_B_EVIDENCE_PKG[tok]
        if path not in apkbuilds:
            continue
        if tok in RESOLVED_B_INSTALL:
            txt = apkbuilds[path]
            if not isinstance(txt, str):
                continue
            hit = any(
                re.search(r'etc/init\.d/' + re.escape(tok)
                          + r'["\']?(?![A-Za-z0-9._+\-/])', dest)
                or (re.search(r'etc/init\.d/["\']?$', dest)
                    and tok in bases)
                for dest, bases in _placement_destinations(txt))
            if not hit:
                continue
        out[tok] = ev
    return out


def _strip_heredocs(txt):
    """Remove heredoc bodies: text fed to a command is not itself
    a command, so an install line inside a heredoc is no evidence
    (r11 D6 boundary 3)."""
    out, delim = [], None
    for ln in txt.splitlines():
        if delim is not None:
            if ln.strip() == delim:
                delim = None
            continue
        out.append(ln)
        m = re.search(r'<<-?\s*["\']?([A-Za-z_][A-Za-z0-9_]*)["\']?', ln)
        if m and '<<<' not in ln:
            delim = m.group(1)
    return '\n'.join(out)


def _placement_destinations(txt):
    """Destination operands of file-placement commands (r11 D6).

    Four boundaries, all exact:
    1. Destination only: etc/init.d/<tok> as a SOURCE operand
       (install/cp from it, ln -s target, mv away from it) does
       not resolve <tok>; only the destination operand counts
       (last operand, or the -t/--target-directory argument).
    2. Exact basename: destination etc/init.d/ip6tables-save or
       .../ip6tables.initd does not resolve ip6tables (negative
       example); a directory destination .../etc/init.d/ resolves
       only a source whose basename is exactly the token.
    3. Command position: install/cp/ln/mv after then/do/else, in
       a subshell, after a pipe, or behind command/sudo/doas/env
       or VAR=val prefixes counts; heredoc bodies, comments and
       mere mentions (echo/rm/assignment) do not.
    4. $pkgname expansion applies in the destination only, with
       the r10 exact-suffix rule ($pkgnamefoo is another variable).
    Returns list of (destination, [source basenames]).
    """
    joined = _strip_heredocs(txt).replace('\\\n', ' ')
    out = []
    for ln in joined.splitlines():
        ln = _strip_comment(ln)
        for seg in re.split(r';|&&|\|\||(?<!\|)\|(?!\|)', ln):
            seg = seg.strip().lstrip('(').strip()
            # r13 D6: case-arm command position --
            # `case x in y) install ...;; esac` and bare `*) cmd`.
            seg = re.sub(r'^case\b[^)]*\)\s*', '', seg)
            seg = re.sub(r'^[^\s()]+\)\s+', '', seg) \
                if re.match(r'^[^\s()]+\)\s+(?:install|cp|ln|mv)\b', seg) else seg
            # Strip command-position prefixes repeatedly.
            while True:
                m = re.match(r'(?:then|do|else|if|elif|while|until|time|!'
                             r'|command|sudo|doas|env|\{'
                             r'|[A-Za-z_][A-Za-z0-9_]*=\S+)\s+', seg)
                if not m:
                    # Wrapper flags: env -i, sudo -E/-u root,
                    # command -p -- (Neon xhigh r11 check).
                    m = re.match(r'(?:-[A-Za-z]+\s+|--\s+)', seg) \
                        if seg.startswith('-') else None
                if not m:
                    break
                seg = seg[m.end():].lstrip('(').strip()
            m = re.match(r'(install|cp|ln|mv)\b\s*(.*)$', seg, re.S)
            if not m:
                continue
            toks = _split_tokens(m.group(2))
            if m.group(1) == 'install' and any(
                    tok == '--directory' or
                    (tok.startswith('-') and not tok.startswith('--')
                     and 'd' in tok[1:]) for tok in toks):
                continue  # install -d creates dirs, not a file
            operands, target_dir, i = [], None, 0
            while i < len(toks):
                tok = toks[i]
                # r13 D6: redirections are not operands -- a
                # trailing >/dev/null must not become the
                # destination; `> file` consumes its argument.
                if re.fullmatch(r'(?:\d*>>?|\d*<<?|&>>?)(?:\S+)?', tok) \
                        and ('>' in tok or '<' in tok):
                    i += 2 if re.fullmatch(r'(?:\d*>>?|\d*<<?|&>>?)', tok) \
                        and i + 1 < len(toks) else 1
                    continue
                if tok == '--':
                    operands.extend(toks[i + 1:]); break
                if (tok in ('-t', '--target-directory') or
                        re.fullmatch(r'-[A-Za-z]*t', tok)) and i + 1 < len(toks):
                    target_dir = toks[i + 1]; i += 2; continue
                if tok.startswith('--target-directory='):
                    target_dir = tok.split('=', 1)[1]; i += 1; continue
                if tok.startswith('-') and tok != '-':
                    # Options with a separate argument in common
                    # APKBUILD usage: -m 755, -o owner, -g group.
                    if re.fullmatch(r'-[a-zA-Z]*[mog]', tok) and i + 1 < len(toks):
                        i += 2
                    else:
                        i += 1
                    continue
                operands.append(tok); i += 1
            if target_dir is not None:
                dest = target_dir if target_dir.endswith(('/', '/"', "/'")) \
                    else target_dir + '/'
                sources = operands
            elif len(operands) >= 2:
                dest, sources = operands[-1], operands[:-1]
            else:
                continue
            bases = [os.path.basename(s.strip('"\'').rstrip('/'))
                     for s in sources]
            out.append((dest, bases))
    return out


def derive_resolved_b(units, present, apkbuilds):
    """Full channel-(b) resolution for a snapshot (r7 P1 fix).

    Recorded evidence applicable to this snapshot
    (resolved_b_for) PLUS install-target hits re-derived from the
    snapshot APKBUILDs, incl. $pkgname/${pkgname} expansion.
    run_main and the CLI must both call this -- previously
    run_main passed only resolved_b_for(apkbuilds) while the CLI
    re-derived install hits, so the census and CLI could diverge
    on any snapshot whose install hits are not already recorded.
    r11 (D6): re-derivation is destination-exact; see
    _placement_destinations for the four boundaries.
    """
    dead = set()
    for txt in units.values():
        decls, _ = parse_decls(txt, SOFT + ('need',))
        dead.update(t for kw in decls for t in decls[kw] if t not in present)
    resolved = resolved_b_for(apkbuilds, dead)
    # Only APKBUILDs mentioning etc/init.d/ can contain a
    # placement destination; skipping the rest keeps the census
    # re-derivation fast without changing results.
    placed = {p: _placement_destinations(txt)
              for p, txt in apkbuilds.items() if 'etc/init.d' in txt}
    for tok in sorted(dead):
        hits = []
        for path, dests in placed.items():
            for dest, bases in dests:
                exact = re.search(r'etc/init\.d/' + re.escape(tok)
                                  + r'["\']?(?![A-Za-z0-9._+\-/])', dest)
                dir_dest = (re.search(r'etc/init\.d/["\']?$', dest)
                            and tok in bases)
                if exact or dir_dest:
                    hits.append(path); break
        if hits and tok not in resolved:
            resolved[tok] = 'APKBUILD install target: ' + ', '.join(sorted(hits))
    for path, dests in placed.items():
        pkg = path.split('/')[1]
        for dest, bases in dests:
            # ${pkgname}<suffix> expands; bare $pkgname<suffix> only
            # when suffix does not start [A-Za-z0-9_] -- $pkgnamefoo
            # is a different variable, not $pkgname + 'foo' (r10).
            for m in re.finditer(
                    r'etc/init\.d/[\"\']?(?:\$\{pkgname\}'
                    r'([A-Za-z0-9._+-]*)|\$pkgname'
                    r'((?:[-.+][A-Za-z0-9._+-]*)?))[\"\']?(?![A-Za-z0-9._+\-/])',
                    dest):
                cand = pkg + (m.group(1) if m.group(1) is not None
                              else m.group(2))
                if cand in dead and cand not in resolved:
                    resolved[cand] = f'$pkgname expansion install target: {path}'
            if re.search(r'etc/init\.d/["\']?$', dest):
                for base in bases:
                    cand = None
                    mm = re.fullmatch(r'["\']?\$\{pkgname\}([A-Za-z0-9._+-]*)["\']?', base)
                    if mm:
                        cand = pkg + mm.group(1)
                    else:
                        mm = re.fullmatch(r'["\']?\$pkgname((?:[-.+][A-Za-z0-9._+-]*)?)["\']?', base)
                        if mm:
                            cand = pkg + mm.group(1)
                    if cand in dead and cand not in resolved:
                        resolved[cand] = f'$pkgname expansion install target: {path}'
    return resolved


# Channel (c) is purely the frozen dotted-prefix rule (no token list);
# rpc.rquotad's semantic caveat is in TAXONOMY_AUDIT.md. Channel (e)
# is purely aports package-directory membership (no token list).
# Channel (f): generic role/interface names. Genuine, but excluded from
# genuine-strict. Specific other-distribution service names (checkfs,
# mysql, quota, coldplug, ...) are NOT generic, per the pilot audit.
GENERIC_F = {'dhcp', 'X', 'lo'}


def _strip_comment(line):
    """Cut a shell comment (# at start or after whitespace/;, only
    at top level -- never inside quotes or $(...)/${...})."""
    stack=[];i=0
    while i<len(line):
        nxt,used=_advance_stack(stack,line,i)
        if used:
            i=nxt;continue
        if line[i]=='#' and (i==0 or line[i-1] in ' \t;'):
            return line[:i]
        i+=1
    return line


def _advance_stack(stack, txt, i):
    """Consume shell quoting/substitution at txt[i] given context stack.

    Stack frames: ['sq'] single quote, ['dq'] double quote,
    ['bq'] backticks, ['paren', depth] for $(...), ['brace'] for
    ${...}. Returns (next_i, consumed) where consumed>0 means
    txt[i:next_i] was handled as quoting/substitution syntax (never
    a separator); consumed==0 means ordinary character. Quotes
    restart inside $(...)/${...}; $( and ${ stay active inside
    double quotes; nothing is active inside single quotes. Closing
    a frame only matches its own opener, so $(...${...}...) and
    ${a:-$(b)} nest correctly (no single shared depth counter).
    Plain parentheses inside $(...) increment that frame's depth,
    so subshells $( (echo a); echo b ), nested command
    substitution and arithmetic $(( 1 + (2) )) are consumed whole
    and never pop the frame early (r5 correction).
    """
    ch, two = txt[i], txt[i:i + 2]
    top = stack[-1][0] if stack else None
    if top == 'sq':
        if ch == "'":
            stack.pop()
        return i + 1, 1
    if top == 'bq':
        if ch == '\\' and i + 1 < len(txt):
            return i + 2, 2
        if ch == '`':
            stack.pop()
        return i + 1, 1
    if ch == '\\' and i + 1 < len(txt):
        return i + 2, 2
    if top == 'dq' and ch == '"':
        stack.pop(); return i + 1, 1
    if two in ('$(', '${'):
        # $(( arithmetic: $( opens depth 1, the second ( increments
        # to 2 in the paren branch below, )) decrements back out.
        stack.append(['paren', 1] if two == '$(' else ['brace'])
        return i + 2, 2
    if top in ('paren', 'brace'):
        if ch in '"\'`':
            stack.append([{'\"': 'dq', "'": 'sq', '`': 'bq'}[ch]])
            return i + 1, 1
        if top == 'paren' and ch == '(':
            stack[-1][1] += 1; return i + 1, 1
        if top == 'paren' and ch == ')':
            stack[-1][1] -= 1
            if stack[-1][1] == 0:
                stack.pop()
            return i + 1, 1
        if top == 'brace' and ch == '}':
            stack.pop(); return i + 1, 1
        return i + 1, 1
    if top == 'dq':
        return i + 1, 1
    if ch in '"\'`':
        stack.append([{'\"': 'dq', "'": 'sq', '`': 'bq'}[ch]])
        return i + 1, 1
    return i, 0


def depend_body(txt):
    """Return the effective depend() body, or '' if none defined.

    Shell semantics: a later depend() definition replaces an earlier
    one, so the LAST definition wins (snapshot has at most one per
    file; recorded in summary.json). Brace counting ignores braces
    in comments, quoted strings and $(...)/${...} substitutions.
    """
    cleaned = '\n'.join(_strip_comment(ln) for ln in txt.splitlines())
    bodies = []
    for m in re.finditer(r'(?m)^[ \t]*depend[ \t]*\([ \t]*\)[ \t]*\n?[ \t]*\{', cleaned):
        start = m.end()
        depth = 1
        stack = []
        i = start
        while i < len(cleaned) and depth:
            nxt, used = _advance_stack(stack, cleaned, i)
            if used:
                i = nxt
                continue
            ch = cleaned[i]
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
            i += 1
        bodies.append(cleaned[start:i - 1] if depth == 0 else cleaned[start:])
    return bodies[-1] if bodies else ''


def _split_commands(body):
    """Split on ; && || newline and subshell/group parens/braces.

    Separators count only at top level: never inside quotes,
    backticks, $(...) or ${...} (so unquoted svc-${name},
    ${a:-b c} and ${extra} stay whole and following tokens are
    never silently dropped). { and } separate only as standalone
    words (shell command-group syntax: "{ use dns; }"), so a
    brace glued to a word is ordinary text.
    """
    cmds, cur = [], []
    stack = []
    i = 0
    while i < len(body):
        nxt, used = _advance_stack(stack, body, i)
        if used:
            cur.append(body[i:nxt]); i = nxt; continue
        ch, two = body[i], body[i:i + 2]
        if two in ('&&', '||'):
            cmds.append(''.join(cur)); cur = []; i += 2; continue
        if ch in ';\n()':
            cmds.append(''.join(cur)); cur = []; i += 1; continue
        if ch in '{}':
            prev = body[i - 1] if i else ' '
            following = body[i + 1] if i + 1 < len(body) else ' '
            if prev in ' \t;\n(&|' and following in ' \t;\n)}&|':
                cmds.append(''.join(cur)); cur = []; i += 1; continue
        cur.append(ch); i += 1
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
    """Whitespace split respecting quotes, $(...), ${...}, backticks
    (nested, with quotes restarting inside substitutions)."""
    toks, cur, stack, i = [], [], [], 0
    while i < len(rest):
        nxt, used = _advance_stack(stack, rest, i)
        if used:
            cur.append(rest[i:nxt]); i = nxt; continue
        ch = rest[i]
        if ch.isspace():
            if cur:
                toks.append(''.join(cur)); cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        toks.append(''.join(cur))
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
            # r10 (D2): keep the raw quoting. _clean_token() here
            # stripped outer quotes, turning the literal
            # single-quoted 'svc-$name' / double-quoted "svc-*"
            # into dynamic templates. A token is a template only
            # if _template_pattern finds a genuinely dynamic span.
            if _template_pattern(tok) is not None:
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
        path = m.name
        parts = path.split('/')
        if parts and parts[0] not in ('main', 'community', 'testing'):
            # Generic tarball top-level dir (aports-master/, aports-<sha>/,
            # etc.): strip exactly one leading component, never hardcode it.
            parts = parts[1:]
            path = '/'.join(parts)
        if len(parts) < 3 or parts[0] not in ('main', 'community', 'testing'):
            continue  # frame is the three aports repos only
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
        # No unconditional preset: callers analysing a snapshot pass
        # resolved_b_for(apkbuilds) (plus any re-derived install
        # hits); the recorded evidence alone resolves nothing.
        resolved_b = {}
    lower = {x.lower() for x in present}
    if token.lower() in lower and token not in present:
        return 'a_case'
    if token in resolved_b:
        return 'b_apkbuild_upstream'
    if '.' in token and token.split('.')[0] in present:
        return 'c_instance'
    if TOK.match(token):
        # (d) resolves dead tokens only, exact full-token match
        # within the frozen token grammar (r11 D2 dead限定).
        for tpl in dynamic_templates:
            pat = _template_pattern(tpl)
            if pat is not None and re.fullmatch(pat, token):
                return 'd_dynamic_provide'
    if token in GENERIC_F:
        return 'f_generic'
    if token in packages:
        return 'e_package_name'
    return 'plain'


def _template_pattern(tpl):
    """Regex for a dynamic provide template, or None if not dynamic.

    Dynamic spans ($(...), ${...}, backticks, $var, *) become .+
    using the same context-stack scanner as the parser, so nested
    parentheses/braces and quotes inside substitutions are consumed
    whole -- the old [^)]*/[^}]* regex truncated nested spans and
    silently failed to match (Gemini r6)."""
    # r9: quote delimiters are shell quote removal, not dynamic
    # spans -- the old scanner turned a quoted plain template
    # ('svc-x') into .+ matching anything, treated single-quoted
    # $var and escaped \* as wildcards, and missed $1 positional
    # parameters. Single-quoted text is literal; double-quoted
    # text is literal except substitutions/$var; backslash
    # escapes the next character literally.
    out = []; i = 0; dynamic = False; quote = None

    def consume_span(i):
        stack = []
        while i < len(tpl):
            nxt, used = _advance_stack(stack, tpl, i)
            i = nxt if used else i + 1
            if used and not stack:
                break
        return i

    while i < len(tpl):
        ch = tpl[i]
        if quote == 'sq':
            if ch == "'":
                quote = None
            else:
                out.append(re.escape(ch))
            i += 1; continue
        if ch == '\\' and i + 1 < len(tpl):
            out.append(re.escape(tpl[i + 1])); i += 2; continue
        if quote is None and ch in '"\'':
            quote = 'dq' if ch == '"' else 'sq'; i += 1; continue
        if quote == 'dq' and ch == '"':
            quote = None; i += 1; continue
        if tpl[i:i + 2] in ('$(', '${') or ch == '`':
            i = consume_span(i)
            out.append('[A-Za-z0-9._+-]+'); dynamic = True; continue
        if ch == '$' and i + 1 < len(tpl) and (
                tpl[i + 1].isalpha() or tpl[i + 1] == '_'):
            j = i + 1
            while j < len(tpl) and (tpl[j].isalnum() or tpl[j] == '_'):
                j += 1
            out.append('[A-Za-z0-9._+-]+'); dynamic = True; i = j; continue
        if ch == '$' and i + 1 < len(tpl) and tpl[i + 1] in '0123456789@*#?$!-':
            out.append('[A-Za-z0-9._+-]+'); dynamic = True; i += 2; continue
        if quote is None and ch == '*':
            out.append('[A-Za-z0-9._+-]+'); dynamic = True; i += 1; continue
        if quote is None and ch == '?':
            # Unquoted ? is a single-character glob (r10 D2),
            # limited to the dead-token grammar (r11): it cannot
            # match '/' or other non-token characters.
            out.append('[A-Za-z0-9._+-]'); dynamic = True; i += 1; continue
        if quote is None and ch == '[':
            # Unquoted bracket glob: [abc], [!abc], []abc],
            # and POSIX classes [[:alpha:]] (r11 D2 exact).
            pm = re.match(r'\[(!|\^)?\[:(\w+):\]\]', tpl[i:])
            if pm:
                posix = {'alpha': 'A-Za-z', 'digit': '0-9',
                         'alnum': 'A-Za-z0-9', 'upper': 'A-Z',
                         'lower': 'a-z', 'xdigit': 'A-Fa-f0-9',
                         'punct': '._+-'}
                chars = posix.get(pm.group(2))
                if chars:
                    out.append('[' + ('^/' if pm.group(1) else '')
                               + chars + ']')
                    dynamic = True; i += pm.end(); continue
                out.append(re.escape(pm.group(0)))
                i += pm.end(); continue
            j = i + 1
            if j < len(tpl) and tpl[j] in '!^':
                j += 1
            if j < len(tpl) and tpl[j] == ']':
                j += 1
            while j < len(tpl) and tpl[j] != ']':
                j += 1
            if j < len(tpl) and j > i + 1:
                inner = tpl[i + 1:j]
                neg = inner.startswith(('!', '^'))
                if neg:
                    inner = inner[1:]
                # POSIX classes [[:alpha:]] etc. (r11 D2 exact):
                # map to the dead-token grammar subset; an
                # invalid range such as [z-a] must not crash the
                # classifier -- it matches nothing in shell glob
                # terms here, so fall back to literal text.
                posix = {'alpha': 'A-Za-z', 'digit': '0-9',
                         'alnum': 'A-Za-z0-9', 'upper': 'A-Z',
                         'lower': 'a-z', 'xdigit': 'A-Fa-f0-9',
                         'punct': '._+-', 'space': ''}
                for name, chars in posix.items():
                    inner = inner.replace('[:' + name + ':]', chars)
                inner = inner.replace('\\', '\\\\')
                cand = '[' + ('^/' if neg else '') + inner + ']'
                try:
                    re.compile(cand)
                except re.error:
                    out.append(re.escape(tpl[i:j + 1]))
                    i = j + 1; continue
                out.append(cand)
                dynamic = True; i = j + 1; continue
            out.append(re.escape(ch)); i += 1; continue
        if quote is None and ch == '{':
            # Unquoted brace expansion {a,b}: alternation, not .+.
            depth = 0; j = i; parts = []; cur = ''
            while j < len(tpl):
                c = tpl[j]
                if c == '{':
                    depth += 1
                    if depth > 1:
                        cur += c
                elif c == '}':
                    depth -= 1
                    if depth == 0:
                        break
                    cur += c
                elif c == ',' and depth == 1:
                    parts.append(cur); cur = ''
                else:
                    cur += c
                j += 1
            if j < len(tpl) and parts:
                parts.append(cur)
                alts = []
                for part in parts:
                    pat = _template_pattern(part)
                    alts.append(pat if pat is not None
                                else re.escape(part))
                out.append('(?:' + '|'.join(alts) + ')')
                dynamic = True; i = j + 1; continue
            out.append(re.escape(ch)); i += 1; continue
        out.append(re.escape(ch)); i += 1
    return ''.join(out) if dynamic else None


RESOLVED_CATEGORIES = {'a_case', 'b_apkbuild_upstream', 'c_instance', 'd_dynamic_provide'}


def unit_record(path, txt, present, packages, dynamic_templates=(), resolved_b=None):
    decls, _dyn = parse_decls(txt, SOFT + ('need',))
    _nd, need_dynamic = parse_decls(txt, ('need',))
    soft = {kw: decls.get(kw, []) for kw in SOFT if decls.get(kw)}
    dead = sorted({t for kw in SOFT for t in decls.get(kw, []) if t not in present})
    cats = {t: taxonomy_category(t, present, packages, dynamic_templates, resolved_b) for t in dead}
    genuine = [t for t in dead if cats[t] not in RESOLVED_CATEGORIES]
    strict = [t for t in genuine if cats[t] != 'f_generic']
    need = decls.get('need', [])
    need_dead = sorted({t for t in need if t not in present})
    # Hard-field genuine: same taxonomy channels (a)-(d) as soft,
    # incl. nut-upsd when its evidencing package is in the snapshot
    # (resolved_b passed by the caller; nothing preset by default).
    need_genuine = [t for t in need_dead
                    if taxonomy_category(t, present, packages,
                                         dynamic_templates, resolved_b)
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
