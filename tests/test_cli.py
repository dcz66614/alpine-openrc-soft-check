import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
import soft_lib


class ParseTest(unittest.TestCase):
    def test_use(self):
        d, dyn = soft_lib.parse_decls('depend() {\n use dns logger\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns', 'logger'])
        self.assertFalse(dyn)

    def test_comment_line_ignored(self):
        d, dyn = soft_lib.parse_decls('# use foo\ndepend() {\n use bar\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['bar'])

    def test_dynamic_variable(self):
        _d, dyn = soft_lib.parse_decls('depend() {\n use $FOO\n}', soft_lib.SOFT)
        self.assertTrue(dyn)

    def test_trailing_comment_cut(self):
        d, _ = soft_lib.parse_decls('depend() {\n want cool # note\n}', soft_lib.SOFT)
        self.assertEqual(d['want'], ['cool'])

    def test_semicolon_chained(self):
        d, _ = soft_lib.parse_decls('depend() {\n before display-manager; use dns\n}', soft_lib.SOFT)
        self.assertEqual(d['before'], ['display-manager'])
        self.assertEqual(d['use'], ['dns'])

    def test_outside_depend_ignored(self):
        d, dyn = soft_lib.parse_decls(
            'use dns\ndepend() {\n after net\n}\nstart() {\n want foo\n}',
            soft_lib.SOFT)
        self.assertEqual({k: v for k, v in d.items() if v}, {'after': ['net']})
        self.assertFalse(dyn)

    def test_brace_next_line(self):
        d, _ = soft_lib.parse_decls('depend()\n{\n after modemmanager\n}', soft_lib.SOFT)
        self.assertEqual(d['after'], ['modemmanager'])

    def test_continuation_line(self):
        d, dyn = soft_lib.parse_decls(
            'depend() {\n use dns \\\n squid apache2\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns', 'squid', 'apache2'])
        self.assertFalse(dyn)

    def test_chained_and_glob_dynamic(self):
        d, _ = soft_lib.parse_decls('depend() {\n after net && before logger\n}', soft_lib.SOFT)
        self.assertEqual(d['before'], ['logger'])
        _d, dyn = soft_lib.parse_decls(
            'depend() {\n ( cd /etc/init.d && before *; )\n}', soft_lib.SOFT)
        self.assertTrue(dyn)

    def test_dotted_token(self):
        d, dyn = soft_lib.parse_decls('depend() {\n use agetty.tty1\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['agetty.tty1'])
        self.assertFalse(dyn)

    def test_quoted_static(self):
        # Shell quote removal: "dns" is the static token dns.
        d, dyn = soft_lib.parse_decls('depend() {\n use "dns"\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns'])
        self.assertFalse(dyn)
        _d, dyn = soft_lib.parse_decls('depend() {\n need "${needs}"\n}', ('need',))
        self.assertTrue(dyn)

    def test_keyword_whole_word(self):
        d, dyn = soft_lib.parse_decls(
            'depend() {\n use-foo bar\n after_x baz\n use dns\n}', soft_lib.SOFT)
        self.assertEqual({k: v for k, v in d.items() if v}, {'use': ['dns']})
        self.assertFalse(dyn)

    def test_substitution_dynamic_not_split(self):
        _d, dyn = soft_lib.parse_decls('depend() {\n use $(echo dns)\n}', soft_lib.SOFT)
        self.assertTrue(dyn)
        d, dyn = soft_lib.parse_decls(
            'depend() {\n if [ "$(get_config x)" = y ]; then use dns; fi\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns'])

    def test_comment_brace_ignored(self):
        d, _ = soft_lib.parse_decls(
            'depend() {\n use dns # } not a brace\n use logger\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns', 'logger'])

    def test_last_depend_wins(self):
        d, _ = soft_lib.parse_decls(
            'depend() {\n use a\n}\ndepend() {\n use b\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['b'])

    def test_unquoted_brace_substitution_not_split(self):
        # r4 FAIL: {/} group separators must not chop ${...}; the
        # following static token must survive (dynamic marked).
        d, dyn = soft_lib.parse_decls(
            'depend() {\n use ${a:-b c} dns\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns']); self.assertTrue(dyn)
        d, dyn = soft_lib.parse_decls(
            'depend() {\n need ${extra} broken_svc\n use dns\n}',
            ('need', 'use'))
        self.assertEqual(d['need'], ['broken_svc'])
        self.assertEqual(d['use'], ['dns']); self.assertTrue(dyn)
        txt = 'depend() {\n provide svc-${name}\n use dns\n}'
        self.assertEqual(soft_lib.dynamic_provide_templates(txt),
                         ['svc-${name}'])
        d, dyn = soft_lib.parse_decls(txt, soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns']); self.assertFalse(dyn)

    def test_nested_substitution_quotes(self):
        d, dyn = soft_lib.parse_decls(
            'depend() {\n use $(echo "a b") dns\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns']); self.assertTrue(dyn)
        d, dyn = soft_lib.parse_decls(
            'depend() {\n use ${a:-$(echo b c)} dns\n}', soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns']); self.assertTrue(dyn)
        d, dyn = soft_lib.parse_decls(
            "depend() {\n use '$(not subst)' dns\n}", soft_lib.SOFT)
        self.assertEqual(d['use'], ['dns']); self.assertTrue(dyn)

    def test_arithmetic_and_nested_parens_not_split(self):
        # r5: $((...)) and plain parens inside $(...) must not pop
        # the substitution frame early or drop following tokens.
        for txt in ('depend() {\n use $((1 + (2))) dns\n}',
                    'depend() {\n use $( (echo a); echo b ) dns\n}',
                    'depend() {\n use $(echo (foo) bar) dns\n}',
                    'depend() {\n use $((x > 1 ? 2 : 3)) dns\n}'):
            d, dyn = soft_lib.parse_decls(txt, soft_lib.SOFT)
            self.assertEqual(d['use'], ['dns'], txt)
            self.assertTrue(dyn, txt)

    def test_need_excluded_from_soft(self):
        d, _ = soft_lib.parse_decls('depend() {\n need net\n use dns\n}', soft_lib.SOFT)
        self.assertNotIn('need', {k: v for k, v in d.items() if v})


class TaxonomyTest(unittest.TestCase):
    PRESENT = {'net', 'dns', 'rpc', 'mariadb'}
    PKGS = {'opensmtpd', 'chrony'}

    def test_b_resolved(self):
        # Evidence set injected, not read from the snapshot list.
        self.assertEqual(
            soft_lib.taxonomy_category('svc-x', self.PRESENT, self.PKGS,
                                       resolved_b={'svc-x': 'evidence'}),
            'b_apkbuild_upstream')
        self.assertEqual(
            soft_lib.taxonomy_category('svc-x', self.PRESENT, self.PKGS,
                                       resolved_b={}),
            'plain')

    def test_a_case(self):
        self.assertEqual(
            soft_lib.taxonomy_category('NET', self.PRESENT, self.PKGS),
            'a_case')

    def test_c_instance(self):
        # Pure prefix rule, no token list: net present resolves net.eth0,
        # absent prefix does not resolve.
        present = self.PRESENT | {'net'}
        self.assertEqual(
            soft_lib.taxonomy_category('net.eth0', present, self.PKGS),
            'c_instance')
        self.assertEqual(
            soft_lib.taxonomy_category('nope.eth0', present, self.PKGS),
            'plain')

    def test_e_pure_package_membership(self):
        self.assertEqual(
            soft_lib.taxonomy_category('somepkg', self.PRESENT, {'somepkg'}),
            'e_package_name')
        self.assertEqual(
            soft_lib.taxonomy_category('somepkg', self.PRESENT, set()),
            'plain')

    def test_b_priority_over_e(self):
        # cloud-init shape: package name AND (b)-resolved -> (b) wins.
        self.assertEqual(
            soft_lib.taxonomy_category('cloud-init', self.PRESENT, {'cloud-init'},
                                       resolved_b={'cloud-init': 'evidence'}),
            'b_apkbuild_upstream')
        # Without applicable evidence nothing is preset: package-name
        # channel (e) is what remains.
        self.assertEqual(
            soft_lib.taxonomy_category('cloud-init', self.PRESENT, {'cloud-init'}),
            'e_package_name')

    def test_dynamic_provide_extraction(self):
        txt = 'depend() {\n provide net.$iface dns\n provide "svc-${name}"\n}'
        self.assertEqual(soft_lib.dynamic_provide_templates(txt),
                         ['net.$iface', '"svc-${name}"'])
        self.assertEqual(
            soft_lib.taxonomy_category('net.eth0', set(), set(),
                                       soft_lib.dynamic_provide_templates(txt)),
            'd_dynamic_provide')

    def test_need_logic_and_dynamic(self):
        rec = soft_lib.unit_record(
            'main/x/x.initd',
            'depend() {\n need net redis-openvas nut-upsd\n use dns\n}',
            self.PRESENT, self.PKGS,
            resolved_b=soft_lib.resolved_b_for(
                {'community/nut/APKBUILD':
                 'install -Dm755 upsd.initd "$pkgdir"/etc/init.d/nut-upsd\n'},
                {'nut-upsd', 'redis-openvas'}))
        self.assertEqual(rec['need_dead_tokens'], ['nut-upsd', 'redis-openvas'])
        # nut-upsd resolved via (b) evidence; redis-openvas genuine.
        self.assertEqual(rec['need_genuine_dead_tokens'], ['redis-openvas'])
        _d, dyn = soft_lib.parse_decls(
            'depend() {\n need net ${extra}\n use dns\n}', ('need',))
        self.assertTrue(dyn)
        _d, dyn_soft = soft_lib.parse_decls(
            'depend() {\n need net ${extra}\n use dns\n}', soft_lib.SOFT)
        self.assertFalse(dyn_soft)

    def test_resolved_b_requires_evidencing_package(self):
        # r5: recorded (b) evidence is not preset unconditionally.
        self.assertEqual(soft_lib.resolved_b_for({}, {'udev'}), {})
        only_udev = soft_lib.resolved_b_for(
            {'main/udev-init-scripts/APKBUILD': 'pkgname=udev-init-scripts\n'},
            {'udev'})
        self.assertEqual(sorted(only_udev), ['udev'])
        self.assertEqual(
            soft_lib.taxonomy_category('udev', self.PRESENT, self.PKGS),
            'plain')
        self.assertEqual(
            soft_lib.taxonomy_category('udev', self.PRESENT, self.PKGS,
                                       resolved_b=only_udev),
            'b_apkbuild_upstream')

    def test_derive_resolved_b_install_hit_parity(self):
        # r7 P1: run_main/CLI share derive_resolved_b; an install
        # hit not in the recorded list must resolve, and recorded
        # evidence still requires its evidencing package.
        units = {'main/a/a.initd': 'depend() {\n use svc-x udev\n}'}
        apkbuilds = {'main/b/APKBUILD':
                     'install -Dm755 x.initd "$pkgdir"/etc/init.d/svc-x\n'}
        resolved = soft_lib.derive_resolved_b(units, set(), apkbuilds)
        self.assertIn('svc-x', resolved)
        self.assertNotIn('udev', resolved)

    def test_e_package(self):
        self.assertEqual(
            soft_lib.taxonomy_category('chrony', self.PRESENT, self.PKGS),
            'e_package_name')

    def test_f_generic(self):
        self.assertEqual(
            soft_lib.taxonomy_category('dhcp', self.PRESENT, self.PKGS),
            'f_generic')

    def test_d_dynamic_provide(self):
        self.assertEqual(
            soft_lib.taxonomy_category('svc-eth0', self.PRESENT, self.PKGS,
                                       ['svc-$iface']),
            'd_dynamic_provide')
        self.assertEqual(
            soft_lib.taxonomy_category('mysql', self.PRESENT, self.PKGS,
                                       ['svc-$iface']),
            'plain')

    def test_plain(self):
        self.assertEqual(
            soft_lib.taxonomy_category('mysql', self.PRESENT, self.PKGS),
            'plain')

    def test_unit_genuine_strict(self):
        rec = soft_lib.unit_record(
            'main/x/x.initd', 'depend() {\n after mysql dhcp ip6tables\n}\n',
            self.PRESENT, self.PKGS,
            resolved_b=soft_lib.resolved_b_for(
                {'main/iptables/APKBUILD':
                 'install -Dm755 iptables.initd "$pkgdir"/etc/init.d/ip6tables\n'},
                {'dhcp', 'ip6tables', 'mysql'}))
        self.assertEqual(rec['dead_tokens'], ['dhcp', 'ip6tables', 'mysql'])
        self.assertEqual(rec['genuine_tokens'], ['dhcp', 'mysql'])
        self.assertEqual(rec['strict_tokens'], ['mysql'])
        self.assertTrue(rec['genuine_F'] and rec['strict_F'])


def _tar(path, files):
    with tarfile.open(path, 'w:gz') as tf:
        for name, txt in files.items():
            data = txt.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


class CliTest(unittest.TestCase):
    def test_cli_synthetic_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            aports = os.path.join(td, 'aports.tar.gz')
            openrc = os.path.join(td, 'openrc.tar.gz')
            _tar(aports, {
                'aports-master/main/a/a.initd':
                    'depend() {\n use dns mysql\n need net\n}',
                'aports-master/main/b/b.initd':
                    'depend() {\n after net\n provide dns\n}',
                'aports-master/main/a/APKBUILD': 'pkgname=a\n',
            })
            _tar(openrc, {
                'openrc-0.64.3/init.d/net.in':
                    'depend() {\n provide net\n}',
            })
            proc = subprocess.run(
                [sys.executable,
                 os.path.join(ROOT, 'src/alpine_openrc_soft_check.py'),
                 aports, openrc, '--json'],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1, proc.stderr)  # genuine-F>0
            out = json.loads(proc.stdout)
            self.assertEqual(out['eligible'], 2)
            self.assertEqual(out['census']['F'], 1)
            self.assertEqual(out['census']['genuine_F'], 1)
            self.assertEqual(out['flagged'],
                             [{'path': 'main/a/a.initd',
                               'genuine_tokens': ['mysql']}])


    def test_cli_upstream_b_only_with_evidencing_package(self):
        # r5: `use udev` is genuine-dead on a snapshot without the
        # udev-init-scripts package, resolved when it is present.
        for extra, want_genuine in (({}, 1), ({
                'aports-master/main/udev-init-scripts/APKBUILD':
                    'pkgname=udev-init-scripts\n'}, 0)):
            with tempfile.TemporaryDirectory() as td:
                aports = os.path.join(td, 'aports.tar.gz')
                openrc = os.path.join(td, 'openrc.tar.gz')
                files = {
                    'aports-master/main/a/a.initd':
                        'depend() {\n use udev\n}',
                    'aports-master/main/a/APKBUILD': 'pkgname=a\n',
                }
                files.update(extra)
                _tar(aports, files)
                _tar(openrc, {
                    'openrc-0.64.3/init.d/net.in':
                        'depend() {\n provide net\n}',
                })
                proc = subprocess.run(
                    [sys.executable,
                     os.path.join(ROOT, 'src/alpine_openrc_soft_check.py'),
                     aports, openrc, '--json'],
                    capture_output=True, text=True)
                out = json.loads(proc.stdout)
                self.assertEqual(out['census']['genuine_F'], want_genuine)
                self.assertEqual(proc.returncode, 1 if want_genuine else 0)


class ChannelDTest(unittest.TestCase):
    """Gemini r6: dynamic-provide template matching (channel d)."""
    def cat(self, tpl, tok):
        return soft_lib.taxonomy_category(tok, set(), set(), [tpl], {})
    def test_d_brace_template(self):
        self.assertEqual(self.cat('net.${iface}', 'net.eth0'), 'd_dynamic_provide')
    def test_d_nested_paren_template(self):
        self.assertEqual(self.cat('svc-$(echo (a) b)', 'svc-x'), 'd_dynamic_provide')
    def test_d_nested_brace_paren_template(self):
        self.assertEqual(self.cat('svc-${a:-$(echo b)}', 'svc-y'), 'd_dynamic_provide')
    def test_d_backtick_template(self):
        self.assertEqual(self.cat('svc-`echo x`', 'svc-z'), 'd_dynamic_provide')
    def test_d_var_and_star_templates(self):
        self.assertEqual(self.cat('svc-$name', 'svc-q'), 'd_dynamic_provide')
        self.assertEqual(self.cat('svc-*', 'svc-w'), 'd_dynamic_provide')
    def test_d_plain_template_no_match(self):
        self.assertIsNone(soft_lib._template_pattern('plain'))
        self.assertEqual(self.cat('plain', 'plain'), 'plain')
    def test_d_quoted_plain_template_no_wildcard(self):
        # r9: quote removal is not a dynamic span; 'svc-x' must
        # not become .+ matching every token.
        self.assertIsNone(soft_lib._template_pattern("'svc-x'"))
        self.assertIsNone(soft_lib._template_pattern('"svc-x"'))
        self.assertEqual(self.cat("'svc-x'", 'anything'), 'plain')
    def test_d_single_quoted_var_is_literal(self):
        self.assertIsNone(soft_lib._template_pattern("svc-'$name'"))
        self.assertEqual(self.cat('svc-"$name"', 'svc-eth0'),
                         'd_dynamic_provide')
    def test_d_escaped_star_is_literal(self):
        self.assertIsNone(soft_lib._template_pattern(r'svc-\*'))
        self.assertEqual(self.cat(r'svc-\*', 'svc-eth0'), 'plain')
    def test_d_positional_parameter_template(self):
        self.assertEqual(self.cat('svc-$1', 'svc-eth0'),
                         'd_dynamic_provide')
    def test_derive_resolved_b_ignores_comments(self):
        # r9: a commented-out install path is not evidence.
        units = {'main/a/a.initd': 'depend() {\n use svc-x\n}'}
        apkbuilds = {'main/b/APKBUILD':
                     '# etc/init.d/svc-x was removed\npkgname=b\n'}
        self.assertNotIn('svc-x',
                         soft_lib.derive_resolved_b(units, set(), apkbuilds))
    def test_d_quoted_literal_extraction_not_dynamic(self):
        # r10 D2: outer-quote stripping turned literal quoted
        # provide tokens into dynamic templates.
        txt = ("depend() {\n provide 'svc-$name' \"svc-*\" "
               "'svc-$(echo x)' svc-${y}\n}")
        self.assertEqual(soft_lib.dynamic_provide_templates(txt),
                         ['svc-${y}'])
    def test_d_question_glob_template(self):
        self.assertEqual(self.cat('svc-?', 'svc-x'), 'd_dynamic_provide')
        self.assertEqual(self.cat('svc-?', 'svc-xy'), 'plain')
        self.assertIsNone(soft_lib._template_pattern('"svc-?"'))
    def test_d_bracket_glob_template(self):
        self.assertEqual(self.cat('svc-[ab]', 'svc-a'), 'd_dynamic_provide')
        self.assertEqual(self.cat('svc-[!a]', 'svc-b'), 'd_dynamic_provide')
        self.assertEqual(self.cat('svc-[ab]', 'svc-c'), 'plain')
    def test_d_brace_expansion_template(self):
        self.assertEqual(self.cat('svc-{a,b}', 'svc-b'), 'd_dynamic_provide')
        self.assertEqual(self.cat('svc-{a,b}', 'svc-c'), 'plain')
    def test_derive_resolved_b_ignores_rm_and_mention(self):
        # r10 D6: removal/mention is not install evidence;
        # $pkgnamefoo is a different variable than $pkgname.
        units = {'main/a/a.initd':
                 'depend() {\n use svc-x svc-y bfoo b-x\n}'}
        apkbuilds = {'main/b/APKBUILD':
                     'rm "$pkgdir"/etc/init.d/svc-x\n'
                     'echo etc/init.d/svc-y\n'
                     'install -Dm755 x "$pkgdir"/etc/init.d/$pkgnamefoo\n'
                     'install -Dm755 x "$pkgdir"/etc/init.d/${pkgname}-x\n'}
        resolved = soft_lib.derive_resolved_b(units, set(), apkbuilds)
        self.assertNotIn('svc-x', resolved)
        self.assertNotIn('svc-y', resolved)
        self.assertNotIn('bfoo', resolved)
        self.assertIn('b-x', resolved)
    def test_d_exact_dead_grammar(self):
        # r11 D2 exact / dead限定: dynamic spans match only the
        # frozen dead-token grammar, never '/' etc., and (d)
        # never resolves a non-grammar token.
        self.assertEqual(self.cat('svc-*', 'svc-a/b'), 'plain')
        self.assertEqual(self.cat('*', 'a/b'), 'plain')
        self.assertEqual(self.cat('svc-?', 'svc-/'), 'plain')
        self.assertEqual(self.cat('svc-$name', 'svc-x.y+z'),
                         'd_dynamic_provide')
        self.assertEqual(self.cat('svc-${n}', 'svc-'), 'plain')
    def test_d_bracket_posix_and_invalid_range(self):
        # r11 D2: POSIX classes modelled; [z-a] must not crash.
        self.assertEqual(self.cat('svc-[[:alpha:]]', 'svc-a'),
                         'd_dynamic_provide')
        self.assertEqual(self.cat('svc-[[:digit:]]', 'svc-a'), 'plain')
        self.assertEqual(self.cat('svc-[z-a]', 'svc-a'), 'plain')
        self.assertEqual(self.cat('svc-[!a]', 'svc-/'), 'plain')
        self.assertEqual(self.cat('svc-[]a]', 'svc-]'), 'plain')
    def test_derive_ip6tables_negative_exact_dest(self):
        # r11 ip6tables负例: exact destination basename only.
        units = {'main/a/a.initd': 'depend() {\n use ip6tables\n}'}
        for apk in ('install -Dm755 x "$pkgdir"/etc/init.d/ip6tables-save\n',
                    'install -Dm755 x "$pkgdir"/etc/init.d/ip6tables.initd\n',
                    'install -Dm755 "$srcdir"/etc/init.d/ip6tables "$pkgdir"/usr/bin/foo\n',
                    'rm "$pkgdir"/etc/init.d/ip6tables\n'):
            self.assertNotIn('ip6tables', soft_lib.derive_resolved_b(
                units, set(), {'main/b/APKBUILD': apk}), apk)
        exact = ('install -D -m755 "$srcdir"/iptables.initd '
                 '"$pkgdir"/etc/init.d/ip6tables\n')
        self.assertIn('ip6tables', soft_lib.derive_resolved_b(
            units, set(), {'main/b/APKBUILD': exact}))
    def test_derive_destination_only_and_directory(self):
        # r11 D6 boundaries 1-2: source/mv-away/ln-target do not
        # resolve; directory dest needs exact source basename.
        units = {'main/a/a.initd': 'depend() {\n use svc-x\n}'}
        def der(apk):
            return soft_lib.derive_resolved_b(
                units, set(), {'main/b/APKBUILD': apk})
        self.assertNotIn('svc-x', der(
            'cp "$srcdir"/etc/init.d/svc-x "$pkgdir"/usr/share/doc/\n'))
        self.assertNotIn('svc-x', der(
            'mv "$pkgdir"/etc/init.d/svc-x "$pkgdir"/etc/init.d/svc-y\n'))
        self.assertNotIn('svc-x', der(
            'ln -s /etc/init.d/svc-x "$pkgdir"/etc/runlevels/default/foo\n'))
        self.assertIn('svc-x', der(
            'mv x "$pkgdir"/etc/init.d/svc-x\n'))
        self.assertIn('svc-x', der(
            'install -Dm755 svc-x "$pkgdir"/etc/init.d/\n'))
        self.assertNotIn('svc-x', der(
            'install -Dm755 svc-x.initd "$pkgdir"/etc/init.d/\n'))
        self.assertIn('svc-x', der(
            'install -Dm755 -t "$pkgdir"/etc/init.d svc-x\n'))
        self.assertIn('svc-x', der(
            'install -Dt "$pkgdir"/etc/init.d svc-x\n'))
        self.assertNotIn('svc-x', der(
            'install -dm755 "$pkgdir"/etc/init.d/svc-x\n'))
    def test_derive_command_position_and_heredoc(self):
        # r11 D6 boundaries 3-4: then/subshell/pipe/command count,
        # heredoc body does not; $pkgname only in destination.
        units = {'main/a/a.initd': 'depend() {\n use svc-x b-x\n}'}
        def der(apk):
            return soft_lib.derive_resolved_b(
                units, set(), {'main/b/APKBUILD': apk})
        for apk in ('if true; then install -Dm755 x "$pkgdir"/etc/init.d/svc-x; fi\n',
                    '(install -Dm755 x "$pkgdir"/etc/init.d/svc-x)\n',
                    'echo hi | install -Dm755 x "$pkgdir"/etc/init.d/svc-x\n',
                    'command install -Dm755 x "$pkgdir"/etc/init.d/svc-x\n',
                    'env -i FOO=1 install -Dm755 x "$pkgdir"/etc/init.d/svc-x\n',
                    'sudo -E install -Dm755 x "$pkgdir"/etc/init.d/svc-x\n'):
            self.assertIn('svc-x', der(apk), apk)
        self.assertNotIn('svc-x', der(
            'cat > foo <<EOF\ninstall x etc/init.d/svc-x\nEOF\n'))
        self.assertIn('b-x', der(
            'install -Dm755 x "$pkgdir"/etc/init.d/${pkgname}-x\n'))
        self.assertNotIn('b-x', der(
            'install -Dm755 "$srcdir"/etc/init.d/${pkgname}-x "$pkgdir"/usr/bin/foo\n'))
    def test_r13_iptables_path_alone_does_not_resolve(self):
        # r13: main/iptables/APKBUILD present but without the
        # ip6tables install line resolves nothing (the negative
        # r12 said was missed; not just main/b/APKBUILD).
        units = {'main/a/a.initd': 'depend() {\n use ip6tables\n}'}
        bare = {'main/iptables/APKBUILD': 'pkgname=iptables\n'}
        self.assertNotIn('ip6tables',
                         soft_lib.derive_resolved_b(units, set(), bare))
        self.assertEqual(soft_lib.resolved_b_for(bare, {'ip6tables'}), {})
        wrong = {'main/iptables/APKBUILD':
                 'install -Dm755 x "$pkgdir"/etc/init.d/ip6tables-save\n'}
        self.assertNotIn('ip6tables',
                         soft_lib.derive_resolved_b(units, set(), wrong))
        exact = {'main/iptables/APKBUILD':
                 'install -Dm755 x "$pkgdir"/etc/init.d/ip6tables\n'}
        self.assertIn('ip6tables',
                      soft_lib.derive_resolved_b(units, set(), exact))

    def test_r13_resolved_b_limited_to_dead_set(self):
        # r13: recorded evidence presets nothing for tokens that
        # are not dead in this snapshot.
        apk = {'main/iptables/APKBUILD':
               'install -Dm755 x "$pkgdir"/etc/init.d/ip6tables\n',
               'main/udev-init-scripts/APKBUILD': 'pkgname=udev-init-scripts\n'}
        self.assertEqual(soft_lib.resolved_b_for(apk, set()), {})
        self.assertEqual(sorted(soft_lib.resolved_b_for(apk, {'udev'})),
                         ['udev'])
        self.assertEqual(sorted(soft_lib.resolved_b_for(
            apk, {'ip6tables', 'udev'})), ['ip6tables', 'udev'])

    def test_r13_install_renames_need_exact_evidence(self):
        # r13: all four install-rename tokens need their own
        # destination-exact line in the evidencing APKBUILD.
        for tok, path in soft_lib.RESOLVED_B_EVIDENCE_PKG.items():
            if tok not in soft_lib.RESOLVED_B_INSTALL:
                continue
            bare = {path: 'pkgname=x\n'}
            self.assertEqual(soft_lib.resolved_b_for(bare, {tok}), {}, tok)
            exact = {path: f'install -Dm755 y "$pkgdir"/etc/init.d/{tok}\n'}
            self.assertIn(tok, soft_lib.resolved_b_for(exact, {tok}), tok)

    def test_r13_d6_shell_parser_boundaries(self):
        # r13 D6: case-arm, brace group, if/time prefixes and
        # trailing redirections are command position / not
        # operands; heredoc and echo mentions still do not count.
        units = {'main/a/a.initd': 'depend() {\n use svc-x\n}'}
        def der(apk):
            return soft_lib.derive_resolved_b(
                units, set(), {'main/b/APKBUILD': apk})
        for apk in (
                'case x in y) install -Dm755 x "$pkgdir"/etc/init.d/svc-x;; esac\n',
                '{ install -Dm755 x "$pkgdir"/etc/init.d/svc-x; }\n',
                'if install -Dm755 x "$pkgdir"/etc/init.d/svc-x; then echo ok; fi\n',
                'time install -Dm755 x "$pkgdir"/etc/init.d/svc-x\n',
                'install -Dm755 x "$pkgdir"/etc/init.d/svc-x >/dev/null 2>&1\n',
                'install -Dm755 x "$pkgdir"/etc/init.d/svc-x > log.txt\n'):
            self.assertIn('svc-x', der(apk), apk)
        self.assertNotIn('svc-x', der('echo install etc/init.d/svc-x\n'))

    def test_r13_docs_counts_and_wording(self):
        # r14: RESULTS/BRIEF/paper state 73/73 + 123/123 and the
        # '-- all ten are here' wording is gone.
        for name in ('RESULTS.md', 'BRIEF.md', 'paper.tex'):
            txt = open(os.path.join(ROOT, name)).read()
            self.assertIn('73/73', txt, name)
            self.assertIn('123/123', txt, name)
            self.assertNotIn('-- all ten are here', txt, name)

    def _der(self, apk, tok='svc-x'):
        units = {'main/a/a.initd': 'depend() {\n use %s\n}' % tok}
        return soft_lib.derive_resolved_b(
            units, set(), {'main/b/APKBUILD': apk})

    def test_r14_b2_destination_exact(self):
        # B2: quote-concatenation / $suffix / xetc do not resolve;
        # subshell directory destination does.
        for apk in ('install x "$pkgdir"/etc/init.d/ip6tables"-save"\n',
                    'install x "$pkgdir"/etc/init.d/ip6tables$suffix\n',
                    'install x "$pkgdir"/xetc/init.d/ip6tables\n'):
            self.assertNotIn('ip6tables', self._der(apk, 'ip6tables'), apk)
        self.assertIn('svc-x', self._der(
            '(cd "$pkgdir"; install -Dm755 svc-x etc/init.d/)\n'))

    def test_r14_b3_segments_wrappers_redirects(self):
        # B3: quote-aware splitting, wrapper arguments,
        # redirections after --, multi-char redirections, -tDIR.
        for apk in ('install x "a;b" "$pkgdir"/etc/init.d/svc-x\n',
                    'sudo -u root install x "$pkgdir"/etc/init.d/svc-x\n',
                    'doas -u root install x "$pkgdir"/etc/init.d/svc-x\n',
                    'env -u FOO install x "$pkgdir"/etc/init.d/svc-x\n',
                    'install -- x "$pkgdir"/etc/init.d/svc-x >/dev/null\n',
                    'install x "$pkgdir"/etc/init.d/svc-x 2>&1\n',
                    'install x "$pkgdir"/etc/init.d/svc-x &>log\n',
                    'install -t"$pkgdir"/etc/init.d svc-x\n',
                    'install -tetc/init.d svc-x\n'):
            self.assertIn('svc-x', self._der(apk), apk)
        self.assertNotIn('svc-x', self._der(
            'install -dm755 "$pkgdir"/etc/init.d/svc-x\n'))

    def test_r14_b4_heredoc_delimiters(self):
        # B4: << in quotes/comments opens nothing; escaped and
        # hyphenated delimiters strip their bodies only.
        self.assertIn('svc-x', self._der(
            'echo "<<EOF" # <<EOF\ninstall x etc/init.d/svc-x\n'))
        self.assertNotIn('svc-x', self._der(
            'cat <<\\EOF\ninstall x etc/init.d/svc-x\nEOF\n'))
        self.assertNotIn('svc-x', self._der(
            'cat <<EOF-1\ninstall x etc/init.d/svc-x\nEOF-1\n'))
        self.assertIn('svc-x', self._der(
            'cat <<EOF-1\nbody\nEOF-1\ninstall x etc/init.d/svc-x\n'))

    def test_r14_b5_template_brackets(self):
        # B5: mixed POSIX classes and [!]] bracket forms.
        self.assertEqual(self.cat('svc-[[:alpha:]0-9]', 'svc-1'),
                         'd_dynamic_provide')
        self.assertEqual(self.cat('svc-[a[:digit:]]', 'svc-1'),
                         'd_dynamic_provide')
        self.assertEqual(self.cat('svc-[!]]', 'svc-x'),
                         'd_dynamic_provide')
        pat = soft_lib._template_pattern('svc-[!]]')
        self.assertIsNone(re.fullmatch(pat, 'svc-]'))

    def test_r14_genuine_headline_unchanged_docs(self):
        for name in ('RESULTS.md', 'BRIEF.md', 'paper.tex'):
            txt = open(os.path.join(ROOT, name)).read()
            self.assertIn('73/704', txt, name)

    def test_r15_n1_shared_scan_sync(self):
        # N1: one shared destination-exact scan; source/mention
        # do not hit, destination and $pkgname do.
        apk={'main/b/APKBUILD':'install etc/init.d/svc-x elsewhere\n'
             'echo etc/init.d/svc-y\n'
             'install x etc/init.d/${pkgname}-z\n'}
        hits,pkg,targets=soft_lib.install_target_scan(apk,{'svc-x','svc-y','b-z'})
        self.assertEqual(hits,{})
        self.assertEqual(pkg,{'b-z':['main/b/APKBUILD']})
        self.assertEqual(targets,1)

    def test_r15_n2_install_m755_d(self):
        for apk in ('install -m755 -d "$pkgdir"/etc/init.d/svc-x\n',
                    'install -m 755 -d "$pkgdir"/etc/init.d/svc-x\n',
                    'install --mode=755 -d "$pkgdir"/etc/init.d/svc-x\n',
                    'install --mode 755 --directory "$pkgdir"/etc/init.d/svc-x\n'):
            self.assertNotIn('svc-x',self._der(apk),apk)
        self.assertIn('svc-x',self._der(
            'install -m 755 x "$pkgdir"/etc/init.d/svc-x\n'))

    def test_r15_n3_split_redirections(self):
        for apk in ('install x "$pkgdir"/etc/init.d/svc-x >| log\n',
                    'install x "$pkgdir"/etc/init.d/svc-x >|log\n',
                    'install x "$pkgdir"/etc/init.d/svc-x <&0\n',
                    'install x "$pkgdir"/etc/init.d/svc-x <&-\n'):
            self.assertIn('svc-x',self._der(apk),apk)

    def test_r15_n4_bogus_posix(self):
        self.assertIsNone(soft_lib._template_pattern('svc-[[:bogus:]]'))
        self.assertEqual(self.cat('svc-[[:alpha:]]','svc-x'),
                         'd_dynamic_provide')
        self.assertEqual(self.cat('svc-[[:word:]]','svc-1'),
                         'd_dynamic_provide')

    def test_r15_n5_docs_counts(self):
        for name in ('RESULTS.md','BRIEF.md','paper.tex'):
            txt=open(os.path.join(ROOT,name)).read()
            self.assertIn('73/73',txt,name)
            self.assertIn('123/123',txt,name)
        self.assertIn('391 $pkgname',
                      open(os.path.join(ROOT,'TAXONOMY_AUDIT.md')).read())


    def test_load_generic_tarball_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            aports=os.path.join(td,'a.tar.gz'); openrc=os.path.join(td,'o.tar.gz')
            _tar(aports, {'aports-abc123/main/a/a.initd':'depend() {\n use dns\n}',
                          'aports-abc123/main/a/APKBUILD':'pkgname=a\n'})
            _tar(openrc, {'openrc-0.64.3/init.d/net.in':'depend() {\n provide net\n}'})
            units,present,_u,apkbuilds,packages=soft_lib.load(aports,openrc)
            self.assertIn('main/a/a.initd', units)
            self.assertIn('main/a/APKBUILD', apkbuilds)


@unittest.skipUnless(os.path.exists(os.path.join(ROOT, 'raw/aports-master.tar.gz')),
                     'frozen snapshot not present (review pack)')
class SnapshotTest(unittest.TestCase):
    def test_census_headline(self):
        units, present, _u, apkbuilds, packages = soft_lib.load(
            os.path.join(ROOT, 'raw/aports-master.tar.gz'),
            os.path.join(ROOT, 'raw/openrc-0.64.3.tar.gz'))
        eligible = soft_lib.eligible_order(units)
        resolved_b = soft_lib.derive_resolved_b(units, present, apkbuilds)
        recs = [soft_lib.unit_record(p, units[p], present, packages, (),
                                     resolved_b)
                for p in eligible]
        stats = soft_lib.slice_stats(recs)
        self.assertEqual((stats['n'], stats['F'], stats['genuine_F'],
                          stats['strict_F']), (704, 83, 73, 71))


if __name__ == '__main__':
    unittest.main()
