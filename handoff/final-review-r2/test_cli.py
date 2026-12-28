import os
import sys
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

    def test_quoted_dynamic(self):
        _d, dyn = soft_lib.parse_decls('depend() {\n use "dns"\n}', soft_lib.SOFT)
        self.assertTrue(dyn)

    def test_need_excluded_from_soft(self):
        d, _ = soft_lib.parse_decls('depend() {\n need net\n use dns\n}', soft_lib.SOFT)
        self.assertNotIn('need', {k: v for k, v in d.items() if v})


class TaxonomyTest(unittest.TestCase):
    PRESENT = {'net', 'dns', 'rpc', 'mariadb'}
    PKGS = {'opensmtpd', 'chrony'}

    def test_b_resolved(self):
        self.assertEqual(
            soft_lib.taxonomy_category('ip6tables', self.PRESENT, self.PKGS),
            'b_apkbuild_upstream')

    def test_c_instance(self):
        self.assertEqual(
            soft_lib.taxonomy_category('rpc.rquotad', self.PRESENT, self.PKGS),
            'c_instance')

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
            self.PRESENT, self.PKGS)
        self.assertEqual(rec['dead_tokens'], ['dhcp', 'ip6tables', 'mysql'])
        self.assertEqual(rec['genuine_tokens'], ['dhcp', 'mysql'])
        self.assertEqual(rec['strict_tokens'], ['mysql'])
        self.assertTrue(rec['genuine_F'] and rec['strict_F'])


class SnapshotTest(unittest.TestCase):
    def test_census_headline(self):
        units, present, _u, _a, packages = soft_lib.load(
            os.path.join(ROOT, 'raw/aports-master.tar.gz'),
            os.path.join(ROOT, 'raw/openrc-0.64.3.tar.gz'))
        eligible = soft_lib.eligible_order(units)
        recs = [soft_lib.unit_record(p, units[p], present, packages)
                for p in eligible]
        stats = soft_lib.slice_stats(recs)
        self.assertEqual((stats['n'], stats['F'], stats['genuine_F'],
                          stats['strict_F']), (704, 83, 73, 71))


if __name__ == '__main__':
    unittest.main()
