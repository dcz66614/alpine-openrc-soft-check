# P194 Taxonomy Audit — census (2026-12-28)

Census F 83/704 units, 126 dead-token instances, 55 distinct tokens.
Every distinct dead token audited against frozen channels (a)-(f),
priority (a) > (b) > (c) > (d) > (f) > plain; (e) reported alongside
and still genuine. Partition of 126 instances: (b) 19, (c) 1,
(e) 9, (f) 4, plain 93. Genuine-F 73/704, genuine-strict-F 71/704.
(a) resolves nothing: zero case-insensitive matches against the
1,069-name present set (re-derived in run_main.py). (d) resolves
nothing: zero dynamic provide templates in depend() across aports
initd files and OpenRC upstream init.d/*.in files (template
matching implemented in soft_lib.py, extraction tested). (b)
APKBUILD install-target hits re-derived from all 12,870 APKBUILDs
over all 57 full-frame dead tokens (soft + need), including
$pkgname/${pkgname} expansion (400 $pkgname install-target
occurrences, recorded in summary.json
taxonomy_audit.pkgname_install_targets_scanned; an earlier draft
said 363, which no recorded count supported -- corrected r4);
expansion hits on dead tokens: none): ip6tables, spamd, libvirtd,
nut-upsd (need-only token). RESOLVED_B therefore holds 10 distinct
tokens (4 install-target + 6 upstream); 9 appear in the soft
census partition above. (e) is reported only when no earlier
channel resolves: cloud-init is a package name and (b)-resolved,
counted (b) (taxonomy.json package_dir_exists/also_e_package_name). Remaining (b) calls
are upstream-installed scripts: avahi-daemon (main/avahi
`--with-distro=gentoo`, `avahi-openrc` subpackage, upstream patch
names the avahi-daemon service), cloud-init and cloud-init-local
(community/cloud-init meson `-Dinit_system=sysvinit_openrc`, which
installs the Gentoo/OpenRC scripts of those names to /etc/init.d,
`cloud-init-openrc` subpackage), zfs-import and zfs-mount (main/zfs
upstream install, `zfs-openrc` subpackage; Alpine wiki ZFS page,
read 2026-12-28, instructs `rc-update add zfs-import` /
`zfs-mount`), udev (pilot audit: udev-init-scripts upstream
`make install` ships init.d/udev). These six upstream tokens (avahi-daemon, cloud-init,
cloud-init-local, zfs-import, zfs-mount, udev) are the audit's main
judgement surface; reversing all six would raise genuine-F from
73/704 to at most 78/704 (units whose only dead tokens are
upstream-(b): ipp-usb, incus-agent, incus-feature-agent,
cloud-init-hotplugd, zrepl — pcscd stays genuine via openct, so
udev alone does not move soft genuine-F; reversing udev would
raise full-frame genuine dead-need from 2/714 to 6/714, and
reversing all six upstream calls to 7/714).
(c) rpc.rquotad: prefix `rpc` present via rpcbind `provide rpc`;
semantically a virtual, not an instance family — frozen-rule
resolution with caveat; counting it genuine would give 107 genuine
token instances / 46 distinct (summary.json rpc_rquotad_sensitivity),
unit genuine-F unchanged; its unit (nfs) is genuine via quota/ypbind
regardless. (f) generic is only dhcp/X/lo; specific
other-distribution names (checkfs, mysql, quota, coldplug, ...)
stay genuine-strict, per the pilot audit.

| Token | Instances | Category | Evidence |
|---|---:|---|---|
| `mysql` | 10 | plain | No mysql package/service; Alpine ships mariadb, no provide mysql |
| `checkfs` | 9 | plain | Gentoo name; Alpine base service is fsck, often listed beside it |
| `ypbind` | 9 | plain | No NIS client package/service in snapshot |
| `coldplug` | 7 | plain | Gentoo sysinit service; no Alpine equivalent name |
| `quota` | 5 | plain | quota-tools ships no init script; Gentoo quota service absent |
| `hotplug` | 4 | plain | Gentoo sysinit service; absent |
| `ip6tables` | 4 | b_apkbuild_upstream | (b) main/iptables installs etc/init.d/ip6tables |
| `lm_sensors` | 4 | plain | Gentoo name; Alpine services are sensord/fancontrol |
| `avahi-daemon` | 3 | b_apkbuild_upstream | (b) avahi --with-distro=gentoo upstream install, avahi-openrc subpackage |
| `cloud-init` | 3 | b_apkbuild_upstream | (b) meson sysvinit_openrc upstream install, cloud-init-openrc |
| `dev-settle` | 3 | plain | Gentoo udev settle service; absent |
| `device-mapper` | 3 | e_package_name | (e) package exists; only service is dmeventd |
| `xend` | 3 | plain | Xen daemon removed; xendomains/xenstored remain |
| `apache` | 2 | plain | Alpine service is apache2 |
| `bfilter` | 2 | plain | Dead proxy name in e2guardian/dansguardian continuation line |
| `chrony` | 2 | e_package_name | (e) package exists; service is chronyd |
| `cloud-init-local` | 2 | b_apkbuild_upstream | (b) meson sysvinit_openrc upstream install |
| `dhcp` | 2 | f_generic | (f) generic role; Alpine has dhcpcd/udhcpd, no dhcp provide |
| `hald` | 2 | plain | HAL removed long ago |
| `isapnp` | 2 | plain | Gentoo ISA PnP service; absent |
| `junkbuster` | 2 | plain | Dead proxy name, same continuation lines |
| `libvirtd` | 2 | b_apkbuild_upstream | (b) libvirt APKBUILD installs etc/init.d/libvirtd |
| `mman` | 2 | plain | Dead proxy name, same continuation lines |
| `oops` | 2 | plain | Dead proxy name, same continuation lines |
| `opensmtpd` | 2 | e_package_name | (e) package exists; service installed as smtpd (provide mta) |
| `polipo` | 2 | plain | Dead proxy name, same continuation lines |
| `qrtr-ns` | 2 | plain | No qrtr-ns service/package in snapshot |
| `spamd` | 2 | b_apkbuild_upstream | (b) spamassassin installs etc/init.d/spamd |
| `udev-settle` | 2 | plain | systemd/Gentoo name; absent (Alpine udev via udev-init-scripts) |
| `wwwoffled` | 2 | plain | Dead proxy name, same continuation lines |
| `adjtimex` | 1 | e_package_name | (e) package exists, ships no init script |
| `alsasound` | 1 | plain | Gentoo name; Alpine service is alsa |
| `avahi` | 1 | e_package_name | (e) package exists; service is avahi-daemon (b-resolved) |
| `bird-lg-proxy` | 1 | plain | Service is bird-lgproxy-go |
| `capi` | 1 | plain | ISDN CAPI service absent |
| `cgconfig` | 1 | plain | cgroup config service absent |
| `consul` | 1 | plain | No consul package/service in snapshot |
| `esound` | 1 | plain | EsounD removed |
| `famd` | 1 | plain | File alteration monitor absent |
| `heartbeat` | 1 | plain | Linux-HA heartbeat absent |
| `lo` | 1 | f_generic | (f) loopback interface name, not a service |
| `ntpdportmap` | 1 | plain | Concatenated typo (ntpd+portmap) in libvirt after line |
| `openct` | 1 | plain | Smartcard middleware removed |
| `openrdate` | 1 | plain | Service is rdate |
| `postfix_greylist` | 1 | plain | No such service; postfix exists |
| `postgres` | 1 | plain | Alpine service is postgresql |
| `provide` | 1 | plain | Syntax slip: "before provide mta" in stalwart-mail |
| `rpc.rquotad` | 1 | c_instance | (c) prefix rpc present via rpcbind provide rpc; caveat in audit |
| `udev` | 1 | b_apkbuild_upstream | (b) udev-init-scripts upstream install ships init.d/udev |
| `vault` | 1 | plain | No vault package/service in snapshot |
| `X` | 1 | f_generic | (f) generic display role name |
| `xinetd` | 1 | plain | Absent; inetd exists |
| `zaptel` | 1 | plain | Asterisk hardware driver service absent |
| `zfs-import` | 1 | b_apkbuild_upstream | (b) zfs upstream install, zfs-openrc; Alpine wiki rc-update add |
| `zfs-mount` | 1 | b_apkbuild_upstream | (b) zfs upstream install, zfs-openrc; Alpine wiki rc-update add |

## Full-frame hard `need` dead-token audit (static-need, 714 declarants)

Every dead `need` token in the full frame, same (a)-(d) channels
(machine record: summary.json
need_context_full_frame.dead_need_token_audit). Genuine dead-need
units 2/714 (redis-openvas, udev-settle); the rest resolve via (b).

| Token | Instances | Category | Units |
|---|---:|---|---|
| `udev` | 4 | b_apkbuild_upstream | community/barkery/barkery-weston.initd, community/nut/upsd.initd, community/sensorfw/sensorfw.initd, testing/repowerd/repowerd.initd |
| `avahi-daemon` | 1 | b_apkbuild_upstream | community/shairport-sync/shairport-sync.initd |
| `nut-upsd` | 1 | b_apkbuild_upstream | community/nut/upsmon.initd |
| `redis-openvas` | 1 | plain | community/ospd-openvas/ospd-openvas.initd |
| `udev-settle` | 1 | plain | testing/fenrir/fenrir.initd |
