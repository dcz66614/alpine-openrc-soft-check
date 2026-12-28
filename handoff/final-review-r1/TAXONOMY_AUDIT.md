# P194 Taxonomy Audit — census (2026-12-28)

Census F 81/703 units, 114 dead-token instances, 49 distinct tokens.
Every distinct dead token audited against frozen channels (a)-(f),
priority (a) > (b) > (c) > (d) > (f) > plain; (e) reported alongside
and still genuine. Partition of 114 instances: (b) 19, (c) 1,
(e) 9, (f) 4, plain 81. Genuine-F 71/703, genuine-strict-F 69/703.
(a) resolves nothing: zero case-insensitive matches against the
1,069-name present set (re-derived in run_main.py). (d) resolves
nothing: zero `provide` lines containing `$` or backticks in the
snapshot. (b) APKBUILD install-target hits re-derived from all
12,870 APKBUILDs: ip6tables, spamd, libvirtd. Remaining (b) calls
are upstream-installed scripts: avahi-daemon (main/avahi
`--with-distro=gentoo`, `avahi-openrc` subpackage, upstream patch
names the avahi-daemon service), cloud-init and cloud-init-local
(community/cloud-init meson `-Dinit_system=sysvinit_openrc`, which
installs the Gentoo/OpenRC scripts of those names to /etc/init.d,
`cloud-init-openrc` subpackage), zfs-import and zfs-mount (main/zfs
upstream install, `zfs-openrc` subpackage; Alpine wiki ZFS page,
read 2026-12-28, instructs `rc-update add zfs-import` /
`zfs-mount`), udev (pilot audit: udev-init-scripts upstream
`make install` ships init.d/udev). These five upstream calls are
the audit's main judgement surface; reversing all of them would
raise genuine-F from 71/703 to at most 76/703 (units whose only
dead tokens are upstream-(b): ipp-usb, incus-agent,
incus-feature-agent, cloud-init-hotplugd, zrepl — pcscd and the
openldap units stay genuine via other tokens).
(c) rpc.rquotad: prefix `rpc` present via rpcbind `provide rpc`;
semantically a virtual, not an instance family — frozen-rule
resolution with caveat; its unit (nfs) is genuine via quota/ypbind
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
| `chrony` | 2 | e_package_name | (e) package exists; service is chronyd |
| `cloud-init-local` | 2 | b_apkbuild_upstream | (b) meson sysvinit_openrc upstream install |
| `dhcp` | 2 | f_generic | (f) generic role; Alpine has dhcpcd/udhcpd, no dhcp provide |
| `hald` | 2 | plain | HAL removed long ago |
| `isapnp` | 2 | plain | Gentoo ISA PnP service; absent |
| `libvirtd` | 2 | b_apkbuild_upstream | (b) libvirt APKBUILD installs etc/init.d/libvirtd |
| `opensmtpd` | 2 | e_package_name | (e) package exists; service installed as smtpd (provide mta) |
| `qrtr-ns` | 2 | plain | No qrtr-ns service/package in snapshot |
| `spamd` | 2 | b_apkbuild_upstream | (b) spamassassin installs etc/init.d/spamd |
| `udev-settle` | 2 | plain | systemd/Gentoo name; absent (Alpine udev via udev-init-scripts) |
| `X` | 1 | f_generic | (f) generic display role name |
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
| `xinetd` | 1 | plain | Absent; inetd exists |
| `zaptel` | 1 | plain | Asterisk hardware driver service absent |
| `zfs-import` | 1 | b_apkbuild_upstream | (b) zfs upstream install, zfs-openrc; Alpine wiki rc-update add |
| `zfs-mount` | 1 | b_apkbuild_upstream | (b) zfs upstream install, zfs-openrc; Alpine wiki rc-update add |