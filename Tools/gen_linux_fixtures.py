#!/usr/bin/env python3
"""
Génère les instantanés de test Linux (Linux/tests/fixtures) au format exact du collecteur :
  - rhel9-web01 : RHEL 9.4 collecté en root, SELinux enforcing, quelques écarts SSH et PAM ;
  - deb12-db01  : Debian 12 collecté sans root (profil Standard) : données sensibles non lues ;
  - gw-edge01   : Ubuntu 24.04, passerelle (routage légitime), dérogations de test.
Les tests (tests/run-tests.sh) évaluent ces instantanés hors ligne, sans les hôtes réels.

Usage : python3 gen_linux_fixtures.py <dossier de sortie>
"""
import hashlib
import os
import sys

SYSCTL_GOOD = {
    'kernel.randomize_va_space': '2', 'kernel.kptr_restrict': '2', 'kernel.dmesg_restrict': '1', 'kernel.yama.ptrace_scope': '1',
    'kernel.unprivileged_bpf_disabled': '2', 'kernel.perf_event_paranoid': '2', 'kernel.sysrq': '0', 'fs.protected_symlinks': '1',
    'fs.protected_hardlinks': '1', 'fs.protected_fifos': '2', 'fs.protected_regular': '2', 'fs.suid_dumpable': '0',
    'net.ipv4.ip_forward': '0', 'net.ipv6.conf.all.forwarding': '0', 'net.ipv4.conf.all.accept_redirects': '0',
    'net.ipv4.conf.default.accept_redirects': '0', 'net.ipv6.conf.all.accept_redirects': '0', 'net.ipv4.conf.all.send_redirects': '0',
    'net.ipv4.conf.default.send_redirects': '0', 'net.ipv4.conf.all.accept_source_route': '0', 'net.ipv4.conf.default.accept_source_route': '0',
    'net.ipv6.conf.all.accept_source_route': '0', 'net.ipv4.conf.all.rp_filter': '1', 'net.ipv4.tcp_syncookies': '1',
    'net.ipv4.conf.all.log_martians': '1', 'net.ipv4.conf.default.log_martians': '1', 'net.ipv4.icmp_echo_ignore_broadcasts': '1',
    'net.ipv6.conf.all.accept_ra': '0', 'net.ipv6.conf.default.accept_ra': '0', 'net.ipv4.conf.all.secure_redirects': '0',
}

MODULES = ['dccp', 'sctp', 'rds', 'tipc', 'cramfs', 'freevxfs', 'hfs', 'hfsplus', 'jffs2', 'usb-storage']
PACKAGES = ['telnet-server', 'telnetd', 'telnet', 'rsh-server', 'rsh-client', 'rsh', 'tftp-server', 'tftpd-hpa', 'tftp', 'xinetd', 'ypserv', 'nis',
            'ypbind', 'aide', 'audit', 'auditd', 'chrony', 'rsyslog', 'firewalld', 'ufw', 'nftables', 'apparmor', 'selinux-policy']
SERVICES = ['sshd', 'ssh', 'auditd', 'rsyslog', 'syslog-ng', 'systemd-journald', 'systemd-journal-upload', 'chronyd', 'chrony', 'systemd-timesyncd',
            'ntpd', 'ntp', 'ntpsec', 'firewalld', 'ufw', 'nftables', 'ctrl-alt-del.target', 'avahi-daemon', 'cups', 'rpcbind']

AUDIT_RULES = """-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
"""


def write(d, name, text):
    with open(os.path.join(d, name), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(text)


def tsv(pairs):
    return ''.join('%s\t%s\n' % (k, v) for k, v in pairs)


def build(root, name, facts, files):
    d = os.path.join(root, name)
    os.makedirs(d, exist_ok=True)
    write(d, 'facts.tsv', tsv(facts.items()))
    for fn, text in files.items():
        write(d, fn, text)
    lines = []
    for fn in sorted(os.listdir(d)):
        if fn == 'manifest.sha256' or not (fn.endswith('.tsv') or fn.endswith('.txt')):
            continue
        h = hashlib.sha256(open(os.path.join(d, fn), 'rb').read()).hexdigest()
        lines.append('%s  %s\n' % (h, fn))
    write(d, 'manifest.sha256', ''.join(lines))


def facts(host, osid, ver, pretty, like, uid, epoch, collected):
    return {'hostname': host, 'fqdn': host + '.corp.exemple.fr', 'os_id': osid, 'os_version_id': ver, 'os_pretty': pretty, 'os_id_like': like,
            'kernel': '5.14.0-427.el9.x86_64' if osid == 'rhel' else '6.1.0-28-amd64', 'arch': 'x86_64', 'uid': str(uid),
            'user': 'root' if uid == 0 else 'auditeur', 'collected_at': collected, 'collected_epoch': str(epoch), 'collector_version': '0.1.0',
            'virt': 'kvm', 'init': 'systemd', 'uptime_s': '86400', 'uid_min': '1000'}


def services(active=(), enabled=(), masked=()):
    out = []
    for s in SERVICES:
        e = 'masked' if s in masked else ('enabled' if s in enabled or s in active else 'disabled')
        a = 'active' if s in active else 'inactive'
        out.append('%s\t%s\t%s\n' % (s, e, a))
    return ''.join(out)


def rhel9():
    sysctl = dict(SYSCTL_GOOD)
    sysctl['kernel.kptr_restrict'] = '1'
    epoch = 1795600000  # 2026-11-24 environ
    files = {
        'sysctl.tsv': tsv(sysctl.items()),
        'cmdline.txt': 'BOOT_IMAGE=(hd0,gpt2)/vmlinuz root=/dev/mapper/rhel-root ro audit=1 audit_backlog_limit=8192 crashkernel=1G-4G:192M\n',
        'sshd_state.txt': 'effective\n',
        'sshd.tsv': tsv([('permitrootlogin', 'yes'), ('permitemptypasswords', 'no'), ('maxauthtries', '4'), ('hostbasedauthentication', 'no'),
                         ('ignorerhosts', 'yes'), ('x11forwarding', 'no'), ('loglevel', 'VERBOSE'), ('clientaliveinterval', '300'),
                         ('clientalivecountmax', '1'), ('logingracetime', '60'), ('permituserenvironment', 'no'),
                         ('ciphers', 'aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes128-cbc'),
                         ('macs', 'hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-512'),
                         ('kexalgorithms', 'curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256'),
                         ('banner', '/etc/issue.net'), ('allowgroups', 'ssh-users'), ('passwordauthentication', 'no')]),
        'sshd_version.txt': 'OpenSSH_8.7p1, OpenSSL 3.0.7\n',
        'logindefs.tsv': tsv([('PASS_MAX_DAYS', '99999'), ('UMASK', '022'), ('ENCRYPT_METHOD', 'SHA512'), ('UID_MIN', '1000')]),
        'accounts.tsv': 'root\t0\t0\t/bin/bash\tset\nbin\t1\t1\t/sbin/nologin\tlocked\nalice\t1000\t1000\t/bin/bash\tset\noracle\t54321\t54321\t/bin/bash\tset\nbackdoor\t0\t0\t/bin/bash\tset\nlegacy\t998\t998\t/bin/bash\tempty\n',
        'shells.txt': '/bin/bash\n/bin/sh\n',
        'pam.txt': '### /etc/pam.d/system-auth\nauth required pam_env.so\nauth required pam_faillock.so preauth silent deny=3\nauth sufficient pam_unix.so\npassword requisite pam_pwquality.so local_users_only\npassword sufficient pam_unix.so sha512 shadow use_authtok\n### /etc/pam.d/su\nauth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid\n',
        'pwquality.txt': 'minlen = 12\n',
        'faillock.txt': 'deny = 3\nunlock_time = 900\n',
        'tmout.txt': '900\n',
        'limits.txt': '* hard core 0\n',
        'coredump.txt': '',
        'sudoers.txt': '### /etc/sudoers\nDefaults !visiblepw\nDefaults always_set_home\nDefaults env_reset\nDefaults use_pty\nroot ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n### /etc/sudoers.d/ansible\nansible ALL=(ALL) NOPASSWD: ALL\n',
        'mounts.txt': '/dev/mapper/rhel-root / xfs rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n/dev/mapper/rhel-var /var xfs rw 0 0\n/dev/mapper/rhel-log /var/log xfs rw 0 0\n/dev/mapper/rhel-audit /var/log/audit xfs rw 0 0\n/dev/mapper/rhel-home /home xfs rw,nodev 0 0\n',
        'ww_dirs.txt': '',
        'perms.tsv': '/etc/passwd\t644\t0\t0\n/etc/group\t644\t0\t0\n/etc/shadow\t0\t0\t0\n/etc/gshadow\t0\t0\t0\n/boot/grub2/grub.cfg\t600\t0\t0\n/boot/grub2/user.cfg\t600\t0\t0\n',
        'grub.tsv': 'readable\t1\npassword\t1\n',
        'packages.tsv': ''.join('%s\t%s\n' % (p, '1' if p in ('audit', 'chrony', 'rsyslog', 'firewalld', 'selinux-policy') else '0') for p in PACKAGES),
        'services.tsv': services(active=('sshd', 'auditd', 'rsyslog', 'systemd-journald', 'chronyd', 'firewalld'), masked=('ctrl-alt-del.target',)),
        'modules.tsv': ''.join('%s\t0\t%s\tinstall /bin/false\n' % (m, '0' if m == 'usb-storage' else '1') for m in MODULES),
        'audit_status.txt': 'enabled 2\nfailure 1\npid 812\n',
        'audit_rules.txt': AUDIT_RULES,
        'logs.tsv': 'journald_storage\tpersistent\nvar_log_journal\t1\nremote_forward\t1\n',
        'mac.tsv': 'selinux\tEnforcing\nselinux_config\tenforcing\napparmor_enabled\t\naa_enforce\t\naa_complain\t\naa_unconfined\t\n',
        'firewall.tsv': 'firewalld\tactive\nufw_conf\t\nnftables_service\tinactive\nnft_input_hooks\t3\niptables_rules\t0\n',
        'time.tsv': 'ntp_synchronized\tyes\n',
        'updates.tsv': 'method\tdnf\npending_security\t4\ncache_epoch\t%d\nlast_install_epoch\t%d\n' % (epoch - 86400, epoch - 20 * 86400),
        'repos.txt': '',
        'crypto.txt': 'DEFAULT\n',
        'errors.tsv': '',
    }
    build(OUT, 'rhel9-web01', facts('rhel9-web01', 'rhel', '9.4', 'Red Hat Enterprise Linux 9.4 (Plow)', 'fedora', 0, epoch, '2026-11-24T08:00:00Z'), files)


def deb12():
    epoch = 1795600000
    files = {
        'sysctl.tsv': tsv(SYSCTL_GOOD.items()),
        'cmdline.txt': 'BOOT_IMAGE=/boot/vmlinuz-6.1.0-28-amd64 root=UUID=1234 ro quiet\n',
        'sshd_state.txt': 'parsed\n',
        'sshd.tsv': tsv([('permitrootlogin', 'no'), ('kbdinteractiveauthentication', 'no'), ('usepam', 'yes'), ('x11forwarding', 'yes')]),
        'sshd_version.txt': 'OpenSSH_9.2p1 Debian-2+deb12u3\n',
        'logindefs.tsv': tsv([('PASS_MAX_DAYS', '99999'), ('UMASK', '022'), ('ENCRYPT_METHOD', 'YESCRYPT')]),
        'accounts.tsv': 'root\t0\t0\t/bin/bash\tunreadable\nwww-data\t33\t33\t/usr/sbin/nologin\tunreadable\npostgres\t105\t110\t/bin/bash\tunreadable\nbob\t1000\t1000\t/bin/bash\tunreadable\n',
        'shells.txt': '/bin/sh\n/bin/bash\n',
        'pam.txt': '### /etc/pam.d/common-auth\nauth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\n### /etc/pam.d/common-password\npassword requisite pam_pwquality.so retry=3 minlen=14\npassword [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n### /etc/pam.d/su\nauth sufficient pam_rootok.so\n',
        'pwquality.txt': '',
        'faillock.txt': '',
        'tmout.txt': '',
        'limits.txt': '',
        'coredump.txt': '',
        'mounts.txt': '/dev/sda1 / ext4 rw,relatime 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n',
        'ww_dirs.txt': '/srv/partage\n',
        'perms.tsv': '/etc/passwd\t644\t0\t0\n/etc/group\t644\t0\t0\n/etc/shadow\t640\t0\t42\n/etc/gshadow\t640\t0\t42\n/boot/grub/grub.cfg\t444\t0\t0\n',
        'grub.tsv': 'readable\t1\npassword\t0\n',
        'packages.tsv': ''.join('%s\t%s\n' % (p, '1' if p in ('telnet', 'rsyslog', 'apparmor', 'nftables') else '0') for p in PACKAGES),
        'services.tsv': services(active=('ssh', 'rsyslog', 'systemd-journald', 'systemd-timesyncd', 'avahi-daemon'), enabled=('nftables',)),
        'modules.tsv': ''.join('%s\t0\t0\t%s\n' % (m, 'insmod /lib/modules/6.1.0/kernel/x.ko') for m in MODULES),
        'audit_status.txt': 'source\tfichiers\n',
        'audit_rules.txt': '',
        'logs.tsv': 'journald_storage\t\nvar_log_journal\t1\nremote_forward\t0\n',
        'mac.tsv': 'selinux\tabsent\nselinux_config\t\napparmor_enabled\tY\naa_enforce\t\naa_complain\t\naa_unconfined\t\n',
        'firewall.tsv': 'firewalld\tinactive\nufw_conf\t\nnftables_service\tinactive\nnft_input_hooks\t\niptables_rules\t\n',
        'time.tsv': 'ntp_synchronized\tyes\n',
        'updates.tsv': 'method\tapt\npending_security\t0\ncache_epoch\t%d\nlast_install_epoch\t%d\n' % (epoch - 3 * 86400, epoch - 90 * 86400),
        'repos.txt': '/etc/apt/sources.list.d/interne.list:deb [trusted=yes] http://depot.interne/debian bookworm main\n',
        'crypto.txt': '\n',
        'errors.tsv': 'shadow\t/etc/shadow illisible (profil Standard)\nsudoers\t/etc/sudoers illisible (profil Standard)\naudit\tauditctl exige root : règles lues dans les fichiers lisibles seulement\n',
    }
    build(OUT, 'deb12-db01', facts('deb12-db01', 'debian', '12', 'Debian GNU/Linux 12 (bookworm)', '', 1000, epoch, '2026-11-24T08:05:00Z'), files)


def gw():
    epoch = 1795600000
    sysctl = dict(SYSCTL_GOOD)
    sysctl['net.ipv4.ip_forward'] = '1'
    sysctl['net.ipv6.conf.all.forwarding'] = '1'
    files = {
        'sysctl.tsv': tsv(sysctl.items()),
        'cmdline.txt': 'BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro apparmor=1 security=apparmor audit=1 audit_backlog_limit=8192\n',
        'sshd_state.txt': 'effective\n',
        'sshd.tsv': tsv([('permitrootlogin', 'no'), ('permitemptypasswords', 'no'), ('maxauthtries', '3'), ('hostbasedauthentication', 'no'),
                         ('ignorerhosts', 'yes'), ('x11forwarding', 'no'), ('loglevel', 'INFO'), ('clientaliveinterval', '300'),
                         ('clientalivecountmax', '3'), ('logingracetime', '30'), ('permituserenvironment', 'no'),
                         ('ciphers', 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com'), ('macs', 'hmac-sha2-512-etm@openssh.com'),
                         ('kexalgorithms', 'sntrup761x25519-sha512@openssh.com,curve25519-sha256'), ('banner', 'none'), ('passwordauthentication', 'yes')]),
        'sshd_version.txt': 'OpenSSH_9.6p1 Ubuntu-3ubuntu13\n',
        'logindefs.tsv': tsv([('PASS_MAX_DAYS', '365'), ('UMASK', '027'), ('ENCRYPT_METHOD', 'YESCRYPT')]),
        'accounts.tsv': 'root\t0\t0\t/bin/bash\tlocked\nsyslog\t102\t106\t/usr/sbin/nologin\tlocked\nops\t1000\t1000\t/bin/bash\tset\n',
        'shells.txt': '/bin/bash\n',
        'pam.txt': '### /etc/pam.d/common-auth\nauth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\n### /etc/pam.d/common-password\npassword requisite pam_pwquality.so retry=3\n### /etc/pam.d/su\nauth required pam_wheel.so use_uid group=sugroup\n',
        'pwquality.txt': 'minlen = 15\n',
        'faillock.txt': 'deny = 5\n',
        'tmout.txt': '600\n',
        'limits.txt': '',
        'coredump.txt': 'Storage=none\n',
        'sudoers.txt': '### /etc/sudoers\nDefaults env_reset\nDefaults use_pty\nDefaults logfile="/var/log/sudo.log"\n%sudo ALL=(ALL:ALL) ALL\n',
        'mounts.txt': '/dev/vda1 / ext4 rw 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n',
        'ww_dirs.txt': '',
        'perms.tsv': '/etc/passwd\t644\t0\t0\n/etc/group\t644\t0\t0\n/etc/shadow\t640\t0\t42\n/etc/gshadow\t640\t0\t42\n/boot/grub/grub.cfg\t600\t0\t0\n',
        'grub.tsv': 'readable\t1\npassword\t1\n',
        'packages.tsv': ''.join('%s\t%s\n' % (p, '1' if p in ('auditd', 'aide', 'chrony', 'rsyslog', 'ufw', 'apparmor') else '0') for p in PACKAGES),
        'services.tsv': services(active=('ssh', 'auditd', 'rsyslog', 'systemd-journald', 'chrony', 'ufw'), masked=('ctrl-alt-del.target',)),
        'modules.tsv': ''.join('%s\t0\t1\tinstall /bin/false\n' % m for m in MODULES),
        'audit_status.txt': 'enabled 1\n',
        'audit_rules.txt': AUDIT_RULES,
        'logs.tsv': 'journald_storage\tpersistent\nvar_log_journal\t1\nremote_forward\t1\n',
        'mac.tsv': 'selinux\tabsent\nselinux_config\t\napparmor_enabled\tY\naa_enforce\t48\naa_complain\t2\naa_unconfined\t0\n',
        'firewall.tsv': 'firewalld\tinactive\nufw_conf\tyes\nnftables_service\tinactive\nnft_input_hooks\t2\niptables_rules\t14\n',
        'time.tsv': 'ntp_synchronized\tyes\n',
        'updates.tsv': 'method\tapt\npending_security\t0\ncache_epoch\t%d\nlast_install_epoch\t%d\n' % (epoch - 86400, epoch - 2 * 86400),
        'repos.txt': '',
        'crypto.txt': '\n',
        'errors.tsv': '',
    }
    build(OUT, 'gw-edge01', facts('gw-edge01', 'ubuntu', '24.04', 'Ubuntu 24.04.3 LTS', 'debian', 0, epoch, '2026-11-24T08:10:00Z'), files)


if __name__ == '__main__':
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    rhel9()
    deb12()
    gw()
    print('3 instantanés écrits dans', OUT)
