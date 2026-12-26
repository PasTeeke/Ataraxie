#!/usr/bin/env python3
"""
Génère le catalogue de règles Linux d'Ataraxie (Linux/rules/hsf-linux-rules.sh).

Les identifiants ANSSI-BP-028, CIS et DISA STIG ne sont jamais saisis à la main : ils sont relevés,
distribution par distribution, dans les fichiers de contrôles de ComplianceAsCode (licence BSD-3,
https://github.com/ComplianceAsCode/content), qui rattachent chaque règle technique aux
recommandations des trois référentiels. Les valeurs attendues propres à chaque référentiel
(par exemple 14 caractères pour le CIS, 15 pour le STIG) sont saisies ici, référentiel par
référentiel, à partir des variables de ces mêmes fichiers.

Pour le CIS, seuls le numéro, le niveau et l'intitulé court sont repris.

Usage : python3 gen_linux_catalog.py <clone ComplianceAsCode> <fichier de sortie>
"""
import datetime
import os
import sys

import yaml

FRAMEWORKS = {
    'anssi': ('ANSSI', None, 'controls/anssi.yml'),
    'cis_ubuntu2404': ('CIS', 'ubuntu2404', 'controls/cis_ubuntu2404.yml'),
    'cis_ubuntu2204': ('CIS', 'ubuntu2204', 'controls/cis_ubuntu2204.yml'),
    'cis_debian12': ('CIS', 'debian12', 'controls/cis_debian12.yml'),
    'cis_debian13': ('CIS', 'debian13', 'controls/cis_debian13.yml'),
    'cis_rhel8': ('CIS', 'rhel8', 'products/rhel8/controls/cis_rhel8.yml'),
    'cis_rhel9': ('CIS', 'rhel9', 'products/rhel9/controls/cis_rhel9.yml'),
    'cis_rhel10': ('CIS', 'rhel10', 'products/rhel10/controls/cis_rhel10.yml'),
    'stig_rhel8': ('STIG', 'rhel8', 'products/rhel8/controls/stig_rhel8.yml'),
    'stig_rhel9': ('STIG', 'rhel9', 'products/rhel9/controls/stig_rhel9.yml'),
    'stig_ubuntu2204': ('STIG', 'ubuntu2204', 'controls/stig_ubuntu2204.yml'),
    'stig_ubuntu2404': ('STIG', 'ubuntu2404', 'controls/stig_ubuntu2404.yml'),
    'stig_sle15': ('STIG', 'sle15', 'products/sle15/controls/stig_sle15.yml'),
}

DOC_URLS = {
    'ANSSI': 'https://messervices.cyber.gouv.fr/guides/recommandations-de-securite-relatives-un-systeme-gnulinux',
    'CIS': 'https://www.cisecurity.org/cis-benchmarks',
    'STIG': 'https://public.cyber.mil/stigs/downloads/',
}

ANSSI_LEVEL = {'minimal': 'Minimal', 'intermediary': 'Intermediaire', 'enhanced': 'Renforce', 'high': 'Eleve'}
LEVEL_ORDER = ['Minimal', 'Intermediaire', 'Renforce', 'Eleve']

# Intitulés français résumés des recommandations ANSSI-BP-028 v2.0 utilisées.
ANSSI_TITLES = {
    'R5': 'Configurer un mot de passe pour le chargeur de démarrage',
    'R9': 'Paramétrer les options de configuration du noyau',
    'R11': 'Activer et configurer le LSM Yama',
    'R12': 'Paramétrer les options de configuration du réseau IPv4',
    'R13': 'Désactiver le plan IPv6 (ou le durcir)',
    'R14': 'Paramétrer les options de configuration des systèmes de fichiers',
    'R28': 'Partitionnement type',
    'R29': 'Restreindre les accès au dossier /boot',
    'R31': 'Utiliser des mots de passe robustes',
    'R32': 'Expirer les sessions utilisateur locales',
    'R33': "Assurer l'imputabilité des actions d'administration",
    'R36': 'Modifier la valeur par défaut de UMASK',
    'R37': "Utiliser des fonctionnalités de contrôle d'accès obligatoire (MAC)",
    'R39': 'Modifier les directives de configuration de sudo',
    'R45': 'Activer les profils de sécurité AppArmor',
    'R46': 'Activer SELinux avec la politique targeted',
    'R50': "Restreindre les droits d'accès aux fichiers et répertoires sensibles",
    'R54': 'Activer le sticky bit sur les répertoires inscriptibles par tous',
    'R59': 'Utiliser des dépôts de paquets de confiance',
    'R61': 'Effectuer des mises à jour régulières',
    'R62': 'Désactiver les services non nécessaires',
    'R71': 'Mettre en place un système de journalisation',
    'R73': "Journaliser l'activité système avec auditd",
    'R76': "Sceller et vérifier l'intégrité des fichiers",
    'R79': 'Durcir et surveiller les services exposés',
}

SERVERS = ['server']  # rôle par défaut ; le rôle poste ne change que le niveau CIS


def load_index(root):
    idx, docs = {}, {}

    def walk(ctrls, fw, parent_levels=None):
        for c in ctrls or []:
            if not isinstance(c, dict):
                continue
            lv = c.get('levels', parent_levels)
            for r in c.get('rules', []) or []:
                if isinstance(r, str) and '=' not in r:
                    idx.setdefault(r.strip(), {}).setdefault(fw, []).append((str(c.get('id')), lv, str(c.get('title', ''))))
            walk(c.get('controls'), fw, lv)

    for fw, (source, distro, rel) in FRAMEWORKS.items():
        p = os.path.join(root, rel)
        d = yaml.safe_load(open(p, encoding='utf-8'))
        docs[fw] = dict(source=source, distro=distro, policy=d.get('policy') or d.get('title'), version=str(d.get('version', '')))
        walk(d.get('controls'), fw)
    return idx, docs


def doc_key(fw, docs):
    source, distro = docs[fw]['source'], docs[fw]['distro']
    if source == 'ANSSI':
        return 'ANSSI-BP-028'
    return '%s-%s' % (source, distro)


def cis_level(levels, role):
    if not isinstance(levels, list):
        return 'L1'
    for lv in levels:
        if lv.endswith('_' + role):
            return lv.split('_')[0].upper()
    return 'L1'


# ---------------------------------------------------------------------------------------------
# Spécification. check : type de contrôle et arguments lus par le moteur Bash.
# vals : (opérateur, valeur) par référentiel ; vals_by : surcharge « SOURCE:distribution ».
# ---------------------------------------------------------------------------------------------
def R(id, cat, sev, title, desc, check, target, cac, vals, remed, risk, families='all', vals_by=None, prec=None, note='', extra=False):
    return dict(id=id, cat=cat, sev=sev, title=title, desc=desc, check=check, target=target, cac=cac, vals=vals,
                remed=remed, risk=risk, families=families, vals_by=vals_by or {}, prec=prec or {}, note=note, extra=extra)


ALL3 = lambda op, v: {'ANSSI': (op, v), 'CIS': (op, v), 'STIG': (op, v)}

WEAK_CIPHERS = '3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc,arcfour,arcfour128,arcfour256,blowfish-cbc,cast128-cbc,rijndael-cbc@lysator.liu.se'
WEAK_MACS = 'hmac-md5,hmac-md5-96,hmac-ripemd160,hmac-sha1,hmac-sha1-96,umac-64@openssh.com,hmac-md5-etm@openssh.com,hmac-md5-96-etm@openssh.com,hmac-ripemd160-etm@openssh.com,hmac-sha1-etm@openssh.com,hmac-sha1-96-etm@openssh.com,umac-64-etm@openssh.com'
WEAK_KEX = 'diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1'

RULES = [
    # ------------------------------------------------------------------ SSH
    R('HSF-L-SSH-001', 'SSH', 'High', 'Connexion SSH directe de root interdite',
      "PermitRootLogin no : l'administration passe par des comptes nominatifs puis sudo, ce qui garde l'imputabilité.",
      'sshd permitrootlogin', ('eq', 'no'), ['sshd_disable_root_login'], ALL3('eq', 'no'),
      'PermitRootLogin no dans /etc/ssh/sshd_config.d/ (avant tout Include qui le contredirait).',
      "Prévoir un compte d'administration nominatif membre du groupe sudo avant d'appliquer."),
    R('HSF-L-SSH-002', 'SSH', 'High', 'Mots de passe vides refusés par SSH', 'PermitEmptyPasswords no.',
      'sshd permitemptypasswords', ('eq', 'no'), ['sshd_disable_empty_passwords'], ALL3('eq', 'no'),
      'PermitEmptyPasswords no.', 'Aucun.'),
    R('HSF-L-SSH-003', 'SSH', 'Medium', "Nombre de tentatives d'authentification SSH limité", 'MaxAuthTries <= 4.',
      'sshd maxauthtries', ('le', 4), ['sshd_set_max_auth_tries'], {'CIS': ('le', 4)},
      'MaxAuthTries 4.', 'Les clients qui présentent beaucoup de clés peuvent échouer : utiliser IdentitiesOnly.'),
    R('HSF-L-SSH-004', 'SSH', 'Medium', "Authentification par hôte désactivée", 'HostbasedAuthentication no.',
      'sshd hostbasedauthentication', ('eq', 'no'), ['disable_host_auth'], {'CIS': ('eq', 'no'), 'STIG': ('eq', 'no')},
      'HostbasedAuthentication no.', 'Aucun.'),
    R('HSF-L-SSH-005', 'SSH', 'Medium', 'Fichiers .rhosts ignorés', 'IgnoreRhosts yes.',
      'sshd ignorerhosts', ('eq', 'yes'), ['sshd_disable_rhosts'], {'CIS': ('eq', 'yes'), 'STIG': ('eq', 'yes')},
      'IgnoreRhosts yes.', 'Aucun.'),
    R('HSF-L-SSH-006', 'SSH', 'Low', 'Redirection X11 désactivée', 'X11Forwarding no.',
      'sshd x11forwarding', ('eq', 'no'), ['sshd_disable_x11_forwarding'], {'STIG': ('eq', 'no')},
      'X11Forwarding no.', 'Les applications graphiques déportées cesseront de fonctionner.'),
    R('HSF-L-SSH-007', 'SSH', 'Low', 'Niveau de journalisation SSH suffisant', 'LogLevel INFO ou VERBOSE (VERBOSE pour le STIG).',
      'sshd loglevel', ('in', 'INFO,VERBOSE'), ['sshd_set_loglevel_info', 'sshd_set_loglevel_verbose'],
      {'CIS': ('in', 'INFO,VERBOSE'), 'STIG': ('eq', 'VERBOSE')},
      'LogLevel VERBOSE.', 'Volume de journaux.'),
    R('HSF-L-SSH-008', 'SSH', 'Medium', 'Déconnexion des sessions SSH inactives',
      "Délai effectif = ClientAliveInterval x ClientAliveCountMax, en secondes ; 0 signifie jamais. Le CIS Ubuntu/Debian tolère 900 s (300 x 3), le CIS RHEL 300 s, le STIG 600 s.",
      'sshd_idle', ('between', '1:900'), ['sshd_set_idle_timeout', 'sshd_set_keepalive'],
      {'CIS': ('between', '1:900'), 'STIG': ('between', '1:600')},
      'ClientAliveInterval 300 et ClientAliveCountMax 1 (ou 3 selon le référentiel visé).', 'Les sessions inactives sont coupées.',
      vals_by={'CIS:rhel8': ('between', '1:300'), 'CIS:rhel9': ('between', '1:300'), 'CIS:rhel10': ('between', '1:300')},
      prec={'CIS': 'Thematique', 'STIG': 'Thematique'}),
    R('HSF-L-SSH-009', 'SSH', 'Low', "Délai d'authentification SSH limité", 'LoginGraceTime entre 1 et 60 secondes.',
      'sshd logingracetime', ('between', '1:60'), ['sshd_set_login_grace_time'], {'CIS': ('between', '1:60')},
      'LoginGraceTime 60.', 'Aucun.'),
    R('HSF-L-SSH-010', 'SSH', 'Medium', "Variables d'environnement utilisateur refusées", 'PermitUserEnvironment no.',
      'sshd permituserenvironment', ('eq', 'no'), ['sshd_do_not_permit_user_env'], {'CIS': ('eq', 'no'), 'STIG': ('eq', 'no')},
      'PermitUserEnvironment no.', 'Aucun.'),
    R('HSF-L-SSH-011', 'SSH', 'Medium', 'Algorithmes de chiffrement SSH faibles exclus',
      'Aucun chiffrement CBC, 3DES, RC4, Blowfish ou CAST dans la liste effective (sshd -T). Le STIG exige en plus des algorithmes approuvés FIPS.',
      'sshd_weak ciphers ' + WEAK_CIPHERS, ('eq', 0), ['sshd_use_strong_ciphers', 'harden_sshd_ciphers_opensshserver_conf_crypto_policy', 'sshd_use_approved_ciphers_ordered_stig'],
      {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'Ciphers limité à chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes128-gcm@openssh.com, aes256-ctr, aes192-ctr, aes128-ctr (ou politique crypto système).',
      'Les clients SSH anciens ne pourront plus se connecter.', prec={'CIS': 'Thematique', 'STIG': 'Thematique'}),
    R('HSF-L-SSH-012', 'SSH', 'Medium', "Algorithmes d'intégrité (MAC) SSH faibles exclus", 'Aucun MAC MD5, RIPEMD-160, SHA-1 ou UMAC-64.',
      'sshd_weak macs ' + WEAK_MACS, ('eq', 0), ['sshd_use_strong_macs', 'harden_sshd_macs_opensshserver_conf_crypto_policy', 'sshd_use_approved_macs_ordered_stig'],
      {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'MACs limité à hmac-sha2-512-etm@openssh.com, hmac-sha2-256-etm@openssh.com, umac-128-etm@openssh.com.', 'Les clients SSH anciens ne pourront plus se connecter.', prec={'CIS': 'Thematique', 'STIG': 'Thematique'}),
    R('HSF-L-SSH-013', 'SSH', 'Medium', "Échanges de clés SSH faibles exclus", 'Aucun échange Diffie-Hellman SHA-1.',
      'sshd_weak kexalgorithms ' + WEAK_KEX, ('eq', 0), ['sshd_use_strong_kex', 'sshd_use_approved_kex_ordered_stig'],
      {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'KexAlgorithms sans diffie-hellman-group1-sha1, group14-sha1 ni group-exchange-sha1.', 'Les clients SSH anciens ne pourront plus se connecter.', prec={'CIS': 'Thematique', 'STIG': 'Thematique'}),
    R('HSF-L-SSH-014', 'SSH', 'Low', 'Bannière SSH configurée', 'Banner différent de none.',
      'sshd banner', ('ne', 'none'), ['sshd_enable_warning_banner_net', 'sshd_enable_warning_banner'], {'CIS': ('ne', 'none'), 'STIG': ('ne', 'none')},
      'Banner /etc/issue.net', 'Aucun.'),
    R('HSF-L-SSH-015', 'SSH', 'Medium', 'Accès SSH restreint à des utilisateurs ou groupes',
      'Au moins une directive AllowUsers, AllowGroups, DenyUsers ou DenyGroups.',
      'sshd_access', ('eq', 1), ['sshd_limit_user_access'], {'CIS': ('eq', 1)},
      'AllowGroups ssh-users (groupe à créer et peupler).', 'Les comptes hors du groupe ne pourront plus se connecter : peupler le groupe avant.'),
    R('HSF-L-SSH-016', 'SSH', 'Low', 'Authentification SSH par mot de passe désactivée',
      "Bonne pratique Ataraxie : l'authentification par clé (ou certificat) évite les attaques par force brute et la réutilisation de mots de passe.",
      'sshd passwordauthentication', ('eq', 'no'), [], {},
      'PasswordAuthentication no, une fois les clés publiques déployées.', 'Les utilisateurs sans clé perdent l\'accès SSH.', extra=True),
    R('HSF-L-SSH-017', 'SSH', 'Low', 'Protection contre les tentatives de connexion répétées',
      'Bonne pratique Ataraxie : un service bloque les adresses qui multiplient les échecs de connexion SSH (fail2ban, sshguard ou CrowdSec).',
      'ssh_guard fail2ban,sshguard,crowdsec', ('ge', 1), [], {},
      'Installer et activer fail2ban (jail sshd), sshguard ou CrowdSec.', "Un réglage trop strict peut bloquer des administrateurs légitimes : prévoir une liste d'adresses autorisées.", extra=True),

    # ------------------------------------------------------------------ Comptes
    R('HSF-L-ACC-001', 'ACC', 'Critical', 'Seul root a l\'UID 0', 'Tout autre compte d\'UID 0 est un administrateur caché.',
      'uid0_others', ('eq', 0), ['accounts_no_uid_except_zero'], {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'Supprimer ou renuméroter les comptes concernés.', 'Vérifier qu\'aucun service ne dépend du compte.'),
    R('HSF-L-ACC-002', 'ACC', 'High', 'Aucun compte avec mot de passe vide', 'Champ mot de passe vide dans /etc/shadow (lu par root, sans copier les empreintes).',
      'shadow_empty', ('eq', 0), ['no_empty_passwords_etc_shadow'], {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'passwd -l <compte>', 'Aucun.'),
    R('HSF-L-ACC-003', 'ACC', 'Medium', 'Comptes système sans shell de connexion', 'Comptes d\'UID inférieur à UID_MIN (hors root, sync, shutdown, halt) avec un shell valide.',
      'syslogin_shell', ('eq', 0), ['no_shelllogin_for_systemaccounts'], {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'usermod -s /usr/sbin/nologin <compte>', 'Aucun pour les comptes de service.'),
    R('HSF-L-ACC-004', 'ACC', 'Low', 'Durée de vie maximale des mots de passe', 'PASS_MAX_DAYS dans /etc/login.defs (le CIS fixe 365, le STIG 60 à 180 jours selon la distribution).',
      'logindefs PASS_MAX_DAYS', ('between', '1:365'), ['accounts_maximum_age_login_defs'], {'CIS': ('between', '1:365'), 'STIG': ('between', '1:180')},
      vals_by={'STIG:ubuntu2404': ('between', '1:60'), 'STIG:ubuntu2204': ('between', '1:60'), 'STIG:rhel8': ('between', '1:60')},
      remed='PASS_MAX_DAYS 365 dans /etc/login.defs, puis chage -M pour les comptes existants.', risk='Expiration de mots de passe à organiser.'),
    R('HSF-L-ACC-005', 'ACC', 'Medium', 'Algorithme de hachage des mots de passe robuste', 'ENCRYPT_METHOD SHA512 ou YESCRYPT.',
      'logindefs ENCRYPT_METHOD', ('in', 'SHA512,YESCRYPT'), ['set_password_hashing_algorithm_logindefs'], {'CIS': ('in', 'SHA512,YESCRYPT'), 'STIG': ('eq', 'SHA512')},
      'ENCRYPT_METHOD YESCRYPT (ou SHA512).', 'Effectif au prochain changement de mot de passe.'),
    R('HSF-L-ACC-006', 'ACC', 'Medium', 'Longueur minimale des mots de passe', 'minlen de pam_pwquality (pwquality.conf ou PAM).',
      'pam_minlen', ('ge', 14), ['accounts_password_pam_minlen'], {'ANSSI': ('ge', 15), 'CIS': ('ge', 14), 'STIG': ('ge', 15)},
      'minlen = 15 dans /etc/security/pwquality.conf.', 'Aucun.'),
    R('HSF-L-ACC-007', 'ACC', 'Medium', 'Verrouillage après échecs d\'authentification', 'deny de pam_faillock (0 ou absent : pas de verrouillage).',
      'pam_faillock_deny', ('between', '1:5'), ['accounts_passwords_pam_faillock_deny'],
      {'ANSSI': ('between', '1:3'), 'CIS': ('between', '1:5'), 'STIG': ('between', '1:3')}, vals_by={'CIS:ubuntu2404': ('between', '1:4'), 'CIS:debian12': ('between', '1:4'), 'CIS:debian13': ('between', '1:4'), 'CIS:ubuntu2204': ('between', '1:4')},
      remed='pam_faillock (authselect enable-feature with-faillock, ou pam-auth-update) et deny = 5 dans /etc/security/faillock.conf.',
      risk='Risque de déni de service par verrouillage volontaire de comptes.'),
    R('HSF-L-ACC-008', 'ACC', 'Low', 'UMASK par défaut restrictif', 'UMASK de /etc/login.defs : 027 au moins (CIS), 077 (STIG, ANSSI renforcé).',
      'logindefs UMASK', ('umask', '027'), ['accounts_umask_etc_login_defs'], {'ANSSI': ('umask', '077'), 'CIS': ('umask', '027'), 'STIG': ('umask', '077')},
      'UMASK 027 (ou 077) dans /etc/login.defs.', 'Des fichiers partagés entre utilisateurs du même groupe ne seront plus lisibles.'),
    R('HSF-L-ACC-009', 'ACC', 'Low', 'Expiration des sessions shell inactives (TMOUT)', 'Plus petite valeur de TMOUT définie dans /etc/profile, /etc/profile.d ou /etc/bash.bashrc.',
      'tmout', ('between', '1:900'), ['accounts_tmout'], {'ANSSI': ('between', '1:600'), 'CIS': ('between', '1:900'), 'STIG': ('between', '1:600')},
      'readonly TMOUT=600 ; export TMOUT dans /etc/profile.d/tmout.sh', 'Les sessions inactives sont fermées.'),
    R('HSF-L-ACC-010', 'ACC', 'Medium', 'Commande su réservée à un groupe', 'pam_wheel.so avec use_uid dans /etc/pam.d/su.',
      'su_wheel', ('eq', 1), ['use_pam_wheel_group_for_su', 'use_pam_wheel_for_su'], {'CIS': ('eq', 1), 'STIG': ('eq', 1)},
      'auth required pam_wheel.so use_uid group=sugroup (groupe vide ou administrateurs).', "Seuls les membres du groupe pourront utiliser su."),

    # ------------------------------------------------------------------ sudo
    R('HSF-L-SUDO-001', 'SUDO', 'Medium', 'sudo exécute les commandes dans un pseudo-terminal', 'Defaults use_pty.',
      'sudo_default use_pty', ('eq', 1), ['sudo_add_use_pty'], {'ANSSI': ('eq', 1), 'CIS': ('eq', 1)},
      'Defaults use_pty dans /etc/sudoers.d/', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-SUDO-002', 'SUDO', 'Low', 'Journal sudo dédié', 'Defaults logfile=...',
      'sudo_default logfile', ('eq', 1), ['sudo_custom_logfile'], {'CIS': ('eq', 1)},
      'Defaults logfile="/var/log/sudo.log"', 'Aucun.'),
    R('HSF-L-SUDO-003', 'SUDO', 'Medium', 'Pas de règle sudo sans mot de passe (NOPASSWD)', "Nombre de règles NOPASSWD dans /etc/sudoers et /etc/sudoers.d.",
      'sudo_count NOPASSWD', ('eq', 0), ['sudo_remove_nopasswd', 'sudo_require_authentication'], {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'Retirer NOPASSWD, sauf pour des comptes de service justifiés (dérogation).', 'Les automatisations qui en dépendent doivent être revues.'),
    R('HSF-L-SUDO-004', 'SUDO', 'High', 'Pas de directive sudo !authenticate', 'Nombre de directives !authenticate.',
      'sudo_count !authenticate', ('eq', 0), ['sudo_remove_no_authenticate'], {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'Supprimer !authenticate.', 'Aucun.'),
    R('HSF-L-SUDO-005', 'SUDO', 'Low', 'Directives sudo recommandées par l\'ANSSI',
      'Directives manquantes parmi noexec, requiretty, use_pty, umask=0077, ignore_dot et env_reset.',
      'sudo_anssi', ('eq', 0), ['sudo_add_noexec', 'sudo_add_requiretty', 'sudo_add_env_reset', 'sudo_add_ignore_dot', 'sudo_add_umask'], {'ANSSI': ('eq', 0)},
      'Defaults noexec,requiretty,use_pty,umask=0077,ignore_dot,env_reset', 'noexec empêche les commandes autorisées de lancer d\'autres programmes : tester les commandes déléguées.',
      prec={'ANSSI': 'Exacte'}),
    R('HSF-L-SUDO-006', 'SUDO', 'Low', "Délai de réauthentification sudo", 'timestamp_timeout en minutes (15 par défaut).',
      'sudo_timeout', ('le', 15), ['sudo_require_reauthentication'], {'CIS': ('le', 15), 'STIG': ('eq', 0)},
      'Defaults timestamp_timeout=15 (0 pour le STIG).', 'Saisie plus fréquente du mot de passe.'),

    # ------------------------------------------------------------------ Noyau
    R('HSF-L-KRN-001', 'KRN', 'Medium', "Randomisation de l'espace d'adressage (ASLR)", 'kernel.randomize_va_space = 2.',
      'sysctl kernel.randomize_va_space', ('eq', 2), ['sysctl_kernel_randomize_va_space'], ALL3('eq', 2),
      'kernel.randomize_va_space = 2 dans /etc/sysctl.d/', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-002', 'KRN', 'Medium', 'Adresses du noyau masquées', "kernel.kptr_restrict : 2 pour l'ANSSI, 1 au moins pour le CIS et le STIG.",
      'sysctl kernel.kptr_restrict', ('ge', 1), ['sysctl_kernel_kptr_restrict'], {'ANSSI': ('eq', 2), 'CIS': ('ge', 1), 'STIG': ('ge', 1)},
      'kernel.kptr_restrict = 2', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-003', 'KRN', 'Low', 'Accès au journal du noyau restreint', 'kernel.dmesg_restrict = 1.',
      'sysctl kernel.dmesg_restrict', ('eq', 1), ['sysctl_kernel_dmesg_restrict'], ALL3('eq', 1),
      'kernel.dmesg_restrict = 1', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-004', 'KRN', 'Medium', 'ptrace restreint (Yama)', 'kernel.yama.ptrace_scope >= 1.',
      'sysctl kernel.yama.ptrace_scope', ('ge', 1), ['sysctl_kernel_yama_ptrace_scope'], ALL3('ge', 1),
      'kernel.yama.ptrace_scope = 1', 'Les débogueurs ne peuvent plus s\'attacher à un processus non descendant.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-005', 'KRN', 'Medium', 'eBPF non privilégié désactivé', 'kernel.unprivileged_bpf_disabled >= 1.',
      'sysctl kernel.unprivileged_bpf_disabled', ('ge', 1), ['sysctl_kernel_unprivileged_bpf_disabled'], {'ANSSI': ('ge', 1), 'STIG': ('ge', 1)},
      'kernel.unprivileged_bpf_disabled = 1', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-006', 'KRN', 'Low', 'Événements de performance restreints', 'kernel.perf_event_paranoid >= 2.',
      'sysctl kernel.perf_event_paranoid', ('ge', 2), ['sysctl_kernel_perf_event_paranoid'], {'ANSSI': ('ge', 2), 'STIG': ('ge', 2)},
      'kernel.perf_event_paranoid = 2', 'Les outils de profilage exigent des privilèges.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-007', 'KRN', 'Low', 'Touche SysRq désactivée', 'kernel.sysrq = 0.',
      'sysctl kernel.sysrq', ('eq', 0), ['sysctl_kernel_sysrq'], {'ANSSI': ('eq', 0)},
      'kernel.sysrq = 0', 'Perte des combinaisons de secours au clavier.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-008', 'KRN', 'Medium', 'Protection des liens symboliques et physiques', 'fs.protected_symlinks = 1 et fs.protected_hardlinks = 1.',
      'sysctl fs.protected_symlinks fs.protected_hardlinks', ('eq', 1), ['sysctl_fs_protected_symlinks', 'sysctl_fs_protected_hardlinks'], ALL3('eq', 1),
      'fs.protected_symlinks = 1 et fs.protected_hardlinks = 1', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-009', 'KRN', 'Low', 'Protection des FIFO et fichiers dans les répertoires partagés', 'fs.protected_fifos = 2 et fs.protected_regular = 2.',
      'sysctl fs.protected_fifos fs.protected_regular', ('eq', 2), ['sysctl_fs_protected_fifos', 'sysctl_fs_protected_regular'], {'ANSSI': ('eq', 2)},
      'fs.protected_fifos = 2 et fs.protected_regular = 2', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-010', 'KRN', 'Medium', 'Pas de vidage mémoire des programmes setuid', 'fs.suid_dumpable = 0.',
      'sysctl fs.suid_dumpable', ('eq', 0), ['sysctl_fs_suid_dumpable'], {'ANSSI': ('eq', 0), 'CIS': ('eq', 0)},
      'fs.suid_dumpable = 0', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-KRN-011', 'KRN', 'Low', 'Vidages mémoire restreints', 'Limite « hard core 0 » ou systemd-coredump Storage=none.',
      'coredump', ('eq', 1), ['disable_users_coredumps', 'coredump_disable_storage'], {'CIS': ('eq', 1), 'STIG': ('eq', 1)},
      '* hard core 0 dans /etc/security/limits.d/ et Storage=none dans /etc/systemd/coredump.conf.d/', 'Perte des vidages pour le diagnostic.'),

    # ------------------------------------------------------------------ Réseau
    R('HSF-L-NET-001', 'NET', 'Medium', "Routage IP désactivé", 'net.ipv4.ip_forward = 0 et net.ipv6.conf.all.forwarding = 0 (hors hôtes déclarés routeurs).',
      'sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding', ('eq', 0), ['sysctl_net_ipv4_ip_forward', 'sysctl_net_ipv6_conf_all_forwarding'], ALL3('eq', 0),
      'net.ipv4.ip_forward = 0', 'Casse le routage des conteneurs (Docker, Kubernetes) : déclarer ces hôtes dans ROUTER_HOSTS.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-NET-002', 'NET', 'Medium', 'Redirections ICMP refusées', 'accept_redirects = 0 (IPv4 all et default, IPv6 all).',
      'sysctl net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv6.conf.all.accept_redirects', ('eq', 0),
      ['sysctl_net_ipv4_conf_all_accept_redirects', 'sysctl_net_ipv6_conf_all_accept_redirects'], ALL3('eq', 0), 'accept_redirects = 0', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-NET-003', 'NET', 'Medium', "Envoi de redirections ICMP désactivé", 'send_redirects = 0 (all et default).',
      'sysctl net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects', ('eq', 0), ['sysctl_net_ipv4_conf_all_send_redirects'], ALL3('eq', 0),
      'send_redirects = 0', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-NET-004', 'NET', 'Medium', 'Routage par la source refusé', 'accept_source_route = 0 (IPv4 all et default, IPv6 all).',
      'sysctl net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route net.ipv6.conf.all.accept_source_route', ('eq', 0),
      ['sysctl_net_ipv4_conf_all_accept_source_route', 'sysctl_net_ipv6_conf_all_accept_source_route'], ALL3('eq', 0), 'accept_source_route = 0', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-NET-005', 'NET', 'Low', 'Filtrage par chemin inverse', 'net.ipv4.conf.all.rp_filter = 1.',
      'sysctl net.ipv4.conf.all.rp_filter', ('eq', 1), ['sysctl_net_ipv4_conf_all_rp_filter'], ALL3('eq', 1),
      'rp_filter = 1', 'Routage asymétrique impossible (hôtes multi-interfaces).', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-NET-006', 'NET', 'Low', 'Protection SYN cookies', 'net.ipv4.tcp_syncookies = 1.',
      'sysctl net.ipv4.tcp_syncookies', ('eq', 1), ['sysctl_net_ipv4_tcp_syncookies'], ALL3('eq', 1), 'tcp_syncookies = 1', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-NET-007', 'NET', 'Low', 'Paquets martiens journalisés', 'log_martians = 1 (all et default).',
      'sysctl net.ipv4.conf.all.log_martians net.ipv4.conf.default.log_martians', ('eq', 1), ['sysctl_net_ipv4_conf_all_log_martians'], {'CIS': ('eq', 1), 'STIG': ('eq', 1)},
      'log_martians = 1', 'Volume de journaux.'),
    R('HSF-L-NET-008', 'NET', 'Low', 'Ping de diffusion ignoré', 'net.ipv4.icmp_echo_ignore_broadcasts = 1.',
      'sysctl net.ipv4.icmp_echo_ignore_broadcasts', ('eq', 1), ['sysctl_net_ipv4_icmp_echo_ignore_broadcasts'], {'CIS': ('eq', 1), 'STIG': ('eq', 1)},
      'icmp_echo_ignore_broadcasts = 1', 'Aucun.'),
    R('HSF-L-NET-009', 'NET', 'Low', 'Annonces de routeur IPv6 refusées', 'net.ipv6.conf.all.accept_ra = 0 et default.',
      'sysctl net.ipv6.conf.all.accept_ra net.ipv6.conf.default.accept_ra', ('eq', 0), ['sysctl_net_ipv6_conf_all_accept_ra'], {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'accept_ra = 0', 'Les hôtes en autoconfiguration IPv6 (SLAAC) perdent leur adresse : à configurer statiquement.'),
    R('HSF-L-NET-010', 'NET', 'Low', 'Redirections ICMP « sûres » refusées', 'net.ipv4.conf.all.secure_redirects = 0.',
      'sysctl net.ipv4.conf.all.secure_redirects', ('eq', 0), ['sysctl_net_ipv4_conf_all_secure_redirects'], {'ANSSI': ('eq', 0), 'CIS': ('eq', 0)},
      'secure_redirects = 0', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-NET-011', 'NET', 'High', 'Pare-feu local actif', 'firewalld, ufw ou nftables actif avec un jeu de règles, ou règles iptables chargées.',
      'firewall', ('eq', 1), ['service_firewalld_enabled', 'service_ufw_enabled', 'service_nftables_enabled'], {'CIS': ('eq', 1), 'STIG': ('eq', 1)},
      'Activer firewalld (RHEL, SUSE) ou ufw (Ubuntu, Debian) avec une politique entrante par défaut à refuser.', 'Recenser les flux entrants légitimes avant activation.'),
    R('HSF-L-NET-012', 'NET', 'Low', 'Protocoles réseau peu utilisés non chargeables', 'Modules dccp, sctp, rds et tipc.',
      'modules dccp,sctp,rds,tipc', ('eq', 0), ['kernel_module_dccp_disabled', 'kernel_module_sctp_disabled', 'kernel_module_rds_disabled', 'kernel_module_tipc_disabled'],
      {'CIS': ('eq', 0), 'STIG': ('eq', 0)}, 'install <module> /bin/false et blacklist <module> dans /etc/modprobe.d/', 'Applications SCTP (télécoms) à recenser.'),

    # ------------------------------------------------------------------ Systèmes de fichiers
    R('HSF-L-FS-001', 'FS', 'Low', '/tmp sur une partition distincte', 'Point de montage dédié (partition ou tmpfs).',
      'separate_mount /tmp', ('eq', 1), ['partition_for_tmp'], {'CIS': ('eq', 1), 'STIG': ('eq', 1)},
      'tmp.mount (systemctl enable tmp.mount) ou partition dédiée.', 'Taille à dimensionner.'),
    R('HSF-L-FS-002', 'FS', 'Medium', '/tmp monté nodev, nosuid, noexec', 'Options de montage de /tmp.',
      'mount_opts /tmp nodev,nosuid,noexec', ('eq', 0), ['mount_option_tmp_nodev', 'mount_option_tmp_nosuid', 'mount_option_tmp_noexec'], ALL3('eq', 0),
      'Options nodev,nosuid,noexec dans /etc/fstab ou tmp.mount.', 'noexec gêne certains installateurs qui exécutent depuis /tmp.'),
    R('HSF-L-FS-003', 'FS', 'Medium', '/dev/shm monté nodev, nosuid, noexec', 'Options de montage de /dev/shm.',
      'mount_opts /dev/shm nodev,nosuid,noexec', ('eq', 0), ['mount_option_dev_shm_nodev', 'mount_option_dev_shm_nosuid', 'mount_option_dev_shm_noexec'],
      {'CIS': ('eq', 0), 'STIG': ('eq', 0)}, 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0', 'Aucun en général.'),
    R('HSF-L-FS-004', 'FS', 'Low', 'Partitions distinctes pour /var, /var/log, /var/log/audit et /home', 'Nombre de ces arborescences sans point de montage dédié.',
      'separate_missing /var,/var/log,/var/log/audit,/home', ('eq', 0), ['partition_for_var', 'partition_for_var_log', 'partition_for_var_log_audit', 'partition_for_home'],
      ALL3('eq', 0), 'Repartitionner (à prévoir à l\'installation).', 'Opération lourde sur un système existant.'),
    R('HSF-L-FS-005', 'FS', 'Medium', 'Sticky bit sur les répertoires inscriptibles par tous', 'Répertoires inscriptibles par tous sans sticky bit sur les systèmes de fichiers locaux.',
      'ww_nosticky', ('eq', 0), ['dir_perms_world_writable_sticky_bits'], ALL3('eq', 0),
      'chmod +t <répertoire>', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-FS-006', 'FS', 'High', 'Droits des fichiers de comptes', '/etc/shadow et /etc/gshadow 0640 au plus, /etc/passwd et /etc/group 0644 au plus, propriétaire root.',
      'perms_accounts', ('eq', 0), ['file_permissions_etc_shadow', 'file_owner_etc_shadow', 'file_permissions_etc_passwd', 'file_permissions_etc_group', 'file_permissions_etc_gshadow'],
      ALL3('eq', 0), 'chown root:root /etc/passwd /etc/group ; chmod 0644 ... ; chown root:shadow (ou root:root) /etc/shadow /etc/gshadow ; chmod 0640 (ou 0000)', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-FS-007', 'FS', 'Low', 'Systèmes de fichiers inutilisés non chargeables', 'Modules cramfs, freevxfs, hfs, hfsplus et jffs2.',
      'modules cramfs,freevxfs,hfs,hfsplus,jffs2', ('eq', 0),
      ['kernel_module_cramfs_disabled', 'kernel_module_freevxfs_disabled', 'kernel_module_hfs_disabled', 'kernel_module_hfsplus_disabled', 'kernel_module_jffs2_disabled'],
      {'CIS': ('eq', 0), 'STIG': ('eq', 0)}, 'install <module> /bin/false et blacklist <module>', 'Aucun.'),
    R('HSF-L-FS-008', 'FS', 'Low', 'Stockage USB non chargeable', 'Module usb-storage.',
      'modules usb-storage', ('eq', 0), ['kernel_module_usb-storage_disabled'], {'CIS': ('eq', 0), 'STIG': ('eq', 0)},
      'install usb-storage /bin/false', 'Plus de clé USB sur l\'hôte.'),
    R('HSF-L-FS-009', 'FS', 'Low', 'Périphériques USB contrôlés (USBGuard)',
      "Bonne pratique Ataraxie : USBGuard n'autorise que les périphériques USB connus, contre les clés piégées et les faux claviers.",
      'svcs_active usbguard', ('ge', 1), [], {},
      'Installer USBGuard, générer la liste des périphériques présents (usbguard generate-policy) puis activer le service.', "Un nouveau périphérique, clavier compris, est bloqué tant qu'il n'est pas autorisé : générer la liste avant d'activer.", extra=True),

    # ------------------------------------------------------------------ Services
    R('HSF-L-SVC-001', 'SVC', 'High', 'Serveurs et clients en clair absents', 'Paquets telnet, rsh, tftp, xinetd et NIS installés.',
      'pkgs_present telnet-server,telnetd,telnet,rsh-server,rsh-client,rsh,tftp-server,tftpd-hpa,tftp,xinetd,ypserv,nis,ypbind', ('eq', 0),
      ['package_telnet-server_removed', 'package_telnetd_removed', 'package_rsh-server_removed', 'package_rsh_removed', 'package_tftp-server_removed', 'package_tftp_removed',
       'package_xinetd_removed', 'package_ypserv_removed', 'package_nis_removed', 'package_telnet_removed'], ALL3('eq', 0),
      'Désinstaller les paquets.', 'Recenser les usages.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-SVC-002', 'SVC', 'Low', 'Avahi inactif', 'avahi-daemon (mDNS/DNS-SD).',
      'svcs_active avahi-daemon', ('eq', 0), ['service_avahi-daemon_disabled'], {'CIS': ('eq', 0)}, 'systemctl disable --now avahi-daemon.service avahi-daemon.socket', 'Aucun sur un serveur.'),
    R('HSF-L-SVC-003', 'SVC', 'Low', "Service d'impression CUPS inactif", 'cups (serveurs).',
      'svcs_active cups', ('eq', 0), ['service_cups_disabled'], {'CIS': ('eq', 0)}, 'systemctl disable --now cups', 'Plus d\'impression depuis l\'hôte.'),
    R('HSF-L-SVC-004', 'SVC', 'Low', 'rpcbind inactif', 'rpcbind (sauf serveur ou client NFSv3).',
      'svcs_active rpcbind', ('eq', 0), ['service_rpcbind_disabled'], {'CIS': ('eq', 0)}, 'systemctl disable --now rpcbind.service rpcbind.socket', 'Casse NFSv3.'),
    R('HSF-L-SVC-005', 'SVC', 'Medium', 'Synchronisation du temps active', 'chronyd, systemd-timesyncd ou ntpd actif et horloge synchronisée.',
      'timesync', ('eq', 1), ['service_chronyd_enabled', 'chronyd_specify_remote_server', 'package_chrony_installed'], ALL3('eq', 1),
      'chrony configuré avec les serveurs de temps internes.', 'Aucun.'),
    R('HSF-L-SVC-006', 'SVC', 'Low', 'Redémarrage par Ctrl-Alt-Suppr désactivé', 'ctrl-alt-del.target masqué.',
      'ctrlaltdel', ('eq', 1), ['disable_ctrlaltdel_reboot'], {'STIG': ('eq', 1)}, 'systemctl mask ctrl-alt-del.target', 'Aucun.'),

    # ------------------------------------------------------------------ Journalisation
    R('HSF-L-LOG-001', 'LOG', 'High', 'auditd installé et actif', 'Service auditd actif.',
      'auditd_active', ('eq', 1), ['package_audit_installed', 'service_auditd_enabled'], ALL3('eq', 1),
      'Installer audit (auditd) et activer le service.', 'Espace disque des journaux.'),
    R('HSF-L-LOG-002', 'LOG', 'Medium', 'Audit actif dès le démarrage', 'audit=1 sur la ligne de commande du noyau.',
      'cmdline audit 1', ('eq', 1), ['grub2_audit_argument'], {'CIS': ('eq', 1), 'STIG': ('eq', 1)},
      'grubby --update-kernel ALL --args audit=1 (ou GRUB_CMDLINE_LINUX).', 'Redémarrage.'),
    R('HSF-L-LOG-003', 'LOG', 'Low', "File d'attente d'audit dimensionnée", 'audit_backlog_limit >= 8192 sur la ligne de commande du noyau.',
      'cmdline_num audit_backlog_limit', ('ge', 8192), ['grub2_audit_backlog_limit_argument'], {'CIS': ('ge', 8192), 'STIG': ('ge', 8192)},
      'audit_backlog_limit=8192', 'Redémarrage.'),
    R('HSF-L-LOG-004', 'LOG', 'Medium', 'Audit des modifications des comptes et groupes', 'Fichiers sans règle de surveillance parmi /etc/passwd, /etc/group, /etc/shadow, /etc/gshadow, /etc/security/opasswd.',
      'audit_watch /etc/passwd,/etc/group,/etc/shadow,/etc/gshadow,/etc/security/opasswd', ('eq', 0),
      ['audit_rules_usergroup_modification_passwd', 'audit_rules_usergroup_modification_group', 'audit_rules_usergroup_modification_shadow',
       'audit_rules_usergroup_modification_gshadow', 'audit_rules_usergroup_modification_opasswd'], ALL3('eq', 0),
      '-w /etc/passwd -p wa -k identity (idem pour les autres fichiers) dans /etc/audit/rules.d/', 'Aucun.'),
    R('HSF-L-LOG-005', 'LOG', 'Medium', 'Audit des modifications de sudo', 'Règles de surveillance de /etc/sudoers et /etc/sudoers.d.',
      'audit_watch /etc/sudoers,/etc/sudoers.d', ('eq', 0), ['audit_rules_sysadmin_actions'], ALL3('eq', 0),
      '-w /etc/sudoers -p wa -k scope ; -w /etc/sudoers.d -p wa -k scope', 'Aucun.'),
    R('HSF-L-LOG-006', 'LOG', 'Low', "Règles d'audit verrouillées", "-e 2 : les règles ne peuvent plus être modifiées sans redémarrage.",
      'audit_immutable', ('eq', 1), ['audit_rules_immutable'], ALL3('eq', 1), '-e 2 en dernière ligne de /etc/audit/rules.d/99-finalize.rules', 'Toute modification de règle exige un redémarrage.'),
    R('HSF-L-LOG-007', 'LOG', 'Medium', 'Journaux persistants', 'journald Storage=persistent ou rsyslog actif.',
      'logs_persistent', ('eq', 1), ['journald_storage', 'service_rsyslog_enabled'], {'CIS': ('eq', 1), 'STIG': ('eq', 1)},
      'Storage=persistent dans /etc/systemd/journald.conf.d/ ou rsyslog actif.', 'Espace disque.'),
    R('HSF-L-LOG-008', 'LOG', 'Medium', 'Journaux transmis à un collecteur central', 'rsyslog (omfwd, @, @@) ou systemd-journal-upload configuré.',
      'logs_remote', ('eq', 1), ['rsyslog_remote_loghost', 'service_systemd-journal-upload_enabled'], ALL3('eq', 1),
      'Action omfwd vers le collecteur, en TLS.', 'Flux réseau à ouvrir vers le collecteur.'),

    # ------------------------------------------------------------------ Contrôle d'accès obligatoire
    R('HSF-L-MAC-001', 'MAC', 'Medium', 'SELinux en mode enforcing', 'getenforce = Enforcing (familles Red Hat).',
      'selinux', ('eq', 'Enforcing'), ['selinux_state', 'selinux_policytype'], ALL3('eq', 'Enforcing'),
      'SELINUX=enforcing dans /etc/selinux/config puis redémarrage (après relabel si nécessaire).', 'Tester en permissive et analyser les refus AVC avant.',
      families='rhel', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-MAC-002', 'MAC', 'Medium', 'AppArmor actif avec des profils appliqués', 'AppArmor activé et aucun processus confinable non confiné (familles Debian et SUSE).',
      'apparmor', ('eq', 1), ['apparmor_configured', 'all_apparmor_profiles_in_enforce_complain_mode', 'grub2_enable_apparmor'], ALL3('eq', 1),
      'apparmor activé au démarrage, profils en enforce (aa-enforce).', 'Tester en complain avant enforce.', families='debian,suse'),

    # ------------------------------------------------------------------ Démarrage
    R('HSF-L-BOOT-001', 'BOOT', 'Medium', 'Mot de passe du chargeur GRUB', 'Utilisateur et mot de passe chiffré (password_pbkdf2) dans la configuration GRUB.',
      'grub_password', ('eq', 1), ['grub2_password', 'grub2_uefi_password'], ALL3('eq', 1),
      'grub2-setpassword (RHEL) ou grub-mkpasswd-pbkdf2 et /etc/grub.d/40_custom (Debian).', 'Garder le mot de passe hors ligne pour la maintenance.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-BOOT-002', 'BOOT', 'Low', 'Droits de la configuration GRUB', 'grub.cfg en 0600 au plus (0400 pour certains benchmarks), propriétaire root.',
      'grub_perm', ('eq', 0), ['file_permissions_grub2_cfg', 'file_owner_grub2_cfg'], ALL3('eq', 0),
      'chown root:root grub.cfg ; chmod 0600 grub.cfg', 'Aucun.'),

    # ------------------------------------------------------------------ Mises à jour
    R('HSF-L-UPD-001', 'UPD', 'High', 'Aucune mise à jour de sécurité en attente', "Calculé sur le cache local des paquets, sans le rafraîchir (lecture seule) : l'âge du cache est indiqué.",
      'updates_pending', ('eq', 0), ['security_patches_up_to_date'], {'ANSSI': ('eq', 0), 'STIG': ('eq', 0)},
      'Appliquer les mises à jour de sécurité (dnf upgrade --security, apt upgrade, zypper patch --category security).', 'Redémarrage éventuel.'),
    R('HSF-L-UPD-002', 'UPD', 'High', 'Vérification des signatures de paquets', 'Dépôts sans vérification de signature (gpgcheck=0, [trusted=yes], AllowUnauthenticated).',
      'repos_unsigned', ('eq', 0), ['ensure_gpgcheck_globally_activated'], ALL3('eq', 0),
      'gpgcheck=1 dans /etc/dnf/dnf.conf et les .repo ; retirer trusted=yes des sources APT.', 'Aucun.', prec={'ANSSI': 'Exacte'}),
    R('HSF-L-UPD-003', 'UPD', 'Critical', 'Version de distribution supportée', 'Table de cycle de vie du catalogue, à tenir à jour (support standard ou LTS de l\'éditeur).',
      'os_supported', ('eq', 1), [], {}, 'Migrer vers une version supportée (ou support étendu, à documenter en dérogation).', 'Projet de migration.'),
    R('HSF-L-UPD-004', 'UPD', 'Medium', 'Mises à jour appliquées récemment', 'Jours écoulés depuis la dernière installation de paquet, comparés au seuil de la fiche de mission (MAX_DAYS_SINCE_UPDATE).',
      'days_since_update', ('le', 'threshold:MAX_DAYS_SINCE_UPDATE'), [], {}, 'Planifier les mises à jour mensuelles.', 'Redémarrage éventuel.'),
    R('HSF-L-UPD-005', 'UPD', 'Low', 'Mises à jour de sécurité automatiques',
      'Bonne pratique Ataraxie : unattended-upgrades (Debian, Ubuntu) ou dnf-automatic (RHEL et dérivées) installe les correctifs de sécurité sans attendre une intervention.',
      'svcs_active unattended-upgrades,dnf-automatic.timer,dnf-automatic-install.timer', ('ge', 1), [], {},
      'Activer unattended-upgrades limité aux mises à jour de sécurité, ou dnf-automatic avec upgrade_type = security.', 'Une mise à jour peut redémarrer un service ; prévoir une fenêtre de maintenance pour les redémarrages.', families='debian,rhel', extra=True),

    # ------------------------------------------------------------------ Intégrité
    R('HSF-L-INT-001', 'INT', 'Low', 'Contrôle d\'intégrité des fichiers (AIDE)', 'AIDE installé.',
      'pkgs_present aide', ('eq', 1), ['package_aide_installed'], ALL3('eq', 1),
      'Installer AIDE, initialiser la base (aide --init) et planifier les contrôles.', 'Base de référence à régénérer après chaque mise à jour.'),
    R('HSF-L-CRY-001', 'CRY', 'Medium', 'Politique cryptographique système hors LEGACY', 'update-crypto-policies --show différent de LEGACY (familles Red Hat récentes).',
      'crypto_policy', ('ne', 'LEGACY'), [], {}, 'update-crypto-policies --set DEFAULT (ou FUTURE, FIPS).', 'Les clients et serveurs anciens (TLS 1.0, SHA-1) échoueront.', families='rhel'),
    # ------------------------------------------------------------------ Docker (cible Ataraxie)
    # Thèmes du CIS Docker Benchmark et du guide de l'ANSSI sur les conteneurs Docker, sans numéro : règles « cible Ataraxie ».
    R('HSF-L-DCK-001', 'DOCKER', 'Medium', 'Communication libre entre conteneurs désactivée',
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : icc false dans daemon.json ; les conteneurs du réseau par défaut ne se parlent que par des liens déclarés.",
      'docker_daemon icc', ('eq', 'false'), [], {},
      '"icc": false dans /etc/docker/daemon.json, puis redémarrer Docker.', 'Des conteneurs du réseau bridge par défaut qui se parlaient directement devront passer par un réseau dédié.'),
    R('HSF-L-DCK-002', 'DOCKER', 'Medium', "Élévation de privilèges bloquée dans les conteneurs",
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : no-new-privileges true ; un processus d'un conteneur ne peut pas gagner de privilèges (setuid).",
      'docker_daemon no-new-privileges', ('eq', 'true'), [], {},
      '"no-new-privileges": true dans /etc/docker/daemon.json, puis redémarrer Docker.', 'Les images qui reposent sur sudo ou un binaire setuid à l\'intérieur du conteneur échoueront.'),
    R('HSF-L-DCK-003', 'DOCKER', 'Low', 'Conteneurs maintenus pendant un redémarrage de Docker',
      'Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : live-restore true ; les conteneurs continuent de tourner quand le démon redémarre ou est mis à jour.',
      'docker_daemon live-restore', ('eq', 'true'), [], {},
      '"live-restore": true dans /etc/docker/daemon.json, puis recharger Docker (systemctl reload docker).', 'Incompatible avec le mode Swarm.'),
    R('HSF-L-DCK-004', 'DOCKER', 'Low', 'Proxy réseau en espace utilisateur désactivé',
      'Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : userland-proxy false ; la redirection des ports publiés passe par le noyau, sans processus docker-proxy.',
      'docker_daemon userland-proxy', ('eq', 'false'), [], {},
      '"userland-proxy": false dans /etc/docker/daemon.json, puis redémarrer Docker.', 'Les anciens noyaux sans prise en charge du hairpin NAT peuvent perdre l\'accès local aux ports publiés.'),
    R('HSF-L-DCK-005', 'DOCKER', 'Medium', "Espaces de noms utilisateur activés (userns-remap)",
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : root dans un conteneur correspond à un utilisateur sans privilège de l'hôte.",
      'docker_userns', ('eq', '1'), [], {},
      '"userns-remap": "default" dans /etc/docker/daemon.json, puis redémarrer Docker et recréer les conteneurs.', 'Les volumes existants deviennent illisibles pour les conteneurs : prévoir une migration des droits.'),
    R('HSF-L-DCK-006', 'DOCKER', 'Critical', 'API Docker non exposée sur le réseau sans TLS',
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : une API Docker sur TCP sans vérification TLS des clients donne la main sur l'hôte à quiconque la joint.",
      'docker_tcp', ('eq', '0'), [], {},
      'Retirer tcp:// des hosts (daemon.json ou -H de docker.service), ou exiger tlsverify avec des certificats clients.', 'Les outils qui pilotent Docker à distance devront passer par SSH (DOCKER_HOST=ssh://) ou TLS.'),
    R('HSF-L-DCK-007', 'DOCKER', 'Medium', 'Socket Docker réservé à root et au groupe docker',
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : /var/run/docker.sock appartient à root, sans droit pour les autres utilisateurs.",
      'docker_sock', ('eq', '0'), [], {},
      'chown root:docker /var/run/docker.sock ; chmod 660 (réglage de docker.socket, SocketMode=0660).', 'Aucun.'),
    R('HSF-L-DCK-008', 'DOCKER', 'Low', 'Groupe docker sans membre',
      "Bonne pratique Ataraxie (thème traité par l'ANSSI) : appartenir au groupe docker revient à être root sur l'hôte ; l'administration passe par sudo.",
      'docker_group', ('eq', '0'), [], {},
      'Retirer les comptes du groupe docker (gpasswd -d compte docker) et passer par sudo docker, ou Docker en mode rootless.', 'Les utilisateurs retirés devront utiliser sudo pour Docker.'),
    R('HSF-L-DCK-009', 'DOCKER', 'High', 'Aucun conteneur privilégié',
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : un conteneur --privileged a accès à tous les périphériques et peut prendre le contrôle de l'hôte.",
      'docker_ctr privileged', ('eq', '0'), [], {},
      'Recréer les conteneurs sans --privileged, avec seulement les capacités nécessaires (--cap-add).', 'Un conteneur qui pilote du matériel peut demander des droits ciblés (--device).'),
    R('HSF-L-DCK-010', 'DOCKER', 'High', 'Socket Docker non monté dans un conteneur',
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : monter docker.sock dans un conteneur lui donne la main sur tout Docker, donc sur l'hôte.",
      'docker_ctr sock', ('eq', '0'), [], {},
      'Retirer le montage de /var/run/docker.sock, ou passer par un proxy de socket en lecture seule limité aux appels nécessaires.', 'Les outils de supervision ou de déploiement qui en dépendent doivent être revus.'),
    R('HSF-L-DCK-011', 'DOCKER', 'Medium', "Aucun conteneur sur le réseau de l'hôte",
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : --network host retire l'isolation réseau du conteneur.",
      'docker_ctr hostnet', ('eq', '0'), [], {},
      'Recréer les conteneurs sur un réseau bridge dédié et publier seulement les ports nécessaires.', 'Certains services (découverte réseau, multicast) demandent une configuration réseau dédiée.'),
    R('HSF-L-DCK-012', 'DOCKER', 'Low', 'Conteneurs lancés avec un utilisateur non root',
      "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : un processus root dans un conteneur aggrave toute évasion.",
      'docker_ctr root', ('eq', '0'), [], {},
      "Définir USER dans l'image ou lancer avec --user ; à défaut, activer userns-remap.", "Les images qui écrivent dans des dossiers appartenant à root doivent être adaptées."),
]

# Cycle de vie : identifiant os-release, version (préfixe), fin du support éditeur (LTS ou maintenance).
LIFECYCLE = [
    ('ubuntu', '20.04', '2025-05-31', 'Ubuntu 20.04 LTS (support standard)'),
    ('ubuntu', '22.04', '2027-05-31', 'Ubuntu 22.04 LTS (support standard)'),
    ('ubuntu', '24.04', '2029-05-31', 'Ubuntu 24.04 LTS (support standard)'),
    ('ubuntu', '26.04', '2031-05-31', 'Ubuntu 26.04 LTS (support standard)'),
    ('debian', '10', '2024-06-30', 'Debian 10 (LTS)'),
    ('debian', '11', '2026-08-31', 'Debian 11 (LTS)'),
    ('debian', '12', '2028-06-30', 'Debian 12 (LTS)'),
    ('debian', '13', '2030-06-30', 'Debian 13 (LTS)'),
    ('rhel', '7', '2024-06-30', 'RHEL 7 (maintenance)'),
    ('rhel', '8', '2029-05-31', 'RHEL 8 (maintenance)'),
    ('rhel', '9', '2032-05-31', 'RHEL 9 (maintenance)'),
    ('rhel', '10', '2035-05-31', 'RHEL 10 (maintenance)'),
    ('rocky', '8', '2029-05-31', 'Rocky Linux 8'),
    ('rocky', '9', '2032-05-31', 'Rocky Linux 9'),
    ('rocky', '10', '2035-05-31', 'Rocky Linux 10'),
    ('almalinux', '8', '2029-05-31', 'AlmaLinux 8'),
    ('almalinux', '9', '2032-05-31', 'AlmaLinux 9'),
    ('almalinux', '10', '2035-05-31', 'AlmaLinux 10'),
    ('ol', '7', '2024-12-31', 'Oracle Linux 7 (Premier)'),
    ('ol', '8', '2029-07-31', 'Oracle Linux 8 (Premier)'),
    ('ol', '9', '2032-06-30', 'Oracle Linux 9 (Premier)'),
    ('centos', '7', '2024-06-30', 'CentOS Linux 7'),
    ('centos', '8', '2024-05-31', 'CentOS Stream 8'),
    ('centos', '9', '2027-05-31', 'CentOS Stream 9'),
    ('sles', '12', '2024-10-31', 'SLES 12 SP5 (support général)'),
    ('sles', '15', '2031-07-31', 'SLES 15 (support général)'),
    ('opensuse-leap', '15', '2026-04-30', 'openSUSE Leap 15'),
    ('amzn', '2', '2026-06-30', 'Amazon Linux 2'),
    ('amzn', '2023', '2029-06-30', 'Amazon Linux 2023'),
]


def q(s):
    """Chaîne Bash entre apostrophes."""
    return "'" + str(s).replace("'", "'\\''") + "'"


CATEGORIES = [
    ('SSH', 'Accès SSH'),
    ('ACC', 'Comptes et mots de passe'),
    ('SUDO', 'sudo'),
    ('KRN', 'Noyau (sysctl, modules)'),
    ('NET', 'Réseau et pare-feu'),
    ('FS', 'Systèmes de fichiers et droits'),
    ('SVC', 'Services'),
    ('LOG', 'Journalisation et auditd'),
    ('MAC', 'SELinux / AppArmor'),
    ('BOOT', 'Chargeur de démarrage'),
    ('UPD', 'Mises à jour et dépôts'),
    ('INT', 'Intégrité des fichiers'),
    ('CRY', 'Politique cryptographique'),
    ('DOCKER', 'Docker'),
]


def main():
    root, out = sys.argv[1], sys.argv[2]
    idx, docs = load_index(root)
    lines = ['# Catalogue de règles Ataraxie - Linux.',
             '# Fichier généré par Tools/gen_linux_catalog.py : ne pas modifier à la main.',
             '# Identifiants relevés dans ComplianceAsCode (https://github.com/ComplianceAsCode/content).',
             '# shellcheck shell=bash disable=SC2034',
             "HSF_CATALOG_VERSION='0.1.1'",
             "HSF_CATALOG_GENERATED=%s" % q(datetime.date.today().isoformat()), '']
    # Documents
    lines.append(' '.join(['hsf_doc', q('ANSSI-BP-028'), q('ANSSI'), q("Recommandations de configuration d'un système GNU/Linux (ANSSI-BP-028)"), q('2.0'), q('2022-10-03'), q(DOC_URLS['ANSSI'])]))
    for fw, d in docs.items():
        if d['source'] == 'ANSSI':
            continue
        lines.append(' '.join(['hsf_doc', q(doc_key(fw, docs)), q(d['source']), q(d['policy']), q(d['version']), q(''), q(DOC_URLS[d['source']])]))
    lines.append('')
    # Catégories, dans l'ordre de présentation (libellés repris par l'assistant interactif et le rapport)
    for code, label in CATEGORIES:
        lines.append(' '.join(['hsf_category', q(code), q(label)]))
    lines.append('')
    for (osid, ver, eos, name) in LIFECYCLE:
        lines.append(' '.join(['hsf_lifecycle', q(osid), q(ver), q(eos), q(name)]))
    lines.append('')
    stats = {}
    missing = {r['cat'] for r in RULES} - {c for c, _ in CATEGORIES}
    assert not missing, 'catégories sans libellé : %s' % missing
    for r in RULES:
        exc = '0' if r['sev'] == 'Critical' else '1'
        lines.append(' '.join(['hsf_rule', q(r['id']), q(r['cat']), q(r['sev']), q(exc), q(r['title']), q(r['desc']), q(r['families']),
                               q(r['check']), q(r['target'][0]), q(r['target'][1]), q(r['remed']), q(r['risk'])]))
        if r['extra']:
            lines.append('hsf_extra')  # ajout de durcissement Ataraxie : évalué au niveau Maximal seulement
        # Regroupe les correspondances par référentiel et distribution
        found = {}
        for cac in r['cac']:
            if cac not in idx:
                raise SystemExit('Règle ComplianceAsCode inconnue : ' + cac)
            for fw, entries in idx[cac].items():
                if fw not in docs:
                    continue
                g = found.setdefault(fw, {'ids': [], 'levels': [], 'titles': []})
                for cid, lv, title in entries:
                    if cid not in g['ids']:
                        g['ids'].append(cid)
                        g['levels'].append(lv)
                        g['titles'].append(title)
        for fw, g in found.items():
            source, distro = docs[fw]['source'], docs[fw]['distro']
            if source not in r['vals']:
                continue
            op, val = r['vals'][source]
            key = '%s:%s' % (source, distro)
            if key in r['vals_by']:
                op, val = r['vals_by'][key]
            precision = r['prec'].get(source, 'Thematique' if source == 'ANSSI' else 'Exacte')
            ids = ', '.join(g['ids'])
            if source == 'ANSSI':
                lvls = [ANSSI_LEVEL.get(l, 'Intermediaire') for lv in g['levels'] for l in (lv if isinstance(lv, list) else [lv])]
                level = sorted(lvls, key=LEVEL_ORDER.index)[0] if lvls else 'Intermediaire'
                title = ' ; '.join(ANSSI_TITLES.get(i, i) for i in g['ids'])
                dist = '*'
            elif source == 'CIS':
                srv = sorted({cis_level(lv, 'server') for lv in g['levels']})[0]
                wks = sorted({cis_level(lv, 'workstation') for lv in g['levels']})[0]
                level = '%s|%s' % (srv, wks)
                title = g['titles'][0][:90]
                dist = distro
            else:
                level = '-'
                title = g['titles'][0][:90]
                dist = distro
            lines.append(' '.join(['hsf_ref', q(source), q(doc_key(fw, docs)), q(dist), q(ids), q(title), q(level), q(precision), q('Recommandation'), q(op), q(val)]))
            stats[source] = stats.get(source, 0) + 1
        lines.append('')
    with open(out, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('\n'.join(lines) + '\n')
    ids = [r['id'] for r in RULES]
    assert len(ids) == len(set(ids))
    print(len(RULES), 'règles écrites dans', out, '; références :', stats)


if __name__ == '__main__':
    main()
