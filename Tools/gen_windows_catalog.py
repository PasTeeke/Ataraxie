#!/usr/bin/env python3
"""
Génère le catalogue de règles Windows d'Ataraxie (HSF.Windows.Rules.psd1).

Les valeurs Microsoft et CIS ne sont jamais saisies à la main : elles sont relevées dans les
listes de constats de HardeningKitty (licence MIT, https://github.com/scipag/HardeningKitty),
qui reprennent les baselines Microsoft et les benchmarks CIS paramètre par paramètre.
Pour le CIS, le catalogue ne garde que le numéro, le niveau et l'intitulé court du paramètre :
le texte des benchmarks reste soumis à la licence CIS.

Les références ANSSI sont saisies ici, document par document, avec leur précision :
  Exacte      le document nomme le paramètre et la valeur attendue ;
  Thematique  le document traite le sujet, la valeur attendue est un choix Ataraxie.

Usage : python3 gen_windows_catalog.py <dossier lists de HardeningKitty> <fichier .psd1 de sortie>
"""
import csv
import datetime
import os
import re
import sys

HK_LISTS = {
    'MS-WS2025-MBR': 'finding_list_msft_security_baseline_windows_server_2025_2602_member_machine.csv',
    'MS-WS2025-DC': 'finding_list_msft_security_baseline_windows_server_2025_2602_dc_machine.csv',
    'MS-W11': 'finding_list_msft_security_baseline_windows_11_25h2_machine.csv',
    'CIS-WS2025': 'finding_list_cis_microsoft_windows_server_2025_24h2_1.0.0_machine.csv',
    'CIS-W11': 'finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv',
}

DOCUMENTS = {
    'ANSSI-PA-099': dict(Source='ANSSI', Title="Recommandations relatives à l'administration sécurisée des SI reposant sur Microsoft Active Directory (ANSSI-PA-099)",
                         Version='1.0', Date='2023-10-02', Url='https://messervices.cyber.gouv.fr/guides/recommandations-pour-ladministration-securisee-des-si-reposant-sur-ad'),
    'ANSSI-PB-090': dict(Source='ANSSI', Title='Recommandations de sécurité pour la journalisation des systèmes Microsoft Windows en environnement Active Directory (ANSSI-PB-090)',
                         Version='1.0', Date='2022-01-28', Url='https://cyber.gouv.fr/publications/recommandations-de-securite-pour-la-journalisation-des-systemes-microsoft-windows-en'),
    'ANSSI-BP-039': dict(Source='ANSSI', Title='Mise en œuvre des fonctionnalités de sécurité de Windows 10 reposant sur la virtualisation (ANSSI-BP-039)',
                         Version='1.0', Date='2017-11-08', Url='https://cyber.gouv.fr/publications/mise-en-oeuvre-des-fonctionnalites-de-securite-de-windows-10-reposant-sur-la'),
    'ANSSI-ESS-MBR': dict(Source='ANSSI', Title="Les Essentiels - Sécurisation initiale d'un serveur membre (AD DS)",
                          Version='1.0', Date='2025-10-03', Url='https://messervices.cyber.gouv.fr/guides/mise-en-oeuvre-securisee-dun-serveur-windows'),
    'ANSSI-ESS-DC': dict(Source='ANSSI', Title="Les Essentiels - Sécurisation initiale d'un contrôleur de domaine",
                         Version='1.0', Date='2025-10-03', Url='https://messervices.cyber.gouv.fr/guides/mise-en-oeuvre-securisee-dun-serveur-windows'),
    'ANSSI-ESS-AUT': dict(Source='ANSSI', Title="Les Essentiels - Sécurisation initiale d'un serveur autonome",
                          Version='1.0', Date='2025-10-03', Url='https://messervices.cyber.gouv.fr/guides/mise-en-oeuvre-securisee-dun-serveur-windows'),
    'MS-WS2025': dict(Source='Microsoft', Title='Windows Server 2025 Security Baseline (Security Compliance Toolkit)',
                      Version='2602', Date='2026-02', Url='https://www.microsoft.com/en-us/download/details.aspx?id=55319'),
    'MS-W11': dict(Source='Microsoft', Title='Windows 11 v25H2 Security Baseline (Security Compliance Toolkit)',
                   Version='25H2', Date='2025', Url='https://www.microsoft.com/en-us/download/details.aspx?id=55319'),
    'MS-MDI': dict(Source='Microsoft', Title="Microsoft Defender for Identity - évaluation de sécurité : contrôleurs de domaine exposant le service Spouleur d'impression",
                   Version='en ligne', Date='', Url='https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-print-spooler'),
    'MS-LAPS': dict(Source='Microsoft', Title='Windows LAPS - prise en charge de Microsoft LAPS historique (obsolète)',
                    Version='en ligne', Date='', Url='https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-scenarios-legacy'),
    'MS-LIFECYCLE': dict(Source='Microsoft', Title='Politique de cycle de vie Microsoft (dates de fin de support)',
                         Version='en ligne', Date='', Url='https://learn.microsoft.com/en-us/lifecycle/products/'),
    'CIS-WS2025': dict(Source='CIS', Title='CIS Microsoft Windows Server 2025 Benchmark',
                       Version='1.0.0', Date='', Url='https://www.cisecurity.org/benchmark/microsoft_windows_server'),
    'CIS-W11': dict(Source='CIS', Title='CIS Microsoft Windows 11 Enterprise Benchmark',
                    Version='4.0.0', Date='', Url='https://www.cisecurity.org/benchmark/microsoft_windows_desktop'),
}

ALL = ['Workstation', 'MemberServer', 'DomainController']
NODC = ['Workstation', 'MemberServer']
SRV = ['MemberServer', 'DomainController']

SID = {
    'BUILTIN\\Administrators': 'S-1-5-32-544',
    'BUILTIN\\Guests': 'S-1-5-32-546',
    'BUILTIN\\Remote Desktop Users': 'S-1-5-32-555',
    'NT AUTHORITY\\Authenticated Users': 'S-1-5-11',
    'NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS': 'S-1-5-9',
    'NT AUTHORITY\\Local account': 'S-1-5-113',
    'NT AUTHORITY\\Local account and member of Administrators group': 'S-1-5-114',
}

AUDIT_VALUES = {'Success': 'Success', 'Failure': 'Failure', 'Success and Failure': 'SuccessAndFailure', 'No Auditing': 'NoAuditing'}


def reg(path, name, default=None, effective=None, effective_map=None, fallback=None):
    item = dict(Path=path, Name=name)
    if default is not None:
        item['Default'] = default
    if effective:
        item['Effective'] = effective
    if effective_map:
        item['EffectiveMap'] = effective_map
    if fallback:
        item['Fallback'] = fallback
    return item


def anssi(doc, rid, title, op, value, precision='Thematique', roles=None, level='Standard', tier0=False, note=None):
    r = dict(Source='ANSSI', Doc=doc, Id=rid, Title=title, Nature='Recommandation', Precision=precision,
             Op=op, Value=value, Level=level)
    if roles:
        r['Roles'] = roles
    if tier0:
        r['Tier0Only'] = True
    if note:
        r['Note'] = note
    return r


def manual(source, doc, rid, title, op, value, roles=None, precision='Exacte', nature='Recommandation', level=None, note=None):
    r = dict(Source=source, Doc=doc, Id=rid, Title=title, Nature=nature, Precision=precision, Op=op, Value=value)
    if roles:
        r['Roles'] = roles
    if level:
        r['Level'] = level
    if note:
        r['Note'] = note
    return r


# ---------------------------------------------------------------------------------------------
# Spécification des règles. hk : liste de (RegistryItem, fragment de chemin) ou ('auditpol', GUID)
# ou ('accesschk', droit) ; les références Microsoft et CIS en sont déduites.
# ---------------------------------------------------------------------------------------------
P_LSA = 'HKLM:\\System\\CurrentControlSet\\Control\\Lsa'
P_MSV = 'HKLM:\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0'
P_SRV = 'HKLM:\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters'
P_WKS = 'HKLM:\\System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters'
P_UAC = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'
P_TS = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services'
P_RDPTCP = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'
P_WRMC = 'HKLM:\\Software\\Policies\\Microsoft\\Windows\\WinRM\\Client'
P_WRMS = 'HKLM:\\Software\\Policies\\Microsoft\\Windows\\WinRM\\Service'
P_LAPS = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS'
P_DG = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard'
P_DNSC = 'HKLM:\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient'

PA099 = 'ANSSI-PA-099'
PB090 = 'ANSSI-PB-090'

RULES = [
    # ------------------------------------------------------------------ LAPS
    dict(Id='HSF-W-LAPS-001', Category='LAPS', Severity='High',
         Title='Mot de passe du compte administrateur local géré par LAPS',
         Description="Une solution LAPS (Windows LAPS ou LAPS historique) doit diversifier et renouveler automatiquement le mot de passe du compte administrateur local, pour empêcher la réutilisation d'un même secret entre machines.",
         Roles=NODC, RequiresDomain=True,
         Check=dict(Type='Custom', Function='LapsManaged'),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi(PA099, 'R30', 'Diversifier et renouveler automatiquement les mots de passe des comptes admin locaux', 'eq', 1, precision='Exacte'),
               anssi('ANSSI-ESS-MBR', 'En-tête', 'Mots de passe administrateur locaux robustes et distincts, LAPS fortement recommandé', 'eq', 1, precision='Exacte', roles=['MemberServer'])],
         hk=[('BackupDirectory', 'Policies\\LAPS')], hk_value_override=('ge', 1),
         Gpo='Système > LAPS > Configurer le répertoire de sauvegarde des mots de passe = Active Directory',
         Risks="Vérifier que le schéma AD est étendu pour Windows LAPS et que les comptes d'ordinateurs ont le droit d'écrire leurs attributs LAPS."),
    dict(Id='HSF-W-LAPS-002', Category='LAPS', Severity='Medium',
         Title='Windows LAPS utilisé plutôt que LAPS historique',
         Description="Microsoft considère LAPS historique (AdmPwd) comme obsolète ; Windows LAPS chiffre les mots de passe et sait protéger le compte DSRM.",
         Roles=NODC, RequiresDomain=True,
         Check=dict(Type='Custom', Function='LapsLegacyOnly'),
         Target=dict(Op='eq', Value=0),
         Refs=[manual('Microsoft', 'MS-LAPS', 'Legacy LAPS', 'Microsoft LAPS historique est obsolète', 'eq', 0, nature='AvisEditeur')],
         Gpo='Migrer les stratégies AdmPwd vers les stratégies Système > LAPS (Windows LAPS).',
         Risks='Ne pas activer simultanément LAPS historique et Windows LAPS en mode émulation sur le même compte.'),
    dict(Id='HSF-W-LAPS-003', Category='LAPS', Severity='Medium',
         Title='Chiffrement des mots de passe Windows LAPS dans AD',
         Description="Avec une sauvegarde dans Active Directory, le chiffrement limite la lecture du mot de passe au groupe de déchiffrement autorisé (niveau fonctionnel 2016 requis).",
         Roles=NODC, RequiresDomain=True,
         Check=dict(Type='Registry', Items=[reg(P_LAPS, 'ADPasswordEncryptionEnabled', default=0)], OnlyIf=dict(Path=P_LAPS, Name='BackupDirectory', Op='eq', Value=2)),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('ADPasswordEncryptionEnabled', 'Policies\\LAPS')],
         Gpo='Système > LAPS > Activer le chiffrement du mot de passe = Activé',
         Risks='Exige le niveau fonctionnel de domaine 2016 et un groupe de déchiffrement par tier.'),
    dict(Id='HSF-W-LAPS-004', Category='LAPS', Severity='Low',
         Title='Longueur et complexité des mots de passe Windows LAPS',
         Description='Longueur et classes de caractères des mots de passe générés par Windows LAPS.',
         Roles=NODC, RequiresDomain=True,
         Check=dict(Type='Registry', Items=[reg(P_LAPS, 'PasswordLength', default=14)], OnlyIf=dict(Path=P_LAPS, Name='BackupDirectory', Op='ge', Value=1)),
         Target=dict(Op='ge', Value=15),
         Refs=[], hk=[('PasswordLength', 'Policies\\LAPS')],
         Gpo='Système > LAPS > Paramètres de mot de passe : longueur >= 15, complexité 4',
         Risks='Aucun.'),
    dict(Id='HSF-W-LAPS-005', Category='LAPS', Severity='Low',
         Title='Durée de vie des mots de passe Windows LAPS',
         Description='Âge maximal du mot de passe avant renouvellement automatique.',
         Roles=NODC, RequiresDomain=True,
         Check=dict(Type='Registry', Items=[reg(P_LAPS, 'PasswordAgeDays', default=30)], OnlyIf=dict(Path=P_LAPS, Name='BackupDirectory', Op='ge', Value=1)),
         Target=dict(Op='le', Value=30),
         Refs=[], hk=[('PasswordAgeDays', 'Policies\\LAPS')],
         Gpo='Système > LAPS > Paramètres de mot de passe : âge <= 30 jours',
         Risks='Aucun.'),

    # ------------------------------------------------------------------ Administrateurs locaux et comptes locaux
    dict(Id='HSF-W-ADM-001', Category='ADMIN', Severity='Critical',
         Title="Aucun groupe large dans le groupe Administrateurs local",
         Description="Tout le monde, Utilisateurs authentifiés, Utilisateurs du domaine, Ordinateurs du domaine, Utilisateurs ou INTERACTIF dans le groupe Administrateurs local donnent le contrôle de la machine à presque tout le SI.",
         Roles=NODC,
         Check=dict(Type='Custom', Function='LocalAdminBroad'),
         Target=dict(Op='eq', Value=0),
         Refs=[anssi(PA099, 'R12', 'Octroyer les droits et privilèges par délégation fine', 'eq', 0)],
         Gpo="Retirer ces principaux du groupe Administrateurs (Groupes restreints ou Préférences > Utilisateurs et groupes locaux, action Mettre à jour).",
         Risks="Identifier au préalable les applications qui reposent sur ces droits."),
    dict(Id='HSF-W-ADM-002', Category='ADMIN', Severity='High',
         Title="Pas de groupe privilégié Tier 0 dans les administrateurs locaux hors Tier 0",
         Description="Admins du domaine, Administrateurs de l'entreprise ou Administrateurs du schéma dans le groupe Administrateurs d'un serveur ou poste hors Tier 0 exposent des identités Tier 0 sur des actifs moins sûrs.",
         Roles=NODC, RequiresDomain=True,
         Check=dict(Type='Custom', Function='LocalAdminTier0'),
         Target=dict(Op='eq', Value=0),
         Refs=[anssi(PA099, 'R8', "Cloisonner l'administration de chaque Tier", 'eq', 0, precision='Exacte')],
         Gpo="Retirer Admins du domaine du groupe Administrateurs local (Préférences > Utilisateurs et groupes locaux) et appliquer les GPO de refus d'ouverture de session pour les comptes Tier 0.",
         Risks="Vérifier qu'un groupe d'administration du tier de la machine existe et est peuplé avant le retrait."),
    dict(Id='HSF-W-ADM-003', Category='ADMIN', Severity='Medium',
         Title='Aucun compte utilisateur nominatif directement administrateur local',
         Description="Les droits d'administration locale doivent passer par des groupes de délégation (T1-D-..., T2-D-...), pas par des comptes ajoutés un à un ; le compte intégré (RID 500) est toléré.",
         Roles=NODC,
         Check=dict(Type='Custom', Function='LocalAdminDirectUsers'),
         Target=dict(Op='eq', Value=0),
         Refs=[anssi(PA099, 'R12', 'Octroyer les droits et privilèges par délégation fine', 'eq', 0)],
         Gpo="Remplacer les comptes par le groupe de délégation du tier (Préférences > Utilisateurs et groupes locaux).",
         Risks='Aucun si le groupe de remplacement contient les mêmes personnes.'),
    dict(Id='HSF-W-ADM-004', Category='ADMIN', Severity='Medium',
         Title="Administrateurs locaux limités à la liste autorisée de la fiche de mission",
         Description="Compare les membres du groupe Administrateurs à la liste autorisée par tier (LocalAdmins.Allowed). Sans liste, la règle n'est pas évaluée.",
         Roles=NODC,
         Check=dict(Type='Custom', Function='LocalAdminAllowed'),
         Target=dict(Op='eq', Value=0),
         Refs=[anssi(PA099, 'R12', 'Octroyer les droits et privilèges par délégation fine', 'eq', 0)],
         Gpo="Groupes restreints ou Préférences > Utilisateurs et groupes locaux, action Mettre à jour avec suppression des membres non listés.",
         Risks="Une suppression systématique des membres non listés peut retirer un compte de service : tester sur un pilote."),
    dict(Id='HSF-W-ADM-005', Category='ADMIN', Severity='Medium',
         Title='Restrictions UAC à distance pour les comptes locaux (LocalAccountTokenFilterPolicy)',
         Description="Avec la valeur 0, un compte local administrateur n'obtient pas de jeton complet à travers le réseau, ce qui freine les déplacements latéraux par condensat (pass-the-hash).",
         Roles=NODC,
         Check=dict(Type='Registry', Items=[reg(P_UAC, 'LocalAccountTokenFilterPolicy', default=0)]),
         Target=dict(Op='eq', Value=0),
         Refs=[anssi(PA099, 'R61', 'Traiter les risques spécifiques de réutilisabilité des condensats NTLM et des secrets Kerberos', 'eq', 0)],
         hk=[('LocalAccountTokenFilterPolicy', 'Policies\\System')],
         Gpo='MS Security Guide > Apply UAC restrictions to local accounts on network logons = Enabled',
         Risks='Les outils qui administrent à distance avec un compte local cessent de fonctionner : utiliser un compte du domaine.'),
    dict(Id='HSF-W-ADM-006', Category='ADMIN', Severity='Medium',
         Title="Comptes locaux interdits d'accès réseau",
         Description="Le droit « Interdire l'accès à cet ordinateur à partir du réseau » doit contenir les comptes locaux (S-1-5-114 sur les serveurs, S-1-5-113 sur les postes).",
         Roles=NODC,
         Check=dict(Type='UserRight', Right='SeDenyNetworkLogonRight'),
         Target=dict(Op='contains', Value=['S-1-5-114']),
         Refs=[anssi(PA099, 'R61', 'Traiter les risques spécifiques de réutilisabilité des condensats NTLM et des secrets Kerberos', 'contains', ['S-1-5-114'])],
         hk=[('accesschk', 'SeDenyNetworkLogonRight')],
         Gpo="Stratégies locales > Attribution des droits utilisateur > Interdire l'accès à cet ordinateur à partir du réseau",
         Risks="Bloque l'administration à distance par compte local : prévoir un compte du domaine."),
    dict(Id='HSF-W-ADM-007', Category='ADMIN', Severity='Low',
         Title='Comptes locaux interdits de connexion Bureau à distance',
         Description="Le droit « Interdire l'ouverture de session par les services Bureau à distance » doit contenir les comptes locaux.",
         Roles=NODC,
         Check=dict(Type='UserRight', Right='SeDenyRemoteInteractiveLogonRight'),
         Target=dict(Op='contains', Value=['S-1-5-114']),
         Refs=[anssi(PA099, 'R83', 'Restreindre les comptes de connexion autorisés pour le déport d\'affichage', 'contains', ['S-1-5-114'])],
         hk=[('accesschk', 'SeDenyRemoteInteractiveLogonRight')],
         Gpo="Stratégies locales > Attribution des droits utilisateur > Interdire l'ouverture de session par les services Bureau à distance",
         Risks="Prévoir un accès console (hyperviseur, iLO/iDRAC) pour le compte de secours."),
    dict(Id='HSF-W-ADM-008', Category='ADMIN', Severity='Medium',
         Title='Compte Invité désactivé',
         Description='Le compte Invité intégré (RID 501) doit rester désactivé.',
         Roles=NODC,
         Check=dict(Type='Custom', Function='GuestEnabled'),
         Target=dict(Op='eq', Value=0),
         Refs=[], hk=[('localaccount', '501')], hk_value_override=('eq', 0),
         Gpo='Options de sécurité > Comptes : état du compte Invité = Désactivé',
         Risks='Aucun.'),
    dict(Id='HSF-W-ADM-009', Category='ADMIN', Severity='High',
         Title='Aucun groupe large dans le groupe Utilisateurs du Bureau à distance',
         Description="Utilisateurs du domaine ou Utilisateurs authentifiés dans « Utilisateurs du Bureau à distance » ouvrent la session interactive à tout le SI.",
         Roles=NODC,
         Check=dict(Type='Custom', Function='RdpUsersBroad'),
         Target=dict(Op='eq', Value=0),
         Refs=[anssi(PA099, 'R83', "Restreindre les comptes de connexion autorisés pour le déport d'affichage", 'eq', 0)],
         Gpo='Préférences > Utilisateurs et groupes locaux : groupe Utilisateurs du Bureau à distance',
         Risks='Aucun.'),
    dict(Id='HSF-W-ADM-010', Category='ADMIN', Severity='Medium',
         Title='Privilège « Déboguer des programmes » réservé aux Administrateurs',
         Description='SeDebugPrivilege permet de lire la mémoire de LSASS ; il ne doit être accordé qu\'au groupe Administrateurs.',
         Roles=ALL,
         Check=dict(Type='UserRight', Right='SeDebugPrivilege'),
         Target=dict(Op='subsetof', Value=['S-1-5-32-544']),
         Refs=[], hk=[('accesschk', 'SeDebugPrivilege')],
         Gpo='Stratégies locales > Attribution des droits utilisateur > Déboguer des programmes = Administrateurs',
         Risks='Aucun.'),

    # ------------------------------------------------------------------ SMB
    dict(Id='HSF-W-SMB-001', Category='SMB', Severity='High',
         Title='Signature SMB exigée par le serveur',
         Description="Sans signature exigée, un attaquant peut relayer une authentification NTLM vers le service SMB de la machine.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_SRV, 'RequireSecuritySignature', default=0, effective='Smb.Server.RequireSecuritySignature', effective_map={'True': 1, 'False': 0})]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi(PA099, 'R76', 'Protéger les services SMB du Tier 0 contre les relais NTLM', 'eq', 1, tier0=True)],
         hk=[('RequireSecuritySignature', 'LanManServer')],
         Gpo='Options de sécurité > Serveur réseau Microsoft : communications signées numériquement (toujours) = Activé',
         Risks='Les clients SMB très anciens (SMB1, certains NAS ou copieurs) qui ne savent pas signer seront refusés.'),
    dict(Id='HSF-W-SMB-002', Category='SMB', Severity='Medium',
         Title='Signature SMB exigée par le client',
         Description='Le client SMB doit refuser une session non signée, pour se protéger des serveurs usurpés.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_WKS, 'RequireSecuritySignature', default=0, effective='Smb.Client.RequireSecuritySignature', effective_map={'True': 1, 'False': 0})]),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('RequireSecuritySignature', 'LanmanWorkstation')],
         Gpo='Options de sécurité > Client réseau Microsoft : communications signées numériquement (toujours) = Activé',
         Risks="L'accès à des partages hébergés par des équipements qui ne signent pas échouera."),
    dict(Id='HSF-W-SMB-003', Category='SMB', Severity='High',
         Title='SMBv1 désactivé côté serveur',
         Description='SMBv1 est obsolète et a porté des vulnérabilités exploitables à distance (EternalBlue).',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters', 'SMB1', default=1, effective='Smb.Server.EnableSMB1Protocol', effective_map={'True': 1, 'False': 0})]),
         Target=dict(Op='eq', Value=0),
         Refs=[], hk=[('SMB1', 'LanmanServer')],
         Gpo='MS Security Guide > Configure SMB v1 server = Disabled',
         Risks='Les clients SMB1 (Windows XP/2003, anciens équipements) ne pourront plus se connecter.'),
    dict(Id='HSF-W-SMB-004', Category='SMB', Severity='High',
         Title='Pilote client SMBv1 désactivé',
         Description="Le pilote mrxsmb10 doit être désactivé (démarrage 4).",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\MrxSmb10', 'Start', default=4)]),
         Target=dict(Op='eq', Value=4),
         Refs=[], hk=[('Start', 'MrxSmb10')],
         Gpo='MS Security Guide > Configure SMB v1 client driver = Disable driver',
         Risks="L'accès à des partages SMB1 échouera."),
    dict(Id='HSF-W-SMB-005', Category='SMB', Severity='Medium',
         Title='Connexions invité non sécurisées refusées par le client SMB',
         Description="Une session invité n'est ni authentifiée ni signée ; elle permet l'usurpation d'un serveur de fichiers.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\Software\\Policies\\Microsoft\\Windows\\LanmanWorkstation', 'AllowInsecureGuestAuth', default=1, effective='Smb.Client.EnableInsecureGuestLogons', effective_map={'True': 1, 'False': 0})]),
         Target=dict(Op='eq', Value=0),
         Refs=[], hk=[('AllowInsecureGuestAuth', 'LanmanWorkstation')],
         Gpo='Réseau > Station de travail Lanman > Activer les ouvertures de session invité non sécurisées = Désactivé',
         Risks='Certains NAS grand public exigent l\'invité.'),
    dict(Id='HSF-W-SMB-006', Category='SMB', Severity='Medium',
         Title="Pas de mot de passe en clair vers des serveurs SMB tiers",
         Description='Le client SMB ne doit jamais envoyer de mot de passe non chiffré.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_WKS, 'EnablePlainTextPassword', default=0)]),
         Target=dict(Op='eq', Value=0),
         Refs=[], hk=[('EnablePlainTextPassword', 'LanmanWorkstation')],
         Gpo='Options de sécurité > Client réseau Microsoft : envoyer un mot de passe non chiffré aux serveurs SMB tiers = Désactivé',
         Risks='Aucun.'),
    dict(Id='HSF-W-SMB-007', Category='SMB', Severity='Medium',
         Title='Accès anonyme aux canaux nommés et partages restreint',
         Description='RestrictNullSessAccess = 1 empêche les sessions nulles sur les canaux nommés et partages.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_SRV, 'RestrictNullSessAccess', default=1)]),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('RestrictNullSessAccess', 'LanManServer')],
         Gpo="Options de sécurité > Accès réseau : restreindre l'accès anonyme aux canaux nommés et aux partages = Activé",
         Risks='Aucun.'),
    dict(Id='HSF-W-SMB-008', Category='SMB', Severity='Medium',
         Title='Énumération anonyme des comptes et partages interdite',
         Description='RestrictAnonymousSAM = 1 et RestrictAnonymous = 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_LSA, 'RestrictAnonymousSAM', default=1), reg(P_LSA, 'RestrictAnonymous', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('RestrictAnonymousSAM', 'Control\\Lsa'), ('RestrictAnonymous', 'Control\\Lsa')],
         Gpo="Options de sécurité > Accès réseau : ne pas autoriser l'énumération anonyme des comptes SAM (et des partages) = Activé",
         Risks='Des applications très anciennes peuvent dépendre de sessions anonymes.'),
    dict(Id='HSF-W-SMB-009', Category='SMB', Severity='Low',
         Title='Version minimale du dialecte SMB imposée',
         Description="Stratégie apparue avec Windows Server 2025 et Windows 11 24H2. Microsoft impose SMB 3.0.0 (768), le CIS SMB 3.1.1 (785).",
         Roles=ALL, MinBuild=26100,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\Software\\Policies\\Microsoft\\Windows\\LanmanServer', 'MinSmb2Dialect')]),
         Target=dict(Op='ge', Value=768),
         Refs=[], hk=[('MinSmb2Dialect', 'Windows\\LanmanServer')],
         Gpo='Réseau > Serveur Lanman > Imposer la version minimale de SMB',
         Risks='Les clients antérieurs à Windows 8 / Server 2012 ne pourront plus se connecter.'),

    # ------------------------------------------------------------------ LSA et secrets d'authentification
    dict(Id='HSF-W-LSA-001', Category='LSA', Severity='High',
         Title='LSASS exécuté en processus protégé (protection LSA)',
         Description="RunAsPPL empêche un processus non signé par Microsoft de lire la mémoire de LSASS. 1 = activé avec verrou UEFI, 2 = activé sans verrou.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_LSA, 'RunAsPPL')], Evidence='LsaPpl'),
         Target=dict(Op='in', Value=[1, 2]),
         Refs=[anssi(PA099, 'R61', 'Traiter les risques spécifiques de réutilisabilité des condensats NTLM et des secrets Kerberos', 'in', [1, 2])],
         hk=[('RunAsPPL', 'Control\\Lsa')],
         Gpo='Système > Autorité de sécurité locale > Configure LSASS to run as a protected process = Enabled with UEFI Lock',
         Risks="Les pilotes ou modules d'authentification tiers non signés (anciens agents, cartes à puce) ne se chargent plus : auditer d'abord (événements 3065 et 3066)."),
    dict(Id='HSF-W-LSA-002', Category='LSA', Severity='High',
         Title='WDigest ne conserve pas les mots de passe en clair',
         Description="UseLogonCredential = 1 remet en mémoire les mots de passe en clair. Microsoft a retiré ce paramètre de la baseline 2025, la valeur par défaut étant sûre ; il reste vérifié car un attaquant peut le réactiver.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest', 'UseLogonCredential', default=0)]),
         Target=dict(Op='eq', Value=0),
         Refs=[anssi(PA099, 'R29', "Maîtriser la dissémination de toute forme de secret d'authentification réutilisable", 'eq', 0)],
         hk=[('UseLogonCredential', 'WDigest')],
         Gpo='MS Security Guide > WDigest Authentication = Disabled',
         Risks='Aucun sur un système récent.'),
    dict(Id='HSF-W-LSA-003', Category='NTLM', Severity='High',
         Title='NTLMv2 seul (LmCompatibilityLevel = 5)',
         Description='Refuse LM et NTLMv1, dont les réponses se cassent hors ligne.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_LSA, 'LmCompatibilityLevel', default=3)]),
         Target=dict(Op='eq', Value=5),
         Refs=[anssi(PA099, 'R72', 'Durcir la configuration de NTLM sur les systèmes', 'eq', 5)],
         hk=[('LmCompatibilityLevel', 'Control\\Lsa')],
         Gpo="Options de sécurité > Sécurité réseau : niveau d'authentification LAN Manager = Envoyer uniquement des réponses NTLMv2. Refuser LM et NTLM",
         Risks='Les clients ou équipements limités à NTLMv1 échoueront : observer les événements 4624 (LmPackageName) avant.'),
    dict(Id='HSF-W-LSA-004', Category='NTLM', Severity='Medium',
         Title='Condensat LM non stocké',
         Description='NoLMHash = 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_LSA, 'NoLMHash', default=1)]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi(PA099, 'R72', 'Durcir la configuration de NTLM sur les systèmes', 'eq', 1)],
         hk=[('NoLMHash', 'Control\\Lsa')],
         Gpo='Options de sécurité > Sécurité réseau : ne pas stocker de valeur de hachage de niveau LAN Manager = Activé',
         Risks='Aucun.'),
    dict(Id='HSF-W-LSA-005', Category='NTLM', Severity='Medium',
         Title='Sécurité de session NTLM minimale (NTLMv2 et chiffrement 128 bits)',
         Description='NTLMMinClientSec et NTLMMinServerSec = 537395200.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_MSV, 'NTLMMinClientSec', default=536870912), reg(P_MSV, 'NTLMMinServerSec', default=536870912)]),
         Target=dict(Op='eq', Value=537395200),
         Refs=[anssi(PA099, 'R72', 'Durcir la configuration de NTLM sur les systèmes', 'eq', 537395200)],
         hk=[('NTLMMinClientSec', 'MSV1_0'), ('NTLMMinServerSec', 'MSV1_0')],
         Gpo='Options de sécurité > Sécurité réseau : sécurité de session minimale pour les clients/serveurs NTLM = NTLMv2 et chiffrement 128 bits',
         Risks='Aucun sur un parc récent.'),
    dict(Id='HSF-W-LSA-006', Category='NTLM', Severity='Low',
         Title='Audit du trafic NTLM entrant',
         Description="L'audit NTLM prépare la restriction de NTLM en identifiant les flux qui l'utilisent encore.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_MSV, 'AuditReceivingNTLMTraffic', default=0)]),
         Target=dict(Op='eq', Value=2),
         Refs=[anssi(PA099, 'R72', 'Durcir la configuration de NTLM sur les systèmes', 'eq', 2)],
         hk=[('AuditReceivingNTLMTraffic', 'MSV1_0')],
         Gpo='Options de sécurité > Sécurité réseau : restreindre NTLM : auditer le trafic NTLM entrant = Activer l\'audit pour tous les comptes',
         Risks='Volume d\'événements dans Microsoft-Windows-NTLM/Operational.'),
    dict(Id='HSF-W-LSA-007', Category='LSA', Severity='Low',
         Title="Nombre d'ouvertures de session mises en cache limité",
         Description="Chaque session en cache laisse un vérificateur de mot de passe (DCC2) attaquable hors ligne. Le CIS fixe 4 au plus (niveau 1 sur serveur, 2 sur poste).",
         Roles=NODC,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'CachedLogonsCount', default=10)]),
         Target=dict(Op='le', Value=4),
         Refs=[], hk=[('CachedLogonsCount', 'Winlogon')],
         Gpo="Options de sécurité > Ouverture de session interactive : nombre d'ouvertures de session précédentes réalisées en utilisant le cache <= 4",
         Risks='Un portable hors réseau sans cache ne permet plus la connexion des utilisateurs absents du cache.'),
    dict(Id='HSF-W-LSA-008', Category='LSA', Severity='Low',
         Title='Pas de stockage des identifiants réseau',
         Description='DisableDomainCreds = 1 empêche le gestionnaire d\'identifiants de conserver les mots de passe réseau.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_LSA, 'DisableDomainCreds', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('DisableDomainCreds', 'Control\\Lsa')],
         Gpo="Options de sécurité > Accès réseau : ne pas autoriser le stockage de mots de passe et d'informations d'identification pour l'authentification du réseau = Activé",
         Risks='Les connexions qui reposent sur des identifiants enregistrés demanderont le mot de passe.'),
    dict(Id='HSF-W-LSA-009', Category='LSA', Severity='Medium',
         Title='Appels SAM distants réservés aux Administrateurs',
         Description="RestrictRemoteSAM limite l'énumération des comptes et groupes locaux à distance (reconnaissance de type BloodHound).",
         Roles=NODC,
         Check=dict(Type='Registry', Items=[reg(P_LSA, 'RestrictRemoteSAM', default='O:BAG:BAD:(A;;RC;;;BA)')]),
         Target=dict(Op='eq', Value='O:BAG:BAD:(A;;RC;;;BA)'),
         Refs=[], hk=[('RestrictRemoteSAM', 'Control\\Lsa')],
         Gpo='Options de sécurité > Accès réseau : restreindre les clients autorisés à effectuer des appels distants vers SAM = Administrateurs',
         Risks="Certains outils d'inventaire interrogent SAM à distance avec un compte non administrateur."),
    dict(Id='HSF-W-LSA-010', Category='LSA', Severity='Medium',
         Title="Mots de passe vides limités à l'ouverture de session console",
         Description='LimitBlankPasswordUse = 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_LSA, 'LimitBlankPasswordUse', default=1)]),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('LimitBlankPasswordUse', 'Control\\Lsa')],
         Gpo="Options de sécurité > Comptes : restreindre l'utilisation de mots de passe vides par le compte local à l'ouverture de session console = Activé",
         Risks='Aucun.'),
    dict(Id='HSF-W-KRB-001', Category='KRB', Severity='Medium',
         Title='Kerberos limité à AES (pas de DES ni RC4)',
         Description="SupportedEncryptionTypes = 2147483640 (AES128, AES256 et types futurs). Sans valeur, le système accepte RC4. Microsoft retire RC4 des contrôleurs de domaine par défaut depuis 2026.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters', 'SupportedEncryptionTypes')]),
         Target=dict(Op='bitsclear', Value=7),
         Refs=[anssi(PA099, 'R61', 'Traiter les risques spécifiques de réutilisabilité des condensats NTLM et des secrets Kerberos', 'bitsclear', 7)],
         hk=[('SupportedEncryptionTypes', 'Kerberos\\Parameters')], hk_fix={'CIS': ('eq', 2147483640)},
         Gpo='Options de sécurité > Sécurité réseau : configurer les types de chiffrement autorisés pour Kerberos = AES128, AES256, types futurs',
         Risks="Les comptes de service sans clés AES et les applications limitées à RC4 cesseront de s'authentifier : observer les événements KDCSVC 201 à 209 sur les DC."),
    dict(Id='HSF-W-KRB-002', Category='LDAP', Severity='Medium',
         Title='Signature LDAP demandée par le client',
         Description='LDAPClientIntegrity >= 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\System\\CurrentControlSet\\Services\\LDAP', 'LDAPClientIntegrity', default=1)]),
         Target=dict(Op='ge', Value=1),
         Refs=[], hk=[('LDAPClientIntegrity', 'Services\\LDAP')],
         Gpo='Options de sécurité > Sécurité réseau : conditions requises pour la signature de client LDAP = Négocier la signature (ou Exiger)',
         Risks='Aucun avec la valeur 1.'),
    dict(Id='HSF-W-CRED-001', Category='LSA', Severity='Low',
         Title="Délégation d'identifiants non exportables acceptée (Restricted Admin / Remote Credential Guard)",
         Description="AllowProtectedCreds = 1 permet les connexions RDP qui n'exposent pas d'identifiants réutilisables sur le serveur. L'ANSSI (PA-099 R63) déconseille Remote Credential Guard entre zones de confiance différentes.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\Software\\Policies\\Microsoft\\Windows\\CredentialsDelegation', 'AllowProtectedCreds', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('AllowProtectedCreds', 'CredentialsDelegation')],
         Gpo="Système > Délégation d'informations d'identification > L'hôte distant autorise la délégation d'informations d'identification non exportables = Activé",
         Risks='Aucun côté serveur.'),

    # ------------------------------------------------------------------ VBS / Credential Guard
    dict(Id='HSF-W-VBS-001', Category='VBS', Severity='High',
         Title='Sécurité basée sur la virtualisation (VBS) active',
         Description="La VBS isole des secrets et l'intégrité du noyau dans un environnement protégé par l'hyperviseur. État effectif lu dans Win32_DeviceGuard.",
         Roles=ALL,
         Check=dict(Type='Custom', Function='VbsRunning'),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi('ANSSI-ESS-MBR', '§3', 'Activer la VBS et les composants qui en dépendent', 'eq', 1, precision='Exacte', roles=['MemberServer']),
               anssi('ANSSI-ESS-DC', '§3', 'Activer la VBS et HVCI, sans Credential Guard', 'eq', 1, precision='Exacte', roles=['DomainController']),
               anssi('ANSSI-BP-039', '§2.5', 'Activation de la sécurité reposant sur la virtualisation', 'eq', 1, roles=['Workstation'])],
         hk=[('EnableVirtualizationBasedSecurity', 'DeviceGuard')],
         Gpo='Système > Device Guard > Activer la sécurité basée sur la virtualisation = Activé',
         Risks="Exige UEFI, Secure Boot et un hyperviseur compatible (virtualisation imbriquée pour une VM). Incompatible avec certains hyperviseurs tiers de poste."),
    dict(Id='HSF-W-VBS-002', Category='VBS', Severity='Medium',
         Title="Intégrité du code protégée par l'hyperviseur (HVCI) active",
         Description='Protection de l\'intégrité de la mémoire ; état effectif lu dans Win32_DeviceGuard.',
         Roles=ALL,
         Check=dict(Type='Custom', Function='HvciRunning'),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi('ANSSI-ESS-DC', '§3', "Activer la VBS et HVCI (intégrité de la mémoire)", 'eq', 1, precision='Exacte', roles=['DomainController']),
               anssi('ANSSI-ESS-MBR', '§3', 'Activer la VBS et les composants qui en dépendent', 'eq', 1, roles=['MemberServer'])],
         hk=[('HypervisorEnforcedCodeIntegrity', 'DeviceGuard')],
         Gpo='Système > Device Guard > Activer la sécurité basée sur la virtualisation : Protection de l\'intégrité du code = Activé avec verrou UEFI',
         Risks='Les pilotes incompatibles HVCI ne se chargent plus : vérifier avec l\'outil de préparation HVCI.'),
    dict(Id='HSF-W-VBS-003', Category='VBS', Severity='High',
         Title='Credential Guard : actif hors DC, inactif sur les DC',
         Description="Credential Guard isole les secrets NTLM et Kerberos de LSASS. Sur un contrôleur de domaine, il n'apporte pas de protection et n'est pas recommandé : Microsoft, le CIS et l'ANSSI attendent 0.",
         Roles=ALL,
         Check=dict(Type='Custom', Function='CredentialGuardRunning'),
         Target=dict(Op='eq', Value=1, Roles=NODC, AltForOtherRoles=0),
         Refs=[anssi('ANSSI-ESS-MBR', '§3', 'Activer la VBS et les composants qui en dépendent (Credential Guard)', 'eq', 1, precision='Exacte', roles=['MemberServer']),
               anssi('ANSSI-ESS-DC', '§3', 'Ne pas activer Credential Guard sur un contrôleur de domaine', 'eq', 0, precision='Exacte', roles=['DomainController']),
               anssi(PA099, 'R62', 'Utiliser WDCG uniquement dans une démarche de défense en profondeur', 'eq', 1, roles=['Workstation'])],
         hk=[('LsaCfgFlags', 'DeviceGuard')],
         Gpo='Système > Device Guard > Configuration de Credential Guard = Activé avec verrou UEFI (hors DC) ; Désactivé (DC)',
         Risks="Casse l'authentification NTLMv1, la délégation Kerberos non contrainte et MS-CHAPv2 sur la machine protégée."),
    dict(Id='HSF-W-VBS-004', Category='VBS', Severity='Medium',
         Title='Démarrage sécurisé UEFI (Secure Boot) actif',
         Description='Prérequis de la VBS et protection contre les bootkits.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State', 'UEFISecureBootEnabled', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi('ANSSI-ESS-MBR', '§1', 'Activer un TPM 2.0 et le démarrage UEFI Secure Boot', 'eq', 1, precision='Exacte', roles=['MemberServer']),
               anssi('ANSSI-ESS-DC', '§1', 'Activer un TPM 2.0, UEFI Secure Boot et Kernel DMA Protection', 'eq', 1, precision='Exacte', roles=['DomainController']),
               anssi('ANSSI-BP-039', '§2.5', 'Activation de la sécurité reposant sur la virtualisation', 'eq', 1, roles=['Workstation'])],
         Gpo='Réglage du micrologiciel (UEFI) ou de la VM (génération 2, modèle de démarrage sécurisé).',
         Risks="Les systèmes installés en mode BIOS hérité doivent être convertis (MBR2GPT) avant l'activation."),

    # ------------------------------------------------------------------ Réseau et résolution de noms
    dict(Id='HSF-W-NET-001', Category='NET', Severity='Medium',
         Title='LLMNR désactivé',
         Description="LLMNR permet l'empoisonnement de résolution de noms (Responder) et la capture de condensats NTLM.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_DNSC, 'EnableMulticast', default=1)]),
         Target=dict(Op='eq', Value=0),
         Refs=[], hk=[('EnableMulticast', 'DNSClient')],
         Gpo='Réseau > Client DNS > Désactiver la résolution de noms multidiffusion = Activé',
         Risks='Résolution de noms locale sans DNS impossible (rare en entreprise).'),
    dict(Id='HSF-W-NET-002', Category='NET', Severity='Medium',
         Title='NetBIOS désactivé ou restreint',
         Description="Microsoft désactive NetBIOS (0), le CIS le désactive sur les réseaux publics seulement (2).",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_DNSC, 'EnableNetbios')]),
         Target=dict(Op='in', Value=[0, 2]),
         Refs=[], hk=[('EnableNetbios', 'DNSClient')],
         Gpo='Réseau > Client DNS > Configurer les paramètres NetBIOS',
         Risks='Les applications qui résolvent encore des noms courts par NetBIOS échoueront.'),
    dict(Id='HSF-W-NET-003', Category='NET', Severity='Low',
         Title='Type de nœud NetBT = P (requêtes WINS uniquement, pas de diffusion)',
         Description='NodeType = 2.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters', 'NodeType')]),
         Target=dict(Op='eq', Value=2),
         Refs=[], hk=[('NodeType', 'NetBT')],
         Gpo='MS Security Guide > NetBT NodeType configuration = P-node',
         Risks='Aucun sans WINS.'),
    dict(Id='HSF-W-NET-004', Category='NET', Severity='Low',
         Title='Routage par la source IP refusé (IPv4 et IPv6)',
         Description='DisableIPSourceRouting = 2 pour Tcpip et Tcpip6.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters', 'DisableIPSourceRouting', default=1), reg('HKLM:\\System\\CurrentControlSet\\Services\\Tcpip6\\Parameters', 'DisableIPSourceRouting', default=0)]),
         Target=dict(Op='eq', Value=2),
         Refs=[], hk=[('DisableIPSourceRouting', 'Tcpip\\Parameters'), ('DisableIPSourceRouting', 'Tcpip6')],
         Gpo='MSS (Legacy) > DisableIPSourceRouting = Highest protection',
         Risks='Aucun.'),

    # ------------------------------------------------------------------ RDP
    dict(Id='HSF-W-RDP-001', Category='RDP', Severity='High',
         Title='Authentification au niveau du réseau (NLA) exigée pour RDP',
         Description="Sans NLA, l'écran d'ouverture de session est exposé avant authentification. Évalué seulement si RDP est activé.",
         Roles=ALL, OnlyIfRdpEnabled=True,
         Check=dict(Type='Registry', Items=[reg(P_TS, 'UserAuthentication', fallback=dict(Path=P_RDPTCP, Name='UserAuthentication'))]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi('ANSSI-ESS-MBR', 'En-tête', 'Si RDP est utilisé, laisser NLA activé', 'eq', 1, precision='Exacte', roles=['MemberServer']),
               anssi('ANSSI-ESS-AUT', 'En-tête', 'Si RDP est utilisé, laisser NLA activé', 'eq', 1, precision='Thematique', roles=['Workstation'])],
         hk=[('UserAuthentication', 'Terminal Services')],
         Gpo='Services Bureau à distance > Hôte de session > Sécurité > Requérir l\'authentification utilisateur pour les connexions à distance par NLA = Activé',
         Risks='Les clients RDP très anciens échoueront.'),
    dict(Id='HSF-W-RDP-002', Category='RDP', Severity='Medium',
         Title='Couche de sécurité RDP = TLS',
         Description='SecurityLayer = 2.',
         Roles=ALL, OnlyIfRdpEnabled=True,
         Check=dict(Type='Registry', Items=[reg(P_TS, 'SecurityLayer', fallback=dict(Path=P_RDPTCP, Name='SecurityLayer'))]),
         Target=dict(Op='eq', Value=2),
         Refs=[], hk=[('SecurityLayer', 'Terminal Services')],
         Gpo='Services Bureau à distance > Hôte de session > Sécurité > Exiger l\'utilisation d\'une couche de sécurité spécifique = SSL',
         Risks='Remplacer le certificat auto-signé par un certificat de l\'IGC interne (recommandation ANSSI).'),
    dict(Id='HSF-W-RDP-003', Category='RDP', Severity='Medium',
         Title='Chiffrement RDP de niveau élevé',
         Description='MinEncryptionLevel = 3.',
         Roles=ALL, OnlyIfRdpEnabled=True,
         Check=dict(Type='Registry', Items=[reg(P_TS, 'MinEncryptionLevel', fallback=dict(Path=P_RDPTCP, Name='MinEncryptionLevel'))]),
         Target=dict(Op='eq', Value=3),
         Refs=[], hk=[('MinEncryptionLevel', 'Terminal Services')],
         Gpo='Services Bureau à distance > Hôte de session > Sécurité > Définir le niveau de chiffrement de la connexion client = Élevé',
         Risks='Aucun.'),
    dict(Id='HSF-W-RDP-004', Category='RDP', Severity='Medium',
         Title="Bureau à distance désactivé sur les contrôleurs de domaine",
         Description="L'ANSSI demande d'administrer les DC par MMC, WinRM et PowerShell depuis des postes dédiés, sans activer RDP.",
         Roles=['DomainController'],
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server', 'fDenyTSConnections', default=1)]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi('ANSSI-ESS-DC', '§2', "Ne pas activer l'administration par Bureau à distance", 'eq', 1, precision='Exacte', roles=['DomainController'])],
         Gpo='Services Bureau à distance > Hôte de session > Connexions > Autoriser les utilisateurs à se connecter à distance = Désactivé',
         Risks='Prévoir un accès console (hyperviseur, iLO/iDRAC) et des outils MMC/PowerShell depuis les PAW Tier 0.'),
    dict(Id='HSF-W-RDP-005', Category='RDP', Severity='Low',
         Title='Client RDP : enregistrement des mots de passe interdit',
         Description='DisablePasswordSaving = 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_TS, 'DisablePasswordSaving', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi(PA099, 'R79', 'Durcir les clients de connexion distante dont les politiques de sécurité autorisent l\'usage', 'eq', 1)],
         hk=[('DisablePasswordSaving', 'Terminal Services')],
         Gpo='Services Bureau à distance > Client de connexion Bureau à distance > Ne pas autoriser l\'enregistrement des mots de passe = Activé',
         Risks='Aucun.'),

    # ------------------------------------------------------------------ WinRM
    dict(Id='HSF-W-WRM-001', Category='WINRM', Severity='High',
         Title='Service WinRM : authentification Basic et trafic non chiffré interdits',
         Description='AllowBasic = 0 et AllowUnencryptedTraffic = 0 pour le service.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_WRMS, 'AllowBasic', default=0), reg(P_WRMS, 'AllowUnencryptedTraffic', default=0)]),
         Target=dict(Op='eq', Value=0),
         Refs=[], hk=[('AllowBasic', 'WinRM\\Service'), ('AllowUnencryptedTraffic', 'WinRM\\Service')],
         Gpo='Gestion à distance de Windows > Service WinRM > Autoriser l\'authentification de base / le trafic non chiffré = Désactivé',
         Risks='Aucun avec Kerberos.'),
    dict(Id='HSF-W-WRM-002', Category='WINRM', Severity='Medium',
         Title='Client WinRM : Basic, Digest et trafic non chiffré interdits',
         Description="Sans stratégie, le client WinRM accepte Basic et Digest.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_WRMC, 'AllowBasic', default=1), reg(P_WRMC, 'AllowUnencryptedTraffic', default=0), reg(P_WRMC, 'AllowDigest', default=1)]),
         Target=dict(Op='eq', Value=0),
         Refs=[], hk=[('AllowBasic', 'WinRM\\Client'), ('AllowUnencryptedTraffic', 'WinRM\\Client'), ('AllowDigest', 'WinRM\\Client')],
         Gpo='Gestion à distance de Windows > Client WinRM > Autoriser l\'authentification de base / le trafic non chiffré = Désactivé ; Interdire l\'authentification Digest = Activé',
         Risks='Aucun avec Kerberos.'),
    dict(Id='HSF-W-WRM-003', Category='WINRM', Severity='Low',
         Title='WinRM ne stocke pas d\'identifiants RunAs',
         Description='DisableRunAs = 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_WRMS, 'DisableRunAs', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('DisableRunAs', 'WinRM\\Service')],
         Gpo='Gestion à distance de Windows > Service WinRM > Interdire à WinRM de stocker les informations d\'identification RunAs = Activé',
         Risks='Les points de terminaison JEA configurés avec RunAs devront utiliser un compte virtuel ou un gMSA.'),

    # ------------------------------------------------------------------ UAC
    dict(Id='HSF-W-UAC-001', Category='UAC', Severity='High',
         Title='Contrôle de compte d\'utilisateur (UAC) activé',
         Description='EnableLUA = 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_UAC, 'EnableLUA', default=1)]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi('ANSSI-ESS-MBR', 'En-tête', "Ne pas désactiver les fonctionnalités de sécurité natives, dont l'UAC", 'eq', 1, precision='Exacte', roles=['MemberServer'])],
         hk=[('EnableLUA', 'Policies\\System')],
         Gpo='Options de sécurité > Contrôle de compte d\'utilisateur : exécuter tous les administrateurs en mode d\'approbation d\'administrateur = Activé',
         Risks='Aucun.'),
    dict(Id='HSF-W-UAC-002', Category='UAC', Severity='Medium',
         Title='Élévation des administrateurs avec consentement sur le bureau sécurisé',
         Description='ConsentPromptBehaviorAdmin = 2.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_UAC, 'ConsentPromptBehaviorAdmin', default=5)]),
         Target=dict(Op='eq', Value=2),
         Refs=[], hk=[('ConsentPromptBehaviorAdmin', 'Policies\\System')],
         Gpo='Options de sécurité > Contrôle de compte d\'utilisateur : comportement de l\'invite d\'élévation pour les administrateurs = Demande de consentement sur le Bureau sécurisé',
         Risks='Aucun.'),
    dict(Id='HSF-W-UAC-003', Category='UAC', Severity='Medium',
         Title='Mode d\'approbation administrateur pour le compte Administrateur intégré',
         Description='FilterAdministratorToken = 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_UAC, 'FilterAdministratorToken', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('FilterAdministratorToken', 'Policies\\System')],
         Gpo='Options de sécurité > Contrôle de compte d\'utilisateur : mode Approbation administrateur pour le compte Administrateur intégré = Activé',
         Risks='Aucun.'),

    # ------------------------------------------------------------------ Journalisation
    dict(Id='HSF-W-LOG-001', Category='LOG', Severity='Medium',
         Title='Journalisation des blocs de script PowerShell',
         Description='EnableScriptBlockLogging = 1 (événement 4104).',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging', 'EnableScriptBlockLogging', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi(PB090, 'R2', 'Identifier et activer les journaux Windows utiles (annexe B.4.1)', 'eq', 1, precision='Exacte')],
         hk=[('EnableScriptBlockLogging', 'ScriptBlockLogging')],
         Gpo='Windows PowerShell > Activer la journalisation de blocs de scripts PowerShell = Activé',
         Risks="Restreindre la lecture du journal Microsoft-Windows-PowerShell/Operational : des secrets peuvent y apparaître."),
    dict(Id='HSF-W-LOG-002', Category='LOG', Severity='Medium',
         Title='Ligne de commande incluse dans les événements de création de processus',
         Description='ProcessCreationIncludeCmdLine_Enabled = 1 (événement 4688).',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit', 'ProcessCreationIncludeCmdLine_Enabled', default=0)]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi(PB090, 'R2', 'Identifier et activer les journaux Windows utiles (annexe B.4.2)', 'eq', 1, precision='Exacte')],
         hk=[('ProcessCreationIncludeCmdLine_Enabled', 'Audit')],
         Gpo='Système > Audit de création de processus > Inclure la ligne de commande dans les événements de création de processus = Activé',
         Risks='Des mots de passe passés en ligne de commande apparaîtront dans le journal Sécurité.'),
    dict(Id='HSF-W-LOG-003', Category='LOG', Severity='Medium',
         Title='Taille du journal Sécurité',
         Description="Microsoft et le CIS fixent 196 608 Ko au moins ; l'ANSSI 409 600 Ko sur les postes et 1 048 576 Ko sur les serveurs, soit environ six mois de rétention.",
         Roles=ALL,
         Check=dict(Type='Custom', Function='EventLogSizeKB', Log='Security'),
         Target=dict(Op='ge', Value=196608),
         Refs=[anssi(PB090, 'R5', 'Paramétrer le stockage local et la rétention des journaux (annexe C, tableau 3)', 'ge', 409600, precision='Exacte', roles=['Workstation']),
               anssi(PB090, 'R5', 'Paramétrer le stockage local et la rétention des journaux (annexe C, tableau 3)', 'ge', 1048576, precision='Exacte', roles=SRV)],
         hk=[('MaxSize', 'EventLog\\Security')],
         Gpo='Service Journal des événements > Sécurité > Spécifier la taille maximale du fichier journal (Ko)',
         Risks='Espace disque.'),
    dict(Id='HSF-W-LOG-004', Category='LOG', Severity='Low',
         Title='Taille des journaux Application et Système',
         Description="Microsoft et le CIS fixent 32 768 Ko au moins ; l'ANSSI 51 200 Ko.",
         Roles=ALL,
         Check=dict(Type='Custom', Function='EventLogSizeKB', Log='ApplicationSystem'),
         Target=dict(Op='ge', Value=32768),
         Refs=[anssi(PB090, 'R5', 'Paramétrer le stockage local et la rétention des journaux (annexe C, tableau 3)', 'ge', 51200, precision='Exacte')],
         hk=[('MaxSize', 'EventLog\\Application'), ('MaxSize', 'EventLog\\System')],
         Gpo='Service Journal des événements > Application et Système > Spécifier la taille maximale du fichier journal (Ko)',
         Risks='Espace disque.'),
    dict(Id='HSF-W-LOG-005', Category='LOG', Severity='Medium',
         Title="Stratégie d'audit avancée prioritaire sur la stratégie héritée",
         Description='SCENoApplyLegacyAuditPolicy = 1.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_LSA, 'SCENoApplyLegacyAuditPolicy', default=1)]),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi(PB090, 'R6', "Paramétrer les stratégies d'audit avancées des systèmes Windows", 'eq', 1)],
         hk=[('SCENoApplyLegacyAuditPolicy', 'Control\\Lsa')],
         Gpo="Options de sécurité > Audit : forcer le remplacement des paramètres de catégorie de stratégie d'audit par des paramètres de sous-catégorie = Activé",
         Risks='Aucun.'),
    dict(Id='HSF-W-LOG-006', Category='LOG', Severity='Low',
         Title='Sysmon déployé',
         Description="L'ANSSI recommande Sysmon au niveau renforcé pour une journalisation avancée et persistante.",
         Roles=ALL,
         Check=dict(Type='Custom', Function='SysmonPresent'),
         Target=None,
         Refs=[anssi(PB090, 'R7+', 'Mettre en œuvre sysmon sur les systèmes', 'eq', 1, precision='Exacte', level='Renforce')],
         Gpo='Déploiement logiciel (Sysmon et sa configuration, R8+).',
         Risks="Proscrire les agents tiers de collecte sur les ressources sensibles de l'AD (PB-090 R18) ; Sysmon est un outil Microsoft."),

    # ------------------------------------------------------------------ Antivirus
    dict(Id='HSF-W-DEF-001', Category='DEF', Severity='High',
         Title='Protection en temps réel Microsoft Defender active',
         Description="Non applicable si un autre antivirus est déclaré actif (Defender en mode passif ou désactivé par le produit tiers).",
         Roles=ALL,
         Check=dict(Type='Custom', Function='DefenderRealtime'),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('DisableRealtimeMonitoring', 'Real-Time Protection')], hk_value_override=('eq', 1),
         Gpo='Microsoft Defender Antivirus > Protection en temps réel > Désactiver la protection en temps réel = Désactivé',
         Risks='Aucun.'),
    dict(Id='HSF-W-DEF-002', Category='DEF', Severity='Medium',
         Title='Règle ASR « vol d\'identifiants depuis LSASS » en mode blocage',
         Description='Règle de réduction de la surface d\'attaque 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 = 1 (Bloquer).',
         Roles=ALL,
         Check=dict(Type='Custom', Function='AsrLsass'),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'ASR\\rules')],
         Gpo='Microsoft Defender Antivirus > Exploit Guard > Réduction de la surface d\'attaque > Configurer les règles ASR : 9e6c4e1f-... = 1',
         Risks='Faux positifs possibles avec des outils d\'administration qui ouvrent LSASS : passer d\'abord en mode audit (2).'),

    # ------------------------------------------------------------------ Système
    dict(Id='HSF-W-SYS-001', Category='SYS', Severity='Critical',
         Title='Version de Windows supportée par Microsoft',
         Description="Une version hors support ne reçoit plus de correctifs de sécurité. Table de cycle de vie dans le catalogue (Lifecycle), à tenir à jour.",
         Roles=ALL,
         Check=dict(Type='Custom', Function='OsSupported'),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi(PA099, 'R16', 'Procéder aux montées de versions Windows des systèmes du Tier 0', 'eq', 1, tier0=True),
               manual('Microsoft', 'MS-LIFECYCLE', 'Lifecycle', 'Fin de support étendu', 'eq', 1, nature='AvisEditeur')],
         Gpo='Migration vers une version supportée (ou souscription ESU, à documenter en dérogation).',
         Risks='Projet de migration applicative.'),
    dict(Id='HSF-W-SYS-002', Category='SYS', Severity='High',
         Title='Correctifs de sécurité récents',
         Description="Âge du dernier correctif installé (Win32_QuickFixEngineering), comparé au seuil de la fiche de mission (Thresholds.MaxDaysSinceLastUpdate, 45 jours par défaut).",
         Roles=ALL,
         Check=dict(Type='Custom', Function='DaysSinceLastUpdate'),
         Target=dict(Op='le', Value='Threshold:MaxDaysSinceLastUpdate'),
         Refs=[anssi(PA099, 'R17', 'Assurer un MCS réactif des systèmes du Tier 0', 'le', 'Threshold:MaxDaysSinceLastUpdate', tier0=True),
               anssi('ANSSI-ESS-MBR', 'En-tête', 'Mettre à jour le serveur avant sa connexion au réseau de production', 'le', 'Threshold:MaxDaysSinceLastUpdate', roles=['MemberServer'])],
         Gpo='Windows Update / WSUS : vérifier l\'approbation et l\'installation des cumulatifs mensuels.',
         Risks='Redémarrage.'),
    dict(Id='HSF-W-SYS-003', Category='SYS', Severity='High',
         Title="Spouleur d'impression arrêté et désactivé sur les contrôleurs de domaine",
         Description="Le spouleur d'un DC permet de forcer son authentification vers une machine de l'attaquant (PrinterBug) et a porté PrintNightmare.",
         Roles=['DomainController'],
         Check=dict(Type='Custom', Function='SpoolerDisabled'),
         Target=dict(Op='eq', Value=1),
         Refs=[manual('Microsoft', 'MS-MDI', 'Print spooler', 'Désactiver le service Spouleur sur les contrôleurs de domaine', 'eq', 1, nature='AvisEditeur', roles=['DomainController']),
               manual('CIS', 'CIS-WS2025', '5.1.1, 5.1.2', 'Print Spooler (Spooler) (DC only) = Disabled', 'eq', 1, roles=['DomainController'], level='L1')],
         Gpo='Paramètres de sécurité > Services système > Spouleur d\'impression = Désactivé',
         Risks="Plus d'impression ni de publication d'imprimantes depuis le DC (sans usage normal)."),
    dict(Id='HSF-W-SYS-004', Category='SYS', Severity='Medium',
         Title='Volume système chiffré par BitLocker',
         Description="L'ANSSI demande le chiffrement BitLocker des disques système et de données des serveurs ; Ataraxie l'attend aussi sur les postes.",
         Roles=ALL,
         Check=dict(Type='Custom', Function='BitLockerOsVolume'),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi('ANSSI-ESS-MBR', '§3', 'Chiffrer les disques système et de données avec BitLocker', 'eq', 1, precision='Exacte', roles=['MemberServer']),
               anssi('ANSSI-ESS-DC', '§3', 'Chiffrer les disques système et de données avec BitLocker', 'eq', 1, precision='Exacte', roles=['DomainController'])],
         Gpo='Chiffrement de lecteur BitLocker > Lecteurs du système d\'exploitation, puis activation (manage-bde) avec protecteur TPM et sauvegarde de la clé dans AD.',
         Risks='Sauvegarder les clés de récupération avant activation ; sur VM, vTPM requis.'),
    dict(Id='HSF-W-SYS-005', Category='SYS', Severity='High',
         Title='Pare-feu Windows actif sur tous les profils',
         Description='État effectif (Get-NetFirewallProfile -PolicyStore ActiveStore).',
         Roles=ALL,
         Check=dict(Type='Custom', Function='FirewallEnabled'),
         Target=dict(Op='eq', Value=1),
         Refs=[anssi('ANSSI-ESS-MBR', 'En-tête', 'Ne pas désactiver le pare-feu Windows Defender', 'eq', 1, precision='Exacte', roles=['MemberServer']),
               anssi('ANSSI-ESS-DC', '§2', 'Garder le pare-feu actif, règles MMC limitées aux postes d\'administration', 'eq', 1, precision='Exacte', roles=['DomainController'])],
         hk=[('EnableFirewall', 'DomainProfile'), ('EnableFirewall', 'PrivateProfile'), ('EnableFirewall', 'PublicProfile')],
         Gpo='Pare-feu Windows Defender avec fonctions avancées de sécurité > Propriétés > État du pare-feu = Activé (domaine, privé, public)',
         Risks='Recenser les flux entrants légitimes avant activation.'),
    dict(Id='HSF-W-SYS-006', Category='SYS', Severity='Medium',
         Title='Pare-feu : connexions entrantes bloquées par défaut',
         Description='DefaultInboundAction = Block sur les profils domaine et privé (état effectif).',
         Roles=ALL,
         Check=dict(Type='Custom', Function='FirewallInboundBlock'),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('DefaultInboundAction', 'DomainProfile'), ('DefaultInboundAction', 'PrivateProfile')],
         Gpo='Pare-feu Windows Defender > Propriétés > Connexions entrantes = Bloquer (par défaut)',
         Risks='Recenser les flux entrants légitimes avant activation.'),
    dict(Id='HSF-W-SYS-007', Category='SYS', Severity='Low',
         Title='Exécution automatique (AutoRun) désactivée',
         Description='NoAutorun = 1 et NoDriveTypeAutoRun = 255.',
         Roles=ALL,
         Check=dict(Type='Custom', Function='AutorunDisabled'),
         Target=dict(Op='eq', Value=1),
         Refs=[], hk=[('NoAutorun', 'Explorer'), ('NoDriveTypeAutoRun', 'Explorer')], hk_value_override=('eq', 1),
         Gpo="Stratégies d'exécution automatique > Désactiver l'exécution automatique = Activé (tous les lecteurs) ; Comportement par défaut d'AutoRun = Ne pas exécuter",
         Risks='Aucun.'),
    dict(Id='HSF-W-SYS-008', Category='SYS', Severity='Medium',
         Title='Moteur Windows PowerShell 2.0 absent',
         Description="PowerShell 2.0 contourne la journalisation des blocs de script et AMSI. Microsoft l'a retiré de Windows 11 24H2 et Windows Server 2025.",
         Roles=ALL,
         Check=dict(Type='Custom', Function='PowerShellV2Absent'),
         Target=dict(Op='eq', Value=1),
         Refs=[],
         Gpo='Désinstaller la fonctionnalité MicrosoftWindowsPowerShellV2Root (poste) ou PowerShell-V2 (serveur).',
         Risks='Les scripts qui forcent -Version 2 échoueront.'),
    # Ajouts de durcissement Ataraxie (Extra) : hors référentiels, évalués au niveau Maximal seulement.
    dict(Id='HSF-W-NTLM-005', Category='NTLM', Severity='Low', Extra=True,
         Title='Trafic NTLM sortant refusé',
         Description="Bonne pratique Ataraxie : refuser NTLM vers les serveurs distants impose Kerberos et empêche le relais ou la capture d'empreintes NTLM. Le CIS demande seulement de l'auditer.",
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg(P_MSV, 'RestrictSendingNTLMTraffic', default=0)]),
         Target=dict(Op='eq', Value=2),
         Refs=[],
         Gpo='Sécurité réseau : restreindre NTLM : trafic NTLM sortant vers des serveurs distants = Refuser tout',
         Risks="Les accès aux serveurs qui n'acceptent que NTLM échouent : passer d'abord par la valeur Auditer tout et lire le journal NTLM."),
    dict(Id='HSF-W-LOG-007', Category='LOG', Severity='Low', Extra=True,
         Title='Sysmon installé et actif',
         Description='Bonne pratique Ataraxie : Sysmon (Sysinternals) journalise les créations de processus, les connexions réseau et les chargements de pilotes, bien au-delà de la stratégie d\'audit.',
         Roles=ALL,
         Check=dict(Type='Registry', Items=[reg('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SysmonDrv', 'Start', default=4)]),
         Target=dict(Op='le', Value=3),
         Refs=[],
         Gpo='Déployer Sysmon avec une configuration éprouvée et collecter son journal (Microsoft-Windows-Sysmon/Operational).',
         Risks='Volume de journaux : filtrer par la configuration Sysmon et dimensionner la collecte.'),
]

# Sous-catégories d'audit : (Id, GUID, nom anglais, sévérité, rôles, attendu ANSSI par rôle ou None)
AUDIT = [
    ('HSF-W-AUD-001', '{0CCE923F-69AE-11D9-BED3-505054503030}', 'Credential Validation', 'Validation des informations d\'identification', 'Medium', ALL,
     [('SuccessAndFailure', NODC), ('Failure', ['DomainController'])],
     "Annexe D, tableau 4 ; note a : sur un DC, ne pas journaliser les succès sauf exception."),
    ('HSF-W-AUD-002', '{0CCE9242-69AE-11D9-BED3-505054503030}', 'Kerberos Authentication Service', 'Service d\'authentification Kerberos', 'Medium', ['DomainController'],
     [('SuccessAndFailure', ['DomainController'])], None),
    ('HSF-W-AUD-003', '{0CCE9240-69AE-11D9-BED3-505054503030}', 'Kerberos Service Ticket Operations', 'Opérations de ticket de service Kerberos', 'Medium', ['DomainController'],
     [('SuccessAndFailure', ['DomainController'])], None),
    ('HSF-W-AUD-004', '{0CCE9215-69AE-11D9-BED3-505054503030}', 'Logon', 'Ouverture de session', 'Medium', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-005', '{0CCE921B-69AE-11D9-BED3-505054503030}', 'Special Logon', 'Ouverture de session spéciale', 'Medium', ALL,
     [('Success', ALL)], None),
    ('HSF-W-AUD-006', '{0CCE9217-69AE-11D9-BED3-505054503030}', 'Account Lockout', 'Verrouillage du compte', 'Low', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-007', '{0CCE922B-69AE-11D9-BED3-505054503030}', 'Process Creation', 'Création du processus', 'Medium', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-008', '{0CCE9237-69AE-11D9-BED3-505054503030}', 'Security Group Management', 'Gestion des groupes de sécurité', 'Medium', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-009', '{0CCE9235-69AE-11D9-BED3-505054503030}', 'User Account Management', 'Gestion des comptes d\'utilisateur', 'Medium', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-010', '{0CCE9236-69AE-11D9-BED3-505054503030}', 'Computer Account Management', 'Gestion des comptes d\'ordinateur', 'Low', ['DomainController'],
     [('SuccessAndFailure', ['DomainController'])], None),
    ('HSF-W-AUD-011', '{0CCE923C-69AE-11D9-BED3-505054503030}', 'Directory Service Changes', 'Modifications du service d\'annuaire', 'Medium', ['DomainController'],
     [('SuccessAndFailure', ['DomainController'])], None),
    ('HSF-W-AUD-012', '{0CCE922F-69AE-11D9-BED3-505054503030}', 'Audit Policy Change', 'Modification de la stratégie d\'audit', 'Medium', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-013', '{0CCE9230-69AE-11D9-BED3-505054503030}', 'Authentication Policy Change', 'Modification de la stratégie d\'authentification', 'Low', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-014', '{0CCE9228-69AE-11D9-BED3-505054503030}', 'Sensitive Privilege Use', 'Utilisation de privilèges sensibles', 'Low', ALL,
     None, "L'ANSSI (PB-090, annexe D) recommande au contraire de ne pas auditer cette sous-catégorie, pour le volume d'événements : aucune référence ANSSI n'est donc portée."),
    ('HSF-W-AUD-015', '{0CCE9245-69AE-11D9-BED3-505054503030}', 'Removable Storage', 'Stockage amovible', 'Low', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-016', '{0CCE9211-69AE-11D9-BED3-505054503030}', 'Security System Extension', 'Extension du système de sécurité', 'Medium', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-017', '{0CCE9212-69AE-11D9-BED3-505054503030}', 'System Integrity', 'Intégrité du système', 'Low', ALL,
     [('SuccessAndFailure', ALL)], None),
    ('HSF-W-AUD-018', '{0CCE9224-69AE-11D9-BED3-505054503030}', 'File Share', 'Partage de fichiers', 'Low', ALL,
     [('SuccessAndFailure', ALL)], None),
]

LIFECYCLE = [
    # Fin du support étendu (serveurs, LTSC) ou fin de service de la version (Windows 10/11 Entreprise).
    # Les entrées sont lues dans l'ordre : la première qui correspond (build, type, édition) s'applique.
    # Dates relevées le 2026-11-24 sur https://learn.microsoft.com/lifecycle : à tenir à jour.
    dict(Build=9600, Name='Windows Server 2012 R2 / Windows 8.1', EndOfSupport='2023-10-10', ProductType='Any'),
    dict(Build=14393, Name='Windows 10 Entreprise LTSB 2016', EndOfSupport='2026-10-13', ProductType='Workstation', EditionPattern='EnterpriseS'),
    dict(Build=14393, Name='Windows Server 2016', EndOfSupport='2027-01-12', ProductType='Server'),
    dict(Build=17763, Name='Windows 10 Entreprise LTSC 2019', EndOfSupport='2029-01-09', ProductType='Workstation', EditionPattern='EnterpriseS'),
    dict(Build=17763, Name='Windows Server 2019', EndOfSupport='2029-01-09', ProductType='Server'),
    dict(Build=19044, Name='Windows 10 Entreprise LTSC 2021', EndOfSupport='2027-01-12', ProductType='Workstation', EditionPattern='EnterpriseS'),
    dict(Build=19044, Name='Windows 10 21H2', EndOfSupport='2024-06-11', ProductType='Workstation'),
    dict(Build=19045, Name='Windows 10 22H2', EndOfSupport='2025-10-14', ProductType='Workstation'),
    dict(Build=20348, Name='Windows Server 2022', EndOfSupport='2031-10-14', ProductType='Server'),
    dict(Build=22621, Name='Windows 11 22H2 (Entreprise)', EndOfSupport='2025-10-14', ProductType='Workstation'),
    dict(Build=22631, Name='Windows 11 23H2 (Entreprise)', EndOfSupport='2026-11-10', ProductType='Workstation'),
    dict(Build=26100, Name='Windows 11 Entreprise LTSC 2024', EndOfSupport='2029-10-09', ProductType='Workstation', EditionPattern='EnterpriseS'),
    dict(Build=26100, Name='Windows 11 24H2 (Entreprise)', EndOfSupport='2027-10-12', ProductType='Workstation'),
    dict(Build=26100, Name='Windows Server 2025', EndOfSupport='2034-11-14', ProductType='Server'),
    dict(Build=26200, Name='Windows 11 25H2 (Entreprise)', EndOfSupport='2028-10-10', ProductType='Workstation'),
]


# ---------------------------------------------------------------------------------------------
def load_lists(folder):
    data = {}
    for key, fn in HK_LISTS.items():
        with open(os.path.join(folder, fn), encoding='utf-8-sig') as fh:
            data[key] = list(csv.DictReader(fh))
    return data


def op_from_hk(op):
    return {'=': 'eq', '>=': 'ge', '<=': 'le', '<=!0': 'le_nonzero', '!=': 'ne', '>=!0': 'ge'}.get(op, 'eq')


def parse_value(v):
    v = v.strip()
    try:
        return int(v)
    except ValueError:
        return v


def roles_for(listkey, name):
    if listkey == 'MS-WS2025-MBR':
        return ['MemberServer']
    if listkey == 'MS-WS2025-DC':
        return ['DomainController']
    if listkey in ('MS-W11', 'CIS-W11'):
        return ['Workstation']
    n = name.lower()
    if '(dc only)' in n or '(dc)' in n:
        return ['DomainController']
    if '(ms only)' in n or '(member)' in n:
        return ['MemberServer']
    return ['MemberServer', 'DomainController']


def clean_title(name):
    for s in [' (DC only)', ' (MS only)', ' (Member)', ' (DC)', ' (Policy)']:
        name = name.replace(s, '')
    return name.strip()


def match_rows(rows, key):
    kind, arg = key
    out = []
    for r in rows:
        if kind == 'auditpol':
            if r['Method'] == 'auditpol' and r['MethodArgument'].upper() == arg.upper():
                out.append(r)
        elif kind == 'accesschk':
            if r['Method'] == 'accesschk' and r['MethodArgument'] == arg:
                out.append(r)
        elif kind == 'localaccount':
            if r['Method'] == 'localaccount' and r['MethodArgument'] == arg:
                out.append(r)
        else:
            if r['RegistryItem'] == kind and arg.lower() in r['RegistryPath'].lower() and r['Method'] in ('Registry', 'RegistryList'):
                out.append(r)
    return out


def sid_list(value):
    sids = []
    for part in [p.strip() for p in value.split(';') if p.strip()]:
        if part not in SID:
            raise SystemExit('SID inconnu pour ' + part)
        sids.append(SID[part])
    return sids


def build_refs(lists, rule, hk_keys, override=None, audit=False, right=None):
    """Assemble les références Microsoft et CIS d'une règle à partir des listes HardeningKitty."""
    refs = []
    for listkey in ['MS-WS2025-MBR', 'MS-WS2025-DC', 'MS-W11', 'CIS-WS2025', 'CIS-W11']:
        found = []
        for key in hk_keys:
            found.extend(match_rows(lists[listkey], key))
        if not found:
            continue
        # Une référence par groupe de rôles et de valeur
        groups = {}
        for r in found:
            roles = tuple(roles_for(listkey, r['Name']))
            if audit:
                op, val = 'includes', AUDIT_VALUES[r['RecommendedValue']]
            elif right:
                deny = right.startswith('SeDeny')
                op, val = ('contains' if deny else 'subsetof'), sid_list(r['RecommendedValue'])
            elif override:
                op, val = override
            else:
                op, val = op_from_hk(r['Operator']), parse_value(r['RecommendedValue'])
            k = (roles, op, repr(val))
            g = groups.setdefault(k, dict(roles=list(roles), op=op, val=val, ids=[], titles=[], level=r.get('Filter', '')))
            if listkey.startswith('CIS'):
                if r['ID'] not in g['ids']:
                    g['ids'].append(r['ID'])
            t = clean_title(r['Name'])
            if t not in g['titles']:
                g['titles'].append(t)
        source = 'Microsoft' if listkey.startswith('MS') else 'CIS'
        doc = {'MS-WS2025-MBR': 'MS-WS2025', 'MS-WS2025-DC': 'MS-WS2025', 'MS-W11': 'MS-W11', 'CIS-WS2025': 'CIS-WS2025', 'CIS-W11': 'CIS-W11'}[listkey]
        for g in groups.values():
            ref = dict(Source=source, Doc=doc, Nature='Recommandation', Precision='Exacte',
                       Title=' ; '.join(g['titles']), Op=g['op'], Value=g['val'], Roles=g['roles'])
            if source == 'CIS':
                ref['Id'] = ', '.join(g['ids'])
                lvl = g['level'] or 'L1'
                ref['Level'] = lvl
            else:
                ref['Id'] = ' ; '.join(g['titles'])
            refs.append(ref)
    # Fusion des références Microsoft membre et DC identiques
    merged = []
    for ref in refs:
        twin = next((m for m in merged if m['Source'] == ref['Source'] and m['Doc'] == ref['Doc'] and m['Id'] == ref['Id']
                     and m['Op'] == ref['Op'] and repr(m['Value']) == repr(ref['Value']) and m.get('Level') == ref.get('Level')), None)
        if twin:
            for role in ref['Roles']:
                if role not in twin['Roles']:
                    twin['Roles'].append(role)
        else:
            merged.append(ref)
    return merged


def ps(v, indent=0):
    """Sérialise une valeur Python en syntaxe de fichier de données PowerShell (.psd1)."""
    pad = '    ' * indent
    if v is None:
        return '$null'
    if isinstance(v, bool):
        return '$true' if v else '$false'
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return "'" + v.replace("'", "''") + "'"
    if isinstance(v, (list, tuple)):
        if not v:
            return '@()'
        if all(isinstance(x, (str, int)) for x in v):
            return '@(' + ', '.join(ps(x) for x in v) + ')'
        inner = '\n'.join(pad + '    ' + ps(x, indent + 1) for x in v)
        return '@(\n' + inner + '\n' + pad + ')'
    if isinstance(v, dict):
        if not v:
            return '@{}'
        lines = []
        for k, x in v.items():
            # Une clé qui n'est pas un identifiant simple (ANSSI-PA-099) doit être citée, sinon le .psd1 est illisible.
            key = k if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', k) else ps(k)
            lines.append(pad + '    ' + key + ' = ' + ps(x, indent + 1))
        return '@{\n' + '\n'.join(lines) + '\n' + pad + '}'
    raise TypeError(type(v))


# Libellés des catégories, dans l'ordre de présentation (assistant interactif et rapport)
CATEGORIES = {
    'LAPS': 'LAPS (mot de passe de l\'administrateur local)',
    'ADMIN': 'Administrateurs locaux et droits de connexion',
    'SMB': 'SMB (signature, SMBv1)',
    'LSA': 'Protection LSA et identifiants',
    'NTLM': 'NTLM et LM',
    'KRB': 'Kerberos',
    'LDAP': 'Signature LDAP',
    'VBS': 'VBS, HVCI et Credential Guard',
    'NET': 'Résolution de noms et routage',
    'RDP': 'Bureau à distance',
    'WINRM': 'WinRM',
    'UAC': 'Contrôle de compte d\'utilisateur',
    'LOG': 'Journaux d\'événements',
    'AUDIT': 'Stratégie d\'audit avancée',
    'DEF': 'Microsoft Defender',
    'SYS': 'Système (support, correctifs, BitLocker, pare-feu)',
}


def main():
    folder, out = sys.argv[1], sys.argv[2]
    lists = load_lists(folder)
    rules = []
    for spec in RULES:
        spec = dict(spec)
        hk = spec.pop('hk', [])
        override = spec.pop('hk_value_override', None)
        fix = spec.pop('hk_fix', {})
        refs = list(spec.pop('Refs', []))
        right = spec['Check'].get('Right') if spec['Check']['Type'] == 'UserRight' else None
        generated = build_refs(lists, spec, hk, override=override, right=right)
        for r in generated:
            if r['Source'] in fix:
                r['Op'], r['Value'] = fix[r['Source']]
                r['Note'] = "Opérateur corrigé : la liste source compare avec <=, ce qui accepterait RC4 seul."
        refs += generated
        # Restreint les références aux rôles de la règle
        kept = []
        for r in refs:
            if 'Roles' in r:
                r['Roles'] = [x for x in r['Roles'] if x in spec['Roles']]
                if not r['Roles']:
                    continue
            kept.append(r)
        spec['References'] = kept
        spec['Remediation'] = dict(Gpo=spec.pop('Gpo'), Risks=spec.pop('Risks'))
        spec['ExceptionsAllowed'] = spec['Severity'] != 'Critical'
        spec['Version'] = '1.0'
        rules.append(spec)
    for rid, guid, en, fr, sev, roles, anssi_exp, note in AUDIT:
        refs = build_refs(lists, None, [('auditpol', guid)], audit=True)
        if anssi_exp:
            for val, rroles in anssi_exp:
                rr = [x for x in rroles if x in roles]
                if rr:
                    refs.append(anssi(PB090, 'R6', "Paramétrer les stratégies d'audit avancées (annexe D, tableau 4)", 'includes', val, precision='Exacte', roles=rr,
                                      note=note if (note and 'DomainController' in rr) else None))
        refs = [dict(r, Roles=[x for x in r.get('Roles', roles) if x in roles]) for r in refs]
        refs = [r for r in refs if r['Roles']]
        desc = "Sous-catégorie d'audit avancé « " + fr + " » (" + en + ")."
        if note and not anssi_exp:
            desc += ' ' + note
        rules.append(dict(Id=rid, Version='1.0', Category='AUDIT', Severity=sev,
                          Title="Audit : " + fr, Description=desc, Roles=roles,
                          Check=dict(Type='AuditPolicy', Guid=guid, Subcategory=en),
                          Target=dict(Op='includes', Value='Success'),
                          References=refs,
                          Remediation=dict(Gpo="Configuration de stratégie d'audit avancée > " + fr, Risks="Volume d'événements ; dimensionner le journal Sécurité."),
                          ExceptionsAllowed=True))
    for r in rules:
        if r.get('Target') is None:
            r.pop('Target', None)
    missing = {r['Category'] for r in rules} - set(CATEGORIES)
    assert not missing, 'catégories sans libellé : %s' % missing
    catalog = dict(SchemaVersion='1.0', CatalogVersion='0.1.1', Platform='Windows',
                   Generated=datetime.date.today().isoformat(),
                   Sources=dict(HardeningKitty='https://github.com/scipag/HardeningKitty (listes de constats, licence MIT)',
                                Notice="Valeurs Microsoft et CIS relevées automatiquement ; références ANSSI saisies et qualifiées (Exacte ou Thematique)."),
                   Documents=DOCUMENTS, Lifecycle=LIFECYCLE,
                   Categories=CATEGORIES, CategoryOrder=[c for c in CATEGORIES if c in {r['Category'] for r in rules}],
                   Rules=rules)
    text = '# Catalogue de règles Ataraxie - Windows. Fichier généré par Tools/gen_windows_catalog.py : ne pas modifier à la main.\n' + ps(catalog) + '\n'
    with open(out, 'w', encoding='utf-8-sig', newline='\r\n') as fh:
        fh.write(text)
    ids = [r['Id'] for r in rules]
    assert len(ids) == len(set(ids)), 'identifiants en double'
    print(len(rules), 'règles écrites dans', out)
    by = {}
    for r in rules:
        for ref in r['References']:
            by[ref['Source']] = by.get(ref['Source'], 0) + 1
    print('références par source :', by)


if __name__ == '__main__':
    main()
