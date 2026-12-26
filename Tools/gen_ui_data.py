#!/usr/bin/env python3
"""Données de l'interface graphique (ui/hsf-data.js), extraites des deux catalogues de règles.

Usage : python3 -I Tools/gen_ui_data.py [dossier du dépôt] [fichier de sortie]
À relancer après toute modification d'un catalogue ; les tests Linux vérifient que le fichier est à jour.
"""
import json
import os
import re
import shlex
import sys

# Libellés grand public des familles de contrôles (le catalogue garde ses libellés techniques).
PLAIN = {
    'linux': {
        'SSH': 'Accès à distance par SSH',
        'ACC': 'Comptes et mots de passe',
        'SUDO': "Droits d'administration délégués (sudo)",
        'KRN': 'Noyau du système',
        'NET': 'Réseau et pare-feu',
        'FS': 'Disques, partitions et clés USB',
        'SVC': 'Services inutiles ou dangereux',
        'LOG': 'Journaux et traçabilité',
        'MAC': 'Cloisonnement des programmes (SELinux, AppArmor)',
        'BOOT': 'Démarrage de la machine',
        'UPD': 'Mises à jour et sources de logiciels',
        'INT': 'Intégrité des fichiers système',
        'CRY': 'Chiffrement',
        'DOCKER': 'Conteneurs Docker',
    },
    'windows': {
        'LAPS': "Mot de passe de l'administrateur local",
        'ADMIN': 'Comptes administrateurs et droits de connexion',
        'SMB': 'Partage de fichiers',
        'LSA': 'Protection des identifiants en mémoire',
        'NTLM': 'Ancien protocole d’authentification NTLM',
        'KRB': 'Authentification Kerberos',
        'LDAP': "Échanges avec l'annuaire (LDAP)",
        'VBS': 'Protections matérielles (Credential Guard)',
        'NET': 'Réseau et résolution de noms',
        'RDP': 'Bureau à distance',
        'WINRM': 'Administration à distance (WinRM)',
        'UAC': 'Contrôle des élévations de droits',
        'LOG': 'Journaux d’événements',
        'AUDIT': "Stratégie d'audit",
        'DEF': 'Antivirus et règles de protection',
        'SYS': 'Système à jour, chiffrement du disque, pare-feu',
    },
}
SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info']
LEVELS = ['essentiel', 'standard', 'renforce', 'eleve', 'maximal']


def ref_level(source, level):
    """Niveau de durcissement à partir duquel une référence compte (mêmes règles que les scripts)."""
    lv = (level or '').lower()
    if source == 'ANSSI':
        return {'renforce': 3, 'eleve': 4}.get(lv, 2)
    if source == 'CIS':
        parts = [x.strip() for x in lv.split('|') if x.strip()] or ['l1']
        return min({'l2': 3, 'ng': 4}.get(x, 2) for x in parts)
    return 2


def rule_level(extra, refs):
    """Plus petit niveau où le durcissement retient la règle : Maximal pour un ajout, sinon la référence la moins exigeante."""
    if extra:
        return 'maximal'
    if not refs:
        return 'standard'
    return LEVELS[min(ref_level(s, l) for s, l in refs) - 1]


def parse_psd1(text):
    """Lit un fichier de données PowerShell (langage restreint : tables, tableaux, chaînes, nombres)."""
    toks = re.findall(r"#[^\n]*|'(?:[^']|'')*'|@\{|@\(|[{}()=;,]|\$\w+|[^\s{}()=;,#']+|\n", text)
    toks = [t for t in toks if not t.startswith('#')]
    pos = 0

    def skip():
        nonlocal pos
        while pos < len(toks) and toks[pos] in ('\n', ';', ','):
            pos += 1

    def value():
        nonlocal pos
        skip()
        t = toks[pos]
        pos += 1
        if t == '@{':
            d = {}
            while True:
                skip()
                if toks[pos] == '}':
                    pos += 1
                    return d
                k = toks[pos]
                pos += 1
                k = k[1:-1].replace("''", "'") if k.startswith("'") else k
                assert toks[pos] == '=', 'clé sans « = » : ' + k
                pos += 1
                d[k] = value()
        if t == '@(':
            a = []
            while True:
                skip()
                if toks[pos] == ')':
                    pos += 1
                    return a
                a.append(value())
        if t.startswith("'"):
            return t[1:-1].replace("''", "'")
        if t in ('$true', '$false', '$null'):
            return {'$true': True, '$false': False, '$null': None}[t]
        return int(t) if re.fullmatch(r'-?\d+', t) else t

    return value()


def windows(root):
    path = os.path.join(root, 'Windows', 'Rules', 'HSF.Windows.Rules.psd1')
    cat = parse_psd1(open(path, encoding='utf-8-sig').read())
    rules = []
    for r in cat['Rules']:
        extra = bool(r.get('Extra'))
        pairs = [(x['Source'], x.get('Level', '')) for x in r.get('References', [])]
        # Niveau et rôles de chaque référence : l'interface retrouve le calcul du script pour le rôle de la machine.
        rl = sorted({(ref_level(x['Source'], x.get('Level', '')), ','.join(x.get('Roles', []))) for x in r.get('References', [])})
        rules.append(dict(id=r['Id'], cat=r['Category'], sev=r['Severity'], title=r['Title'], desc=r.get('Description', ''),
                          extra=extra, roles=r.get('Roles', []), lvl=rule_level(extra, pairs),
                          rl=[[a, b.split(',') if b else []] for a, b in rl],
                          refs=sorted({x['Source'] for x in r.get('References', [])})))
    return dict(categories=[dict(code=c, label=PLAIN['windows'][c], tech=cat['Categories'][c]) for c in cat['CategoryOrder']],
                referentials=['ANSSI', 'Microsoft', 'CIS'], rules=rules)


def linux(root):
    path = os.path.join(root, 'Linux', 'rules', 'hsf-linux-rules.sh')
    cats, rules = [], []
    for line in open(path, encoding='utf-8'):
        if line.startswith('hsf_category '):
            code, label = shlex.split(line)[1:3]
            cats.append(dict(code=code, label=PLAIN['linux'][code], tech=label))
        elif line.startswith('hsf_rule '):
            w = shlex.split(line)
            rules.append(dict(id=w[1], cat=w[2], sev=w[3], title=w[5], desc=w[6], extra=False, roles=[], refs=[], pairs=[]))
        elif line.startswith('hsf_ref '):
            w = shlex.split(line)
            src = w[1]
            rules[-1]['pairs'].append((src, w[6]))
            if src not in rules[-1]['refs']:
                rules[-1]['refs'].append(src)
        elif line.strip() == 'hsf_extra':
            rules[-1]['extra'] = True
    for r in rules:
        r['refs'].sort()
        r['lvl'] = rule_level(r['extra'], r.pop('pairs'))
    return dict(categories=cats, referentials=['ANSSI', 'CIS', 'STIG'], rules=rules)


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data = dict(severities=SEVERITIES, levels=LEVELS, windows=windows(root), linux=linux(root))
    for osname in ('windows', 'linux'):
        known = {c['code'] for c in data[osname]['categories']}
        assert all(r['cat'] in known for r in data[osname]['rules']), 'catégorie inconnue (%s)' % osname
        assert all(r['sev'] in SEVERITIES for r in data[osname]['rules']), 'sévérité inconnue (%s)' % osname
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(root, 'ui', 'hsf-data.js')
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('// Généré par Tools/gen_ui_data.py à partir des catalogues de règles. Ne pas modifier à la main.\n')
        f.write('window.HSF_DATA = ' + json.dumps(data, ensure_ascii=False, indent=1) + ';\n')
    print('%s : %d règles Windows, %d règles Linux' % (out, len(data['windows']['rules']), len(data['linux']['rules'])))


if __name__ == '__main__':
    main()
