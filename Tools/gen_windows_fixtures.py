#!/usr/bin/env python3
"""
Génère les instantanés de test Windows (Windows/Tests/Fixtures) au format exact du collecteur :
un serveur membre durci, un poste faible et un contrôleur de domaine. Les tests Pester évaluent
ces instantanés hors ligne (-FromSnapshot), sans Windows ni Active Directory.

Usage : python3 gen_windows_fixtures.py <catalogue .psd1 ignoré> <dossier de sortie>
"""
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('gen', os.path.join(HERE, 'gen_windows_catalog.py'))
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

EXTRA = [
    'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS|BackupDirectory',
    'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS|AdministratorAccountName',
    'HKLM:\\SOFTWARE\\Microsoft\\Policies\\LAPS|BackupDirectory',
    'HKLM:\\SOFTWARE\\Microsoft\\Policies\\LAPS|AdministratorAccountName',
    'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\LAPS\\Config|BackupDirectory',
    'HKLM:\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd|AdmPwdEnabled',
    'HKLM:\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd|AdminAccountName',
    'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\GPExtensions\\{D76B9641-3288-4f75-942D-087DE603E3EA}|DllName',
    'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server|fDenyTSConnections',
    'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services|fDenyTSConnections',
    'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\Security|MaxSize',
    'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\Application|MaxSize',
    'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\System|MaxSize',
    'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security|MaxSize',
    'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application|MaxSize',
    'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\System|MaxSize',
    'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules|9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2',
    'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer|NoAutorun',
    'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer|NoDriveTypeAutoRun',
]


def registry_items():
    items = []
    for r in gen.RULES:
        c = r['Check']
        if c['Type'] == 'Registry':
            for i in c['Items']:
                items.append('%s|%s' % (i['Path'], i['Name']))
                if 'Fallback' in i:
                    items.append('%s|%s' % (i['Fallback']['Path'], i['Fallback']['Name']))
            if 'OnlyIf' in c:
                items.append('%s|%s' % (c['OnlyIf']['Path'], c['OnlyIf']['Name']))
    seen, out = set(), []
    for i in items + EXTRA:
        if i.lower() not in seen:
            seen.add(i.lower())
            out.append(i)
    return out


HARDENED = {
    'LanManServer\\Parameters|RequireSecuritySignature': 1,
    'LanmanWorkstation\\Parameters|RequireSecuritySignature': 1,
    'LanmanServer\\Parameters|SMB1': 0,
    'MrxSmb10|Start': 4,
    'LanmanWorkstation|AllowInsecureGuestAuth': 0,
    'Control\\Lsa|RunAsPPL': 1,
    'Control\\Lsa|LmCompatibilityLevel': 5,
    'MSV1_0|NTLMMinClientSec': 537395200,
    'MSV1_0|NTLMMinServerSec': 537395200,
    'MSV1_0|AuditReceivingNTLMTraffic': 2,
    'Winlogon|CachedLogonsCount': 4,
    'Control\\Lsa|DisableDomainCreds': 1,
    'Control\\Lsa|RestrictAnonymous': 1,
    'Kerberos\\Parameters|SupportedEncryptionTypes': 2147483640,
    'CredentialsDelegation|AllowProtectedCreds': 1,
    'DNSClient|EnableMulticast': 0,
    'DNSClient|EnableNetbios': 0,
    'NetBT\\Parameters|NodeType': 2,
    'Tcpip\\Parameters|DisableIPSourceRouting': 2,
    'Tcpip6\\Parameters|DisableIPSourceRouting': 2,
    'Windows\\LanmanServer|MinSmb2Dialect': 785,
    'Terminal Services|UserAuthentication': 1,
    'Terminal Services|SecurityLayer': 2,
    'Terminal Services|MinEncryptionLevel': 3,
    'Terminal Services|DisablePasswordSaving': 1,
    'WinRM\\Client|AllowBasic': 0,
    'WinRM\\Client|AllowDigest': 0,
    'WinRM\\Client|AllowUnencryptedTraffic': 0,
    'WinRM\\Service|DisableRunAs': 1,
    'Policies\\System|ConsentPromptBehaviorAdmin': 2,
    'Policies\\System|FilterAdministratorToken': 1,
    'ScriptBlockLogging|EnableScriptBlockLogging': 1,
    'System\\Audit|ProcessCreationIncludeCmdLine_Enabled': 1,
    'SecureBoot\\State|UEFISecureBootEnabled': 1,
    'CurrentVersion\\Policies\\LAPS|BackupDirectory': 2,
    'CurrentVersion\\Policies\\LAPS|ADPasswordEncryptionEnabled': 1,
    'CurrentVersion\\Policies\\LAPS|PasswordLength': 20,
    'CurrentVersion\\Policies\\LAPS|PasswordAgeDays': 30,
    'Policies\\Microsoft\\Windows\\EventLog\\Security|MaxSize': 196608,
    'Policies\\Microsoft\\Windows\\EventLog\\Application|MaxSize': 32768,
    'Policies\\Microsoft\\Windows\\EventLog\\System|MaxSize': 32768,
    'Services\\EventLog\\Security|MaxSize': 20971520,
    'Services\\EventLog\\Application|MaxSize': 20971520,
    'Services\\EventLog\\System|MaxSize': 20971520,
    'ASR\\Rules|9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': '1',
    'Policies\\Explorer|NoAutorun': 1,
    'Policies\\Explorer|NoDriveTypeAutoRun': 255,
    'Terminal Server|fDenyTSConnections': 0,
}


def build_registry(overrides):
    reg = {}
    for item in registry_items():
        value = None
        for frag, v in overrides.items():
            path_frag, name = frag.split('|')
            p, n = item.split('|')
            if n.lower() == name.lower() and path_frag.lower() in p.lower():
                value = v
        if value is None:
            reg[item] = {'Exists': False}
        else:
            kind = 'String' if isinstance(value, str) else 'DWord'
            reg[item] = {'Exists': True, 'Value': value, 'Kind': kind}
    return reg


def audit(values):
    guids = {a[1].upper(): a[2] for a in gen.AUDIT}
    return {g: {'Name': n, 'Value': values.get(n, 3)} for g, n in guids.items()}


def base_snapshot(name, domain, role, ptype, build, ubr, caption):
    return {
        'SchemaVersion': '1.0', 'CollectorVersion': '0.1.0', 'CollectedAt': '2026-11-20T09:00:00.0000000Z',
        'Errors': {},
        'Facts': {
            'ComputerName': name, 'Domain': domain, 'PartOfDomain': True, 'DomainRole': role, 'ProductType': ptype,
            'Caption': caption, 'Version': '10.0.%d' % build, 'Build': build, 'UBR': ubr, 'DisplayVersion': '24H2',
            'EditionID': 'ServerStandard' if ptype != 1 else 'Enterprise', 'InstallationType': 'Server' if ptype != 1 else 'Client',
            'Model': 'Microsoft Corporation Virtual Machine', 'IsVirtual': True, 'LastBoot': '2026-11-18T06:00:00.0000000Z',
            'OSLanguage': 1036, 'IsAdmin': True, 'CollectedAs': 'CORP\\t0-auditeur', 'PSVersion': '5.1.26100.1',
            'Fqdn': ('%s.%s' % (name, domain)).lower(), 'MachineSid': 'S-1-5-21-1000-2000-3000',
        },
        'Registry': {}, 'LocalUsers': [], 'LocalGroups': {}, 'UserRights': {}, 'SecurityOptions': {}, 'AuditPolicy': {},
        'DeviceGuard': {'VbsStatus': 2, 'Configured': [1, 2], 'Running': [1, 2], 'Available': [1, 2, 3, 5]},
        'Smb': {'Server': {'RequireSecuritySignature': True, 'EnableSMB1Protocol': False},
                'Client': {'RequireSecuritySignature': True, 'EnableInsecureGuestLogons': False}},
        'Defender': {'AMServiceEnabled': True, 'AntivirusEnabled': True, 'RealTimeProtectionEnabled': True, 'AMRunningMode': 'Normal',
                     'IsTamperProtected': True, 'Asr': {'9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': 1}, 'ThirdParty': []},
        'BitLocker': {'State': 'Ok', 'ProtectionStatus': 1},
        'Firewall': {'Domain': {'Enabled': 'True', 'DefaultInboundAction': 'Block'}, 'Private': {'Enabled': 'True', 'DefaultInboundAction': 'Block'},
                     'Public': {'Enabled': 'True', 'DefaultInboundAction': 'Block'}},
        'Services': {'Spooler': {'State': 'Stopped', 'StartMode': 'Disabled'}, 'WinRM': {'State': 'Running', 'StartMode': 'Auto'}},
        'Hotfix': {'Count': 12, 'LatestInstalledOn': '2026-11-12'},
        'PowerShellV2': 'Absent',
        'Evidence': {'LsaPplEvent': 'LSASS.exe was started as a protected process with level: 4'},
    }


def srv_app01():
    s = base_snapshot('SRV-APP01', 'corp.exemple.fr', 3, 3, 26100, 7171, 'Microsoft Windows Server 2025 Standard')
    s['Registry'] = build_registry(HARDENED)
    s['LocalUsers'] = [
        {'Name': 'Administrateur', 'Sid': 'S-1-5-21-1000-2000-3000-500', 'Enabled': False, 'PasswordRequired': True},
        {'Name': 'Invité', 'Sid': 'S-1-5-21-1000-2000-3000-501', 'Enabled': False, 'PasswordRequired': False},
    ]
    s['LocalGroups'] = {
        'Administrators': {'Sid': 'S-1-5-32-544', 'Name': 'Administrateurs', 'Members': [
            {'Name': 'Administrateur', 'Path': 'WinNT://CORP/SRV-APP01/Administrateur', 'Class': 'User', 'Sid': 'S-1-5-21-1000-2000-3000-500'},
            {'Name': 'T1-D-Serveurs-AdminLocal', 'Path': 'WinNT://CORP/T1-D-Serveurs-AdminLocal', 'Class': 'Group', 'Sid': 'S-1-5-21-111-222-333-4101'},
        ]},
        'RemoteDesktopUsers': {'Sid': 'S-1-5-32-555', 'Name': 'Utilisateurs du Bureau à distance', 'Members': []},
    }
    s['UserRights'] = {'SeDebugPrivilege': ['S-1-5-32-544'], 'SeDenyNetworkLogonRight': ['S-1-5-32-546', 'S-1-5-114'],
                       'SeDenyRemoteInteractiveLogonRight': ['S-1-5-32-546', 'S-1-5-114']}
    s['SecurityOptions'] = {'EnableGuestAccount': '0', 'EnableAdminAccount': '0', 'NewAdministratorName': 'Administrateur'}
    s['AuditPolicy'] = audit({'Special Logon': 1, 'Security State Change': 1})
    return s


def pc_0042():
    s = base_snapshot('PC-0042', 'corp.exemple.fr', 1, 1, 22631, 4460, 'Microsoft Windows 11 Entreprise')
    s['Facts']['DisplayVersion'] = '23H2'
    weak = {
        'Control\\Lsa|LmCompatibilityLevel': 3,
        'WDigest|UseLogonCredential': 1,
        'Policies\\System|LocalAccountTokenFilterPolicy': 1,
        'DNSClient|EnableMulticast': 1,
        'Terminal Server|fDenyTSConnections': 0,
        'Terminal Services|UserAuthentication': 0,
        'Services\\EventLog\\Security|MaxSize': 20971520,
        'Services\\EventLog\\Application|MaxSize': 20971520,
        'Services\\EventLog\\System|MaxSize': 20971520,
        'Windows\\LanmanServer|MinSmb2Dialect': 768,
    }
    s['Registry'] = build_registry(weak)
    s['Smb'] = {'Server': {'RequireSecuritySignature': False, 'EnableSMB1Protocol': True},
                'Client': {'RequireSecuritySignature': False, 'EnableInsecureGuestLogons': True}}
    s['DeviceGuard'] = {'VbsStatus': 0, 'Configured': [], 'Running': [], 'Available': [1, 2]}
    s['LocalUsers'] = [
        {'Name': 'Administrateur', 'Sid': 'S-1-5-21-4000-5000-6000-500', 'Enabled': True, 'PasswordRequired': True},
        {'Name': 'Invité', 'Sid': 'S-1-5-21-4000-5000-6000-501', 'Enabled': True, 'PasswordRequired': False},
        {'Name': 'support', 'Sid': 'S-1-5-21-4000-5000-6000-1001', 'Enabled': True, 'PasswordRequired': True},
    ]
    s['Facts']['MachineSid'] = 'S-1-5-21-4000-5000-6000'
    s['LocalGroups'] = {
        'Administrators': {'Sid': 'S-1-5-32-544', 'Name': 'Administrateurs', 'Members': [
            {'Name': 'Administrateur', 'Path': 'WinNT://CORP/PC-0042/Administrateur', 'Class': 'User', 'Sid': 'S-1-5-21-4000-5000-6000-500'},
            {'Name': 'support', 'Path': 'WinNT://CORP/PC-0042/support', 'Class': 'User', 'Sid': 'S-1-5-21-4000-5000-6000-1001'},
            {'Name': 'Admins du domaine', 'Path': 'WinNT://CORP/Admins du domaine', 'Class': 'Group', 'Sid': 'S-1-5-21-111-222-333-512'},
            {'Name': 'Utilisateurs du domaine', 'Path': 'WinNT://CORP/Utilisateurs du domaine', 'Class': 'Group', 'Sid': 'S-1-5-21-111-222-333-513'},
            {'Name': 'jdupont', 'Path': 'WinNT://CORP/jdupont', 'Class': 'User', 'Sid': 'S-1-5-21-111-222-333-1234'},
        ]},
        'RemoteDesktopUsers': {'Sid': 'S-1-5-32-555', 'Name': 'Utilisateurs du Bureau à distance', 'Members': [
            {'Name': 'Utilisateurs authentifiés', 'Path': 'WinNT://NT AUTHORITY/Utilisateurs authentifiés', 'Class': 'Group', 'Sid': 'S-1-5-11'},
        ]},
    }
    s['UserRights'] = {'SeDebugPrivilege': ['S-1-5-32-544', 'S-1-5-21-4000-5000-6000-1001']}
    s['SecurityOptions'] = {'EnableGuestAccount': '1', 'EnableAdminAccount': '1', 'NewAdministratorName': 'Administrateur'}
    s['AuditPolicy'] = audit({'Credential Validation': 0, 'Logon': 1, 'Process Creation': 1, 'Special Logon': 0, 'Security Group Management': 1})
    s['Defender'] = {'AMServiceEnabled': True, 'AntivirusEnabled': True, 'RealTimeProtectionEnabled': False, 'AMRunningMode': 'Normal',
                     'IsTamperProtected': False, 'Asr': {}, 'ThirdParty': []}
    s['BitLocker'] = {'State': 'Ok', 'ProtectionStatus': 0}
    s['Firewall'] = {'Domain': {'Enabled': 'False', 'DefaultInboundAction': 'NotConfigured'}, 'Private': {'Enabled': 'True', 'DefaultInboundAction': 'Allow'},
                     'Public': {'Enabled': 'True', 'DefaultInboundAction': 'Block'}}
    s['Services'] = {'Spooler': {'State': 'Running', 'StartMode': 'Auto'}}
    s['Hotfix'] = {'Count': 30, 'LatestInstalledOn': '2026-07-15'}
    s['PowerShellV2'] = 'Enabled'
    return s


def dc01():
    s = base_snapshot('DC01', 'corp.exemple.fr', 5, 2, 26100, 7171, 'Microsoft Windows Server 2025 Datacenter')
    over = dict(HARDENED)
    over['Terminal Server|fDenyTSConnections'] = 0
    over['Policies\\Microsoft\\Windows\\EventLog\\Security|MaxSize'] = 1048576
    del over['CurrentVersion\\Policies\\LAPS|BackupDirectory']
    s['Registry'] = build_registry(over)
    s['Facts']['MachineSid'] = None
    s['DeviceGuard'] = {'VbsStatus': 2, 'Configured': [2], 'Running': [2], 'Available': [1, 2, 3]}
    s['Services'] = {'Spooler': {'State': 'Running', 'StartMode': 'Auto'}}
    s['UserRights'] = {'SeDebugPrivilege': ['S-1-5-32-544'], 'SeDenyNetworkLogonRight': ['S-1-5-32-546'], 'SeDenyRemoteInteractiveLogonRight': ['S-1-5-32-546']}
    s['AuditPolicy'] = audit({'Credential Validation': 2, 'Kerberos Service Ticket Operations': 2, 'Special Logon': 1, 'Security State Change': 1, 'Computer Account Management': 1})
    s['Errors'] = {'PowerShellV2': 'Exemple : fonctionnalité non lisible'}
    s['PowerShellV2'] = None
    return s


def main():
    out = sys.argv[2]
    os.makedirs(out, exist_ok=True)
    files = []
    for snap in (srv_app01(), pc_0042(), dc01()):
        name = snap['Facts']['ComputerName']
        fn = name + '.json'
        text = json.dumps(snap, ensure_ascii=False, separators=(',', ':'))
        with open(os.path.join(out, fn), 'w', encoding='utf-8', newline='') as fh:
            fh.write(text)
        h = hashlib.sha256(text.encode('utf-8')).hexdigest()
        files.append({'Host': name, 'File': fn, 'Sha256': h, 'CollectedAt': snap['CollectedAt']})
    manifest = {'SchemaVersion': '1.0', 'RunId': 'HSF-FIXTURES', 'Platform': 'Windows', 'CollectorVersion': '0.1.0', 'Files': files}
    with open(os.path.join(out, 'manifest.json'), 'w', encoding='utf-8', newline='') as fh:
        fh.write(json.dumps(manifest, ensure_ascii=False, indent=2))
    print(len(files), 'instantanés écrits dans', out)


if __name__ == '__main__':
    main()
