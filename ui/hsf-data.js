// Généré par Tools/gen_ui_data.py à partir des catalogues de règles. Ne pas modifier à la main.
window.HSF_DATA = {
 "severities": [
  "Critical",
  "High",
  "Medium",
  "Low",
  "Info"
 ],
 "levels": [
  "essentiel",
  "standard",
  "renforce",
  "eleve",
  "maximal"
 ],
 "windows": {
  "categories": [
   {
    "code": "LAPS",
    "label": "Mot de passe de l'administrateur local",
    "tech": "LAPS (mot de passe de l'administrateur local)"
   },
   {
    "code": "ADMIN",
    "label": "Comptes administrateurs et droits de connexion",
    "tech": "Administrateurs locaux et droits de connexion"
   },
   {
    "code": "SMB",
    "label": "Partage de fichiers",
    "tech": "SMB (signature, SMBv1)"
   },
   {
    "code": "LSA",
    "label": "Protection des identifiants en mémoire",
    "tech": "Protection LSA et identifiants"
   },
   {
    "code": "NTLM",
    "label": "Ancien protocole d’authentification NTLM",
    "tech": "NTLM et LM"
   },
   {
    "code": "KRB",
    "label": "Authentification Kerberos",
    "tech": "Kerberos"
   },
   {
    "code": "LDAP",
    "label": "Échanges avec l'annuaire (LDAP)",
    "tech": "Signature LDAP"
   },
   {
    "code": "VBS",
    "label": "Protections matérielles (Credential Guard)",
    "tech": "VBS, HVCI et Credential Guard"
   },
   {
    "code": "NET",
    "label": "Réseau et résolution de noms",
    "tech": "Résolution de noms et routage"
   },
   {
    "code": "RDP",
    "label": "Bureau à distance",
    "tech": "Bureau à distance"
   },
   {
    "code": "WINRM",
    "label": "Administration à distance (WinRM)",
    "tech": "WinRM"
   },
   {
    "code": "UAC",
    "label": "Contrôle des élévations de droits",
    "tech": "Contrôle de compte d'utilisateur"
   },
   {
    "code": "LOG",
    "label": "Journaux d’événements",
    "tech": "Journaux d'événements"
   },
   {
    "code": "AUDIT",
    "label": "Stratégie d'audit",
    "tech": "Stratégie d'audit avancée"
   },
   {
    "code": "DEF",
    "label": "Antivirus et règles de protection",
    "tech": "Microsoft Defender"
   },
   {
    "code": "SYS",
    "label": "Système à jour, chiffrement du disque, pare-feu",
    "tech": "Système (support, correctifs, BitLocker, pare-feu)"
   }
  ],
  "referentials": [
   "ANSSI",
   "Microsoft",
   "CIS"
  ],
  "rules": [
   {
    "id": "HSF-W-LAPS-001",
    "cat": "LAPS",
    "sev": "High",
    "title": "Mot de passe du compte administrateur local géré par LAPS",
    "desc": "Une solution LAPS (Windows LAPS ou LAPS historique) doit diversifier et renouveler automatiquement le mot de passe du compte administrateur local, pour empêcher la réutilisation d'un même secret entre machines.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LAPS-002",
    "cat": "LAPS",
    "sev": "Medium",
    "title": "Windows LAPS utilisé plutôt que LAPS historique",
    "desc": "Microsoft considère LAPS historique (AdmPwd) comme obsolète ; Windows LAPS chiffre les mots de passe et sait protéger le compte DSRM.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ]
    ],
    "refs": [
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LAPS-003",
    "cat": "LAPS",
    "sev": "Medium",
    "title": "Chiffrement des mots de passe Windows LAPS dans AD",
    "desc": "Avec une sauvegarde dans Active Directory, le chiffrement limite la lecture du mot de passe au groupe de déchiffrement autorisé (niveau fonctionnel 2016 requis).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LAPS-004",
    "cat": "LAPS",
    "sev": "Low",
    "title": "Longueur et complexité des mots de passe Windows LAPS",
    "desc": "Longueur et classes de caractères des mots de passe générés par Windows LAPS.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS"
    ]
   },
   {
    "id": "HSF-W-LAPS-005",
    "cat": "LAPS",
    "sev": "Low",
    "title": "Durée de vie des mots de passe Windows LAPS",
    "desc": "Âge maximal du mot de passe avant renouvellement automatique.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS"
    ]
   },
   {
    "id": "HSF-W-ADM-001",
    "cat": "ADMIN",
    "sev": "Critical",
    "title": "Aucun groupe large dans le groupe Administrateurs local",
    "desc": "Tout le monde, Utilisateurs authentifiés, Utilisateurs du domaine, Ordinateurs du domaine, Utilisateurs ou INTERACTIF dans le groupe Administrateurs local donnent le contrôle de la machine à presque tout le SI.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-ADM-002",
    "cat": "ADMIN",
    "sev": "High",
    "title": "Pas de groupe privilégié Tier 0 dans les administrateurs locaux hors Tier 0",
    "desc": "Admins du domaine, Administrateurs de l'entreprise ou Administrateurs du schéma dans le groupe Administrateurs d'un serveur ou poste hors Tier 0 exposent des identités Tier 0 sur des actifs moins sûrs.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-ADM-003",
    "cat": "ADMIN",
    "sev": "Medium",
    "title": "Aucun compte utilisateur nominatif directement administrateur local",
    "desc": "Les droits d'administration locale doivent passer par des groupes de délégation (T1-D-..., T2-D-...), pas par des comptes ajoutés un à un ; le compte intégré (RID 500) est toléré.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-ADM-004",
    "cat": "ADMIN",
    "sev": "Medium",
    "title": "Administrateurs locaux limités à la liste autorisée de la fiche de mission",
    "desc": "Compare les membres du groupe Administrateurs à la liste autorisée par tier (LocalAdmins.Allowed). Sans liste, la règle n'est pas évaluée.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-ADM-005",
    "cat": "ADMIN",
    "sev": "Medium",
    "title": "Restrictions UAC à distance pour les comptes locaux (LocalAccountTokenFilterPolicy)",
    "desc": "Avec la valeur 0, un compte local administrateur n'obtient pas de jeton complet à travers le réseau, ce qui freine les déplacements latéraux par condensat (pass-the-hash).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-ADM-006",
    "cat": "ADMIN",
    "sev": "Medium",
    "title": "Comptes locaux interdits d'accès réseau",
    "desc": "Le droit « Interdire l'accès à cet ordinateur à partir du réseau » doit contenir les comptes locaux (S-1-5-114 sur les serveurs, S-1-5-113 sur les postes).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-ADM-007",
    "cat": "ADMIN",
    "sev": "Low",
    "title": "Comptes locaux interdits de connexion Bureau à distance",
    "desc": "Le droit « Interdire l'ouverture de session par les services Bureau à distance » doit contenir les comptes locaux.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-ADM-008",
    "cat": "ADMIN",
    "sev": "Medium",
    "title": "Compte Invité désactivé",
    "desc": "Le compte Invité intégré (RID 501) doit rester désactivé.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS"
    ]
   },
   {
    "id": "HSF-W-ADM-009",
    "cat": "ADMIN",
    "sev": "High",
    "title": "Aucun groupe large dans le groupe Utilisateurs du Bureau à distance",
    "desc": "Utilisateurs du domaine ou Utilisateurs authentifiés dans « Utilisateurs du Bureau à distance » ouvrent la session interactive à tout le SI.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-ADM-010",
    "cat": "ADMIN",
    "sev": "Medium",
    "title": "Privilège « Déboguer des programmes » réservé aux Administrateurs",
    "desc": "SeDebugPrivilege permet de lire la mémoire de LSASS ; il ne doit être accordé qu'au groupe Administrateurs.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-001",
    "cat": "SMB",
    "sev": "High",
    "title": "Signature SMB exigée par le serveur",
    "desc": "Sans signature exigée, un attaquant peut relayer une authentification NTLM vers le service SMB de la machine.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "DomainController"
      ]
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-002",
    "cat": "SMB",
    "sev": "Medium",
    "title": "Signature SMB exigée par le client",
    "desc": "Le client SMB doit refuser une session non signée, pour se protéger des serveurs usurpés.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-003",
    "cat": "SMB",
    "sev": "High",
    "title": "SMBv1 désactivé côté serveur",
    "desc": "SMBv1 est obsolète et a porté des vulnérabilités exploitables à distance (EternalBlue).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-004",
    "cat": "SMB",
    "sev": "High",
    "title": "Pilote client SMBv1 désactivé",
    "desc": "Le pilote mrxsmb10 doit être désactivé (démarrage 4).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-005",
    "cat": "SMB",
    "sev": "Medium",
    "title": "Connexions invité non sécurisées refusées par le client SMB",
    "desc": "Une session invité n'est ni authentifiée ni signée ; elle permet l'usurpation d'un serveur de fichiers.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-006",
    "cat": "SMB",
    "sev": "Medium",
    "title": "Pas de mot de passe en clair vers des serveurs SMB tiers",
    "desc": "Le client SMB ne doit jamais envoyer de mot de passe non chiffré.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-007",
    "cat": "SMB",
    "sev": "Medium",
    "title": "Accès anonyme aux canaux nommés et partages restreint",
    "desc": "RestrictNullSessAccess = 1 empêche les sessions nulles sur les canaux nommés et partages.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-008",
    "cat": "SMB",
    "sev": "Medium",
    "title": "Énumération anonyme des comptes et partages interdite",
    "desc": "RestrictAnonymousSAM = 1 et RestrictAnonymous = 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SMB-009",
    "cat": "SMB",
    "sev": "Low",
    "title": "Version minimale du dialecte SMB imposée",
    "desc": "Stratégie apparue avec Windows Server 2025 et Windows 11 24H2. Microsoft impose SMB 3.0.0 (768), le CIS SMB 3.1.1 (785).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LSA-001",
    "cat": "LSA",
    "sev": "High",
    "title": "LSASS exécuté en processus protégé (protection LSA)",
    "desc": "RunAsPPL empêche un processus non signé par Microsoft de lire la mémoire de LSASS. 1 = activé avec verrou UEFI, 2 = activé sans verrou.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      4,
      [
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LSA-002",
    "cat": "LSA",
    "sev": "High",
    "title": "WDigest ne conserve pas les mots de passe en clair",
    "desc": "UseLogonCredential = 1 remet en mémoire les mots de passe en clair. Microsoft a retiré ce paramètre de la baseline 2025, la valeur par défaut étant sûre ; il reste vérifié car un attaquant peut le réactiver.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS"
    ]
   },
   {
    "id": "HSF-W-LSA-003",
    "cat": "NTLM",
    "sev": "High",
    "title": "NTLMv2 seul (LmCompatibilityLevel = 5)",
    "desc": "Refuse LM et NTLMv1, dont les réponses se cassent hors ligne.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LSA-004",
    "cat": "NTLM",
    "sev": "Medium",
    "title": "Condensat LM non stocké",
    "desc": "NoLMHash = 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LSA-005",
    "cat": "NTLM",
    "sev": "Medium",
    "title": "Sécurité de session NTLM minimale (NTLMv2 et chiffrement 128 bits)",
    "desc": "NTLMMinClientSec et NTLMMinServerSec = 537395200.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LSA-006",
    "cat": "NTLM",
    "sev": "Low",
    "title": "Audit du trafic NTLM entrant",
    "desc": "L'audit NTLM prépare la restriction de NTLM en identifiant les flux qui l'utilisent encore.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LSA-007",
    "cat": "LSA",
    "sev": "Low",
    "title": "Nombre d'ouvertures de session mises en cache limité",
    "desc": "Chaque session en cache laisse un vérificateur de mot de passe (DCC2) attaquable hors ligne. Le CIS fixe 4 au plus (niveau 1 sur serveur, 2 sur poste).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      3,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS"
    ]
   },
   {
    "id": "HSF-W-LSA-008",
    "cat": "LSA",
    "sev": "Low",
    "title": "Pas de stockage des identifiants réseau",
    "desc": "DisableDomainCreds = 1 empêche le gestionnaire d'identifiants de conserver les mots de passe réseau.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      3,
      [
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "CIS"
    ]
   },
   {
    "id": "HSF-W-LSA-009",
    "cat": "LSA",
    "sev": "Medium",
    "title": "Appels SAM distants réservés aux Administrateurs",
    "desc": "RestrictRemoteSAM limite l'énumération des comptes et groupes locaux à distance (reconnaissance de type BloodHound).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LSA-010",
    "cat": "LSA",
    "sev": "Medium",
    "title": "Mots de passe vides limités à l'ouverture de session console",
    "desc": "LimitBlankPasswordUse = 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-KRB-001",
    "cat": "KRB",
    "sev": "Medium",
    "title": "Kerberos limité à AES (pas de DES ni RC4)",
    "desc": "SupportedEncryptionTypes = 2147483640 (AES128, AES256 et types futurs). Sans valeur, le système accepte RC4. Microsoft retire RC4 des contrôleurs de domaine par défaut depuis 2026.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS"
    ]
   },
   {
    "id": "HSF-W-KRB-002",
    "cat": "LDAP",
    "sev": "Medium",
    "title": "Signature LDAP demandée par le client",
    "desc": "LDAPClientIntegrity >= 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-CRED-001",
    "cat": "LSA",
    "sev": "Low",
    "title": "Délégation d'identifiants non exportables acceptée (Restricted Admin / Remote Credential Guard)",
    "desc": "AllowProtectedCreds = 1 permet les connexions RDP qui n'exposent pas d'identifiants réutilisables sur le serveur. L'ANSSI (PA-099 R63) déconseille Remote Credential Guard entre zones de confiance différentes.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-VBS-001",
    "cat": "VBS",
    "sev": "High",
    "title": "Sécurité basée sur la virtualisation (VBS) active",
    "desc": "La VBS isole des secrets et l'intégrité du noyau dans un environnement protégé par l'hyperviseur. État effectif lu dans Win32_DeviceGuard.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      4,
      [
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-VBS-002",
    "cat": "VBS",
    "sev": "Medium",
    "title": "Intégrité du code protégée par l'hyperviseur (HVCI) active",
    "desc": "Protection de l'intégrité de la mémoire ; état effectif lu dans Win32_DeviceGuard.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      4,
      [
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-VBS-003",
    "cat": "VBS",
    "sev": "High",
    "title": "Credential Guard : actif hors DC, inactif sur les DC",
    "desc": "Credential Guard isole les secrets NTLM et Kerberos de LSASS. Sur un contrôleur de domaine, il n'apporte pas de protection et n'est pas recommandé : Microsoft, le CIS et l'ANSSI attendent 0.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      4,
      [
       "DomainController"
      ]
     ],
     [
      4,
      [
       "MemberServer"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-VBS-004",
    "cat": "VBS",
    "sev": "Medium",
    "title": "Démarrage sécurisé UEFI (Secure Boot) actif",
    "desc": "Prérequis de la VBS et protection contre les bootkits.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-NET-001",
    "cat": "NET",
    "sev": "Medium",
    "title": "LLMNR désactivé",
    "desc": "LLMNR permet l'empoisonnement de résolution de noms (Responder) et la capture de condensats NTLM.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-NET-002",
    "cat": "NET",
    "sev": "Medium",
    "title": "NetBIOS désactivé ou restreint",
    "desc": "Microsoft désactive NetBIOS (0), le CIS le désactive sur les réseaux publics seulement (2).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-NET-003",
    "cat": "NET",
    "sev": "Low",
    "title": "Type de nœud NetBT = P (requêtes WINS uniquement, pas de diffusion)",
    "desc": "NodeType = 2.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-NET-004",
    "cat": "NET",
    "sev": "Low",
    "title": "Routage par la source IP refusé (IPv4 et IPv6)",
    "desc": "DisableIPSourceRouting = 2 pour Tcpip et Tcpip6.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-RDP-001",
    "cat": "RDP",
    "sev": "High",
    "title": "Authentification au niveau du réseau (NLA) exigée pour RDP",
    "desc": "Sans NLA, l'écran d'ouverture de session est exposé avant authentification. Évalué seulement si RDP est activé.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS"
    ]
   },
   {
    "id": "HSF-W-RDP-002",
    "cat": "RDP",
    "sev": "Medium",
    "title": "Couche de sécurité RDP = TLS",
    "desc": "SecurityLayer = 2.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS"
    ]
   },
   {
    "id": "HSF-W-RDP-003",
    "cat": "RDP",
    "sev": "Medium",
    "title": "Chiffrement RDP de niveau élevé",
    "desc": "MinEncryptionLevel = 3.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-RDP-004",
    "cat": "RDP",
    "sev": "Medium",
    "title": "Bureau à distance désactivé sur les contrôleurs de domaine",
    "desc": "L'ANSSI demande d'administrer les DC par MMC, WinRM et PowerShell depuis des postes dédiés, sans activer RDP.",
    "extra": false,
    "roles": [
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-RDP-005",
    "cat": "RDP",
    "sev": "Low",
    "title": "Client RDP : enregistrement des mots de passe interdit",
    "desc": "DisablePasswordSaving = 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-WRM-001",
    "cat": "WINRM",
    "sev": "High",
    "title": "Service WinRM : authentification Basic et trafic non chiffré interdits",
    "desc": "AllowBasic = 0 et AllowUnencryptedTraffic = 0 pour le service.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-WRM-002",
    "cat": "WINRM",
    "sev": "Medium",
    "title": "Client WinRM : Basic, Digest et trafic non chiffré interdits",
    "desc": "Sans stratégie, le client WinRM accepte Basic et Digest.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-WRM-003",
    "cat": "WINRM",
    "sev": "Low",
    "title": "WinRM ne stocke pas d'identifiants RunAs",
    "desc": "DisableRunAs = 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-UAC-001",
    "cat": "UAC",
    "sev": "High",
    "title": "Contrôle de compte d'utilisateur (UAC) activé",
    "desc": "EnableLUA = 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-UAC-002",
    "cat": "UAC",
    "sev": "Medium",
    "title": "Élévation des administrateurs avec consentement sur le bureau sécurisé",
    "desc": "ConsentPromptBehaviorAdmin = 2.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-UAC-003",
    "cat": "UAC",
    "sev": "Medium",
    "title": "Mode d'approbation administrateur pour le compte Administrateur intégré",
    "desc": "FilterAdministratorToken = 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LOG-001",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Journalisation des blocs de script PowerShell",
    "desc": "EnableScriptBlockLogging = 1 (événement 4104).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      3,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      3,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LOG-002",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Ligne de commande incluse dans les événements de création de processus",
    "desc": "ProcessCreationIncludeCmdLine_Enabled = 1 (événement 4688).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LOG-003",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Taille du journal Sécurité",
    "desc": "Microsoft et le CIS fixent 196 608 Ko au moins ; l'ANSSI 409 600 Ko sur les postes et 1 048 576 Ko sur les serveurs, soit environ six mois de rétention.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LOG-004",
    "cat": "LOG",
    "sev": "Low",
    "title": "Taille des journaux Application et Système",
    "desc": "Microsoft et le CIS fixent 32 768 Ko au moins ; l'ANSSI 51 200 Ko.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LOG-005",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Stratégie d'audit avancée prioritaire sur la stratégie héritée",
    "desc": "SCENoApplyLegacyAuditPolicy = 1.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-LOG-006",
    "cat": "LOG",
    "sev": "Low",
    "title": "Sysmon déployé",
    "desc": "L'ANSSI recommande Sysmon au niveau renforcé pour une journalisation avancée et persistante.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "renforce",
    "rl": [
     [
      3,
      []
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-DEF-001",
    "cat": "DEF",
    "sev": "High",
    "title": "Protection en temps réel Microsoft Defender active",
    "desc": "Non applicable si un autre antivirus est déclaré actif (Defender en mode passif ou désactivé par le produit tiers).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-DEF-002",
    "cat": "DEF",
    "sev": "Medium",
    "title": "Règle ASR « vol d'identifiants depuis LSASS » en mode blocage",
    "desc": "Règle de réduction de la surface d'attaque 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 = 1 (Bloquer).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SYS-001",
    "cat": "SYS",
    "sev": "Critical",
    "title": "Version de Windows supportée par Microsoft",
    "desc": "Une version hors support ne reçoit plus de correctifs de sécurité. Table de cycle de vie dans le catalogue (Lifecycle), à tenir à jour.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ]
    ],
    "refs": [
     "ANSSI",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SYS-002",
    "cat": "SYS",
    "sev": "High",
    "title": "Correctifs de sécurité récents",
    "desc": "Âge du dernier correctif installé (Win32_QuickFixEngineering), comparé au seuil de la fiche de mission (Thresholds.MaxDaysSinceLastUpdate, 45 jours par défaut).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      []
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-SYS-003",
    "cat": "SYS",
    "sev": "High",
    "title": "Spouleur d'impression arrêté et désactivé sur les contrôleurs de domaine",
    "desc": "Le spouleur d'un DC permet de forcer son authentification vers une machine de l'attaquant (PrinterBug) et a porté PrintNightmare.",
    "extra": false,
    "roles": [
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SYS-004",
    "cat": "SYS",
    "sev": "Medium",
    "title": "Volume système chiffré par BitLocker",
    "desc": "L'ANSSI demande le chiffrement BitLocker des disques système et de données des serveurs ; Ataraxie l'attend aussi sur les postes.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ]
    ],
    "refs": [
     "ANSSI"
    ]
   },
   {
    "id": "HSF-W-SYS-005",
    "cat": "SYS",
    "sev": "High",
    "title": "Pare-feu Windows actif sur tous les profils",
    "desc": "État effectif (Get-NetFirewallProfile -PolicyStore ActiveStore).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SYS-006",
    "cat": "SYS",
    "sev": "Medium",
    "title": "Pare-feu : connexions entrantes bloquées par défaut",
    "desc": "DefaultInboundAction = Block sur les profils domaine et privé (état effectif).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SYS-007",
    "cat": "SYS",
    "sev": "Low",
    "title": "Exécution automatique (AutoRun) désactivée",
    "desc": "NoAutorun = 1 et NoDriveTypeAutoRun = 255.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-SYS-008",
    "cat": "SYS",
    "sev": "Medium",
    "title": "Moteur Windows PowerShell 2.0 absent",
    "desc": "PowerShell 2.0 contourne la journalisation des blocs de script et AMSI. Microsoft l'a retiré de Windows 11 24H2 et Windows Server 2025.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [],
    "refs": []
   },
   {
    "id": "HSF-W-NTLM-005",
    "cat": "NTLM",
    "sev": "Low",
    "title": "Trafic NTLM sortant refusé",
    "desc": "Bonne pratique Ataraxie : refuser NTLM vers les serveurs distants impose Kerberos et empêche le relais ou la capture d'empreintes NTLM. Le CIS demande seulement de l'auditer.",
    "extra": true,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "maximal",
    "rl": [],
    "refs": []
   },
   {
    "id": "HSF-W-LOG-007",
    "cat": "LOG",
    "sev": "Low",
    "title": "Sysmon installé et actif",
    "desc": "Bonne pratique Ataraxie : Sysmon (Sysinternals) journalise les créations de processus, les connexions réseau et les chargements de pilotes, bien au-delà de la stratégie d'audit.",
    "extra": true,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "maximal",
    "rl": [],
    "refs": []
   },
   {
    "id": "HSF-W-AUD-001",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Validation des informations d'identification",
    "desc": "Sous-catégorie d'audit avancé « Validation des informations d'identification » (Credential Validation).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ],
     [
      2,
      [
       "MemberServer"
      ]
     ],
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-002",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Service d'authentification Kerberos",
    "desc": "Sous-catégorie d'audit avancé « Service d'authentification Kerberos » (Kerberos Authentication Service).",
    "extra": false,
    "roles": [
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-003",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Opérations de ticket de service Kerberos",
    "desc": "Sous-catégorie d'audit avancé « Opérations de ticket de service Kerberos » (Kerberos Service Ticket Operations).",
    "extra": false,
    "roles": [
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-004",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Ouverture de session",
    "desc": "Sous-catégorie d'audit avancé « Ouverture de session » (Logon).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-005",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Ouverture de session spéciale",
    "desc": "Sous-catégorie d'audit avancé « Ouverture de session spéciale » (Special Logon).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-006",
    "cat": "AUDIT",
    "sev": "Low",
    "title": "Audit : Verrouillage du compte",
    "desc": "Sous-catégorie d'audit avancé « Verrouillage du compte » (Account Lockout).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-007",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Création du processus",
    "desc": "Sous-catégorie d'audit avancé « Création du processus » (Process Creation).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-008",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Gestion des groupes de sécurité",
    "desc": "Sous-catégorie d'audit avancé « Gestion des groupes de sécurité » (Security Group Management).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-009",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Gestion des comptes d'utilisateur",
    "desc": "Sous-catégorie d'audit avancé « Gestion des comptes d'utilisateur » (User Account Management).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-010",
    "cat": "AUDIT",
    "sev": "Low",
    "title": "Audit : Gestion des comptes d'ordinateur",
    "desc": "Sous-catégorie d'audit avancé « Gestion des comptes d'ordinateur » (Computer Account Management).",
    "extra": false,
    "roles": [
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-011",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Modifications du service d'annuaire",
    "desc": "Sous-catégorie d'audit avancé « Modifications du service d'annuaire » (Directory Service Changes).",
    "extra": false,
    "roles": [
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-012",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Modification de la stratégie d'audit",
    "desc": "Sous-catégorie d'audit avancé « Modification de la stratégie d'audit » (Audit Policy Change).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-013",
    "cat": "AUDIT",
    "sev": "Low",
    "title": "Audit : Modification de la stratégie d'authentification",
    "desc": "Sous-catégorie d'audit avancé « Modification de la stratégie d'authentification » (Authentication Policy Change).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-014",
    "cat": "AUDIT",
    "sev": "Low",
    "title": "Audit : Utilisation de privilèges sensibles",
    "desc": "Sous-catégorie d'audit avancé « Utilisation de privilèges sensibles » (Sensitive Privilege Use). L'ANSSI (PB-090, annexe D) recommande au contraire de ne pas auditer cette sous-catégorie, pour le volume d'événements : aucune référence ANSSI n'est donc portée.",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ]
    ],
    "refs": [
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-015",
    "cat": "AUDIT",
    "sev": "Low",
    "title": "Audit : Stockage amovible",
    "desc": "Sous-catégorie d'audit avancé « Stockage amovible » (Removable Storage).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-016",
    "cat": "AUDIT",
    "sev": "Medium",
    "title": "Audit : Extension du système de sécurité",
    "desc": "Sous-catégorie d'audit avancé « Extension du système de sécurité » (Security System Extension).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-017",
    "cat": "AUDIT",
    "sev": "Low",
    "title": "Audit : Intégrité du système",
    "desc": "Sous-catégorie d'audit avancé « Intégrité du système » (System Integrity).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   },
   {
    "id": "HSF-W-AUD-018",
    "cat": "AUDIT",
    "sev": "Low",
    "title": "Audit : Partage de fichiers",
    "desc": "Sous-catégorie d'audit avancé « Partage de fichiers » (File Share).",
    "extra": false,
    "roles": [
     "Workstation",
     "MemberServer",
     "DomainController"
    ],
    "lvl": "standard",
    "rl": [
     [
      2,
      [
       "MemberServer",
       "DomainController"
      ]
     ],
     [
      2,
      [
       "Workstation"
      ]
     ],
     [
      2,
      [
       "Workstation",
       "MemberServer",
       "DomainController"
      ]
     ]
    ],
    "refs": [
     "ANSSI",
     "CIS",
     "Microsoft"
    ]
   }
  ]
 },
 "linux": {
  "categories": [
   {
    "code": "SSH",
    "label": "Accès à distance par SSH",
    "tech": "Accès SSH"
   },
   {
    "code": "ACC",
    "label": "Comptes et mots de passe",
    "tech": "Comptes et mots de passe"
   },
   {
    "code": "SUDO",
    "label": "Droits d'administration délégués (sudo)",
    "tech": "sudo"
   },
   {
    "code": "KRN",
    "label": "Noyau du système",
    "tech": "Noyau (sysctl, modules)"
   },
   {
    "code": "NET",
    "label": "Réseau et pare-feu",
    "tech": "Réseau et pare-feu"
   },
   {
    "code": "FS",
    "label": "Disques, partitions et clés USB",
    "tech": "Systèmes de fichiers et droits"
   },
   {
    "code": "SVC",
    "label": "Services inutiles ou dangereux",
    "tech": "Services"
   },
   {
    "code": "LOG",
    "label": "Journaux et traçabilité",
    "tech": "Journalisation et auditd"
   },
   {
    "code": "MAC",
    "label": "Cloisonnement des programmes (SELinux, AppArmor)",
    "tech": "SELinux / AppArmor"
   },
   {
    "code": "BOOT",
    "label": "Démarrage de la machine",
    "tech": "Chargeur de démarrage"
   },
   {
    "code": "UPD",
    "label": "Mises à jour et sources de logiciels",
    "tech": "Mises à jour et dépôts"
   },
   {
    "code": "INT",
    "label": "Intégrité des fichiers système",
    "tech": "Intégrité des fichiers"
   },
   {
    "code": "CRY",
    "label": "Chiffrement",
    "tech": "Politique cryptographique"
   },
   {
    "code": "DOCKER",
    "label": "Conteneurs Docker",
    "tech": "Docker"
   }
  ],
  "referentials": [
   "ANSSI",
   "CIS",
   "STIG"
  ],
  "rules": [
   {
    "id": "HSF-L-SSH-001",
    "cat": "SSH",
    "sev": "High",
    "title": "Connexion SSH directe de root interdite",
    "desc": "PermitRootLogin no : l'administration passe par des comptes nominatifs puis sudo, ce qui garde l'imputabilité.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-002",
    "cat": "SSH",
    "sev": "High",
    "title": "Mots de passe vides refusés par SSH",
    "desc": "PermitEmptyPasswords no.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-003",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Nombre de tentatives d'authentification SSH limité",
    "desc": "MaxAuthTries <= 4.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-004",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Authentification par hôte désactivée",
    "desc": "HostbasedAuthentication no.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-005",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Fichiers .rhosts ignorés",
    "desc": "IgnoreRhosts yes.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-006",
    "cat": "SSH",
    "sev": "Low",
    "title": "Redirection X11 désactivée",
    "desc": "X11Forwarding no.",
    "extra": false,
    "roles": [],
    "refs": [
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-007",
    "cat": "SSH",
    "sev": "Low",
    "title": "Niveau de journalisation SSH suffisant",
    "desc": "LogLevel INFO ou VERBOSE (VERBOSE pour le STIG).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-008",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Déconnexion des sessions SSH inactives",
    "desc": "Délai effectif = ClientAliveInterval x ClientAliveCountMax, en secondes ; 0 signifie jamais. Le CIS Ubuntu/Debian tolère 900 s (300 x 3), le CIS RHEL 300 s, le STIG 600 s.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-009",
    "cat": "SSH",
    "sev": "Low",
    "title": "Délai d'authentification SSH limité",
    "desc": "LoginGraceTime entre 1 et 60 secondes.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-010",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Variables d'environnement utilisateur refusées",
    "desc": "PermitUserEnvironment no.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-011",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Algorithmes de chiffrement SSH faibles exclus",
    "desc": "Aucun chiffrement CBC, 3DES, RC4, Blowfish ou CAST dans la liste effective (sshd -T). Le STIG exige en plus des algorithmes approuvés FIPS.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-012",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Algorithmes d'intégrité (MAC) SSH faibles exclus",
    "desc": "Aucun MAC MD5, RIPEMD-160, SHA-1 ou UMAC-64.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-013",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Échanges de clés SSH faibles exclus",
    "desc": "Aucun échange Diffie-Hellman SHA-1.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-014",
    "cat": "SSH",
    "sev": "Low",
    "title": "Bannière SSH configurée",
    "desc": "Banner différent de none.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-015",
    "cat": "SSH",
    "sev": "Medium",
    "title": "Accès SSH restreint à des utilisateurs ou groupes",
    "desc": "Au moins une directive AllowUsers, AllowGroups, DenyUsers ou DenyGroups.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SSH-016",
    "cat": "SSH",
    "sev": "Low",
    "title": "Authentification SSH par mot de passe désactivée",
    "desc": "Bonne pratique Ataraxie : l'authentification par clé (ou certificat) évite les attaques par force brute et la réutilisation de mots de passe.",
    "extra": true,
    "roles": [],
    "refs": [],
    "lvl": "maximal"
   },
   {
    "id": "HSF-L-SSH-017",
    "cat": "SSH",
    "sev": "Low",
    "title": "Protection contre les tentatives de connexion répétées",
    "desc": "Bonne pratique Ataraxie : un service bloque les adresses qui multiplient les échecs de connexion SSH (fail2ban, sshguard ou CrowdSec).",
    "extra": true,
    "roles": [],
    "refs": [],
    "lvl": "maximal"
   },
   {
    "id": "HSF-L-ACC-001",
    "cat": "ACC",
    "sev": "Critical",
    "title": "Seul root a l'UID 0",
    "desc": "Tout autre compte d'UID 0 est un administrateur caché.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-002",
    "cat": "ACC",
    "sev": "High",
    "title": "Aucun compte avec mot de passe vide",
    "desc": "Champ mot de passe vide dans /etc/shadow (lu par root, sans copier les empreintes).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-003",
    "cat": "ACC",
    "sev": "Medium",
    "title": "Comptes système sans shell de connexion",
    "desc": "Comptes d'UID inférieur à UID_MIN (hors root, sync, shutdown, halt) avec un shell valide.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-004",
    "cat": "ACC",
    "sev": "Low",
    "title": "Durée de vie maximale des mots de passe",
    "desc": "PASS_MAX_DAYS dans /etc/login.defs (le CIS fixe 365, le STIG 60 à 180 jours selon la distribution).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-005",
    "cat": "ACC",
    "sev": "Medium",
    "title": "Algorithme de hachage des mots de passe robuste",
    "desc": "ENCRYPT_METHOD SHA512 ou YESCRYPT.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-006",
    "cat": "ACC",
    "sev": "Medium",
    "title": "Longueur minimale des mots de passe",
    "desc": "minlen de pam_pwquality (pwquality.conf ou PAM).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-007",
    "cat": "ACC",
    "sev": "Medium",
    "title": "Verrouillage après échecs d'authentification",
    "desc": "deny de pam_faillock (0 ou absent : pas de verrouillage).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-008",
    "cat": "ACC",
    "sev": "Low",
    "title": "UMASK par défaut restrictif",
    "desc": "UMASK de /etc/login.defs : 027 au moins (CIS), 077 (STIG, ANSSI renforcé).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-009",
    "cat": "ACC",
    "sev": "Low",
    "title": "Expiration des sessions shell inactives (TMOUT)",
    "desc": "Plus petite valeur de TMOUT définie dans /etc/profile, /etc/profile.d ou /etc/bash.bashrc.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-ACC-010",
    "cat": "ACC",
    "sev": "Medium",
    "title": "Commande su réservée à un groupe",
    "desc": "pam_wheel.so avec use_uid dans /etc/pam.d/su.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SUDO-001",
    "cat": "SUDO",
    "sev": "Medium",
    "title": "sudo exécute les commandes dans un pseudo-terminal",
    "desc": "Defaults use_pty.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SUDO-002",
    "cat": "SUDO",
    "sev": "Low",
    "title": "Journal sudo dédié",
    "desc": "Defaults logfile=...",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SUDO-003",
    "cat": "SUDO",
    "sev": "Medium",
    "title": "Pas de règle sudo sans mot de passe (NOPASSWD)",
    "desc": "Nombre de règles NOPASSWD dans /etc/sudoers et /etc/sudoers.d.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SUDO-004",
    "cat": "SUDO",
    "sev": "High",
    "title": "Pas de directive sudo !authenticate",
    "desc": "Nombre de directives !authenticate.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SUDO-005",
    "cat": "SUDO",
    "sev": "Low",
    "title": "Directives sudo recommandées par l'ANSSI",
    "desc": "Directives manquantes parmi noexec, requiretty, use_pty, umask=0077, ignore_dot et env_reset.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SUDO-006",
    "cat": "SUDO",
    "sev": "Low",
    "title": "Délai de réauthentification sudo",
    "desc": "timestamp_timeout en minutes (15 par défaut).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-001",
    "cat": "KRN",
    "sev": "Medium",
    "title": "Randomisation de l'espace d'adressage (ASLR)",
    "desc": "kernel.randomize_va_space = 2.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-002",
    "cat": "KRN",
    "sev": "Medium",
    "title": "Adresses du noyau masquées",
    "desc": "kernel.kptr_restrict : 2 pour l'ANSSI, 1 au moins pour le CIS et le STIG.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-003",
    "cat": "KRN",
    "sev": "Low",
    "title": "Accès au journal du noyau restreint",
    "desc": "kernel.dmesg_restrict = 1.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-004",
    "cat": "KRN",
    "sev": "Medium",
    "title": "ptrace restreint (Yama)",
    "desc": "kernel.yama.ptrace_scope >= 1.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-005",
    "cat": "KRN",
    "sev": "Medium",
    "title": "eBPF non privilégié désactivé",
    "desc": "kernel.unprivileged_bpf_disabled >= 1.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-006",
    "cat": "KRN",
    "sev": "Low",
    "title": "Événements de performance restreints",
    "desc": "kernel.perf_event_paranoid >= 2.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-007",
    "cat": "KRN",
    "sev": "Low",
    "title": "Touche SysRq désactivée",
    "desc": "kernel.sysrq = 0.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-008",
    "cat": "KRN",
    "sev": "Medium",
    "title": "Protection des liens symboliques et physiques",
    "desc": "fs.protected_symlinks = 1 et fs.protected_hardlinks = 1.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-009",
    "cat": "KRN",
    "sev": "Low",
    "title": "Protection des FIFO et fichiers dans les répertoires partagés",
    "desc": "fs.protected_fifos = 2 et fs.protected_regular = 2.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-010",
    "cat": "KRN",
    "sev": "Medium",
    "title": "Pas de vidage mémoire des programmes setuid",
    "desc": "fs.suid_dumpable = 0.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-KRN-011",
    "cat": "KRN",
    "sev": "Low",
    "title": "Vidages mémoire restreints",
    "desc": "Limite « hard core 0 » ou systemd-coredump Storage=none.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-001",
    "cat": "NET",
    "sev": "Medium",
    "title": "Routage IP désactivé",
    "desc": "net.ipv4.ip_forward = 0 et net.ipv6.conf.all.forwarding = 0 (hors hôtes déclarés routeurs).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-002",
    "cat": "NET",
    "sev": "Medium",
    "title": "Redirections ICMP refusées",
    "desc": "accept_redirects = 0 (IPv4 all et default, IPv6 all).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-003",
    "cat": "NET",
    "sev": "Medium",
    "title": "Envoi de redirections ICMP désactivé",
    "desc": "send_redirects = 0 (all et default).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-004",
    "cat": "NET",
    "sev": "Medium",
    "title": "Routage par la source refusé",
    "desc": "accept_source_route = 0 (IPv4 all et default, IPv6 all).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-005",
    "cat": "NET",
    "sev": "Low",
    "title": "Filtrage par chemin inverse",
    "desc": "net.ipv4.conf.all.rp_filter = 1.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-006",
    "cat": "NET",
    "sev": "Low",
    "title": "Protection SYN cookies",
    "desc": "net.ipv4.tcp_syncookies = 1.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-007",
    "cat": "NET",
    "sev": "Low",
    "title": "Paquets martiens journalisés",
    "desc": "log_martians = 1 (all et default).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-008",
    "cat": "NET",
    "sev": "Low",
    "title": "Ping de diffusion ignoré",
    "desc": "net.ipv4.icmp_echo_ignore_broadcasts = 1.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-009",
    "cat": "NET",
    "sev": "Low",
    "title": "Annonces de routeur IPv6 refusées",
    "desc": "net.ipv6.conf.all.accept_ra = 0 et default.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-010",
    "cat": "NET",
    "sev": "Low",
    "title": "Redirections ICMP « sûres » refusées",
    "desc": "net.ipv4.conf.all.secure_redirects = 0.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-011",
    "cat": "NET",
    "sev": "High",
    "title": "Pare-feu local actif",
    "desc": "firewalld, ufw ou nftables actif avec un jeu de règles, ou règles iptables chargées.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-NET-012",
    "cat": "NET",
    "sev": "Low",
    "title": "Protocoles réseau peu utilisés non chargeables",
    "desc": "Modules dccp, sctp, rds et tipc.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-001",
    "cat": "FS",
    "sev": "Low",
    "title": "/tmp sur une partition distincte",
    "desc": "Point de montage dédié (partition ou tmpfs).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-002",
    "cat": "FS",
    "sev": "Medium",
    "title": "/tmp monté nodev, nosuid, noexec",
    "desc": "Options de montage de /tmp.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-003",
    "cat": "FS",
    "sev": "Medium",
    "title": "/dev/shm monté nodev, nosuid, noexec",
    "desc": "Options de montage de /dev/shm.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-004",
    "cat": "FS",
    "sev": "Low",
    "title": "Partitions distinctes pour /var, /var/log, /var/log/audit et /home",
    "desc": "Nombre de ces arborescences sans point de montage dédié.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-005",
    "cat": "FS",
    "sev": "Medium",
    "title": "Sticky bit sur les répertoires inscriptibles par tous",
    "desc": "Répertoires inscriptibles par tous sans sticky bit sur les systèmes de fichiers locaux.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-006",
    "cat": "FS",
    "sev": "High",
    "title": "Droits des fichiers de comptes",
    "desc": "/etc/shadow et /etc/gshadow 0640 au plus, /etc/passwd et /etc/group 0644 au plus, propriétaire root.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-007",
    "cat": "FS",
    "sev": "Low",
    "title": "Systèmes de fichiers inutilisés non chargeables",
    "desc": "Modules cramfs, freevxfs, hfs, hfsplus et jffs2.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-008",
    "cat": "FS",
    "sev": "Low",
    "title": "Stockage USB non chargeable",
    "desc": "Module usb-storage.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-FS-009",
    "cat": "FS",
    "sev": "Low",
    "title": "Périphériques USB contrôlés (USBGuard)",
    "desc": "Bonne pratique Ataraxie : USBGuard n'autorise que les périphériques USB connus, contre les clés piégées et les faux claviers.",
    "extra": true,
    "roles": [],
    "refs": [],
    "lvl": "maximal"
   },
   {
    "id": "HSF-L-SVC-001",
    "cat": "SVC",
    "sev": "High",
    "title": "Serveurs et clients en clair absents",
    "desc": "Paquets telnet, rsh, tftp, xinetd et NIS installés.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SVC-002",
    "cat": "SVC",
    "sev": "Low",
    "title": "Avahi inactif",
    "desc": "avahi-daemon (mDNS/DNS-SD).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SVC-003",
    "cat": "SVC",
    "sev": "Low",
    "title": "Service d'impression CUPS inactif",
    "desc": "cups (serveurs).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SVC-004",
    "cat": "SVC",
    "sev": "Low",
    "title": "rpcbind inactif",
    "desc": "rpcbind (sauf serveur ou client NFSv3).",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SVC-005",
    "cat": "SVC",
    "sev": "Medium",
    "title": "Synchronisation du temps active",
    "desc": "chronyd, systemd-timesyncd ou ntpd actif et horloge synchronisée.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-SVC-006",
    "cat": "SVC",
    "sev": "Low",
    "title": "Redémarrage par Ctrl-Alt-Suppr désactivé",
    "desc": "ctrl-alt-del.target masqué.",
    "extra": false,
    "roles": [],
    "refs": [
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-LOG-001",
    "cat": "LOG",
    "sev": "High",
    "title": "auditd installé et actif",
    "desc": "Service auditd actif.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-LOG-002",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Audit actif dès le démarrage",
    "desc": "audit=1 sur la ligne de commande du noyau.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-LOG-003",
    "cat": "LOG",
    "sev": "Low",
    "title": "File d'attente d'audit dimensionnée",
    "desc": "audit_backlog_limit >= 8192 sur la ligne de commande du noyau.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-LOG-004",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Audit des modifications des comptes et groupes",
    "desc": "Fichiers sans règle de surveillance parmi /etc/passwd, /etc/group, /etc/shadow, /etc/gshadow, /etc/security/opasswd.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-LOG-005",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Audit des modifications de sudo",
    "desc": "Règles de surveillance de /etc/sudoers et /etc/sudoers.d.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-LOG-006",
    "cat": "LOG",
    "sev": "Low",
    "title": "Règles d'audit verrouillées",
    "desc": "-e 2 : les règles ne peuvent plus être modifiées sans redémarrage.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-LOG-007",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Journaux persistants",
    "desc": "journald Storage=persistent ou rsyslog actif.",
    "extra": false,
    "roles": [],
    "refs": [
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-LOG-008",
    "cat": "LOG",
    "sev": "Medium",
    "title": "Journaux transmis à un collecteur central",
    "desc": "rsyslog (omfwd, @, @@) ou systemd-journal-upload configuré.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-MAC-001",
    "cat": "MAC",
    "sev": "Medium",
    "title": "SELinux en mode enforcing",
    "desc": "getenforce = Enforcing (familles Red Hat).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-MAC-002",
    "cat": "MAC",
    "sev": "Medium",
    "title": "AppArmor actif avec des profils appliqués",
    "desc": "AppArmor activé et aucun processus confinable non confiné (familles Debian et SUSE).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-BOOT-001",
    "cat": "BOOT",
    "sev": "Medium",
    "title": "Mot de passe du chargeur GRUB",
    "desc": "Utilisateur et mot de passe chiffré (password_pbkdf2) dans la configuration GRUB.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-BOOT-002",
    "cat": "BOOT",
    "sev": "Low",
    "title": "Droits de la configuration GRUB",
    "desc": "grub.cfg en 0600 au plus (0400 pour certains benchmarks), propriétaire root.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-UPD-001",
    "cat": "UPD",
    "sev": "High",
    "title": "Aucune mise à jour de sécurité en attente",
    "desc": "Calculé sur le cache local des paquets, sans le rafraîchir (lecture seule) : l'âge du cache est indiqué.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-UPD-002",
    "cat": "UPD",
    "sev": "High",
    "title": "Vérification des signatures de paquets",
    "desc": "Dépôts sans vérification de signature (gpgcheck=0, [trusted=yes], AllowUnauthenticated).",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-UPD-003",
    "cat": "UPD",
    "sev": "Critical",
    "title": "Version de distribution supportée",
    "desc": "Table de cycle de vie du catalogue, à tenir à jour (support standard ou LTS de l'éditeur).",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-UPD-004",
    "cat": "UPD",
    "sev": "Medium",
    "title": "Mises à jour appliquées récemment",
    "desc": "Jours écoulés depuis la dernière installation de paquet, comparés au seuil de la fiche de mission (MAX_DAYS_SINCE_UPDATE).",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-UPD-005",
    "cat": "UPD",
    "sev": "Low",
    "title": "Mises à jour de sécurité automatiques",
    "desc": "Bonne pratique Ataraxie : unattended-upgrades (Debian, Ubuntu) ou dnf-automatic (RHEL et dérivées) installe les correctifs de sécurité sans attendre une intervention.",
    "extra": true,
    "roles": [],
    "refs": [],
    "lvl": "maximal"
   },
   {
    "id": "HSF-L-INT-001",
    "cat": "INT",
    "sev": "Low",
    "title": "Contrôle d'intégrité des fichiers (AIDE)",
    "desc": "AIDE installé.",
    "extra": false,
    "roles": [],
    "refs": [
     "ANSSI",
     "CIS",
     "STIG"
    ],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-CRY-001",
    "cat": "CRY",
    "sev": "Medium",
    "title": "Politique cryptographique système hors LEGACY",
    "desc": "update-crypto-policies --show différent de LEGACY (familles Red Hat récentes).",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-001",
    "cat": "DOCKER",
    "sev": "Medium",
    "title": "Communication libre entre conteneurs désactivée",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : icc false dans daemon.json ; les conteneurs du réseau par défaut ne se parlent que par des liens déclarés.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-002",
    "cat": "DOCKER",
    "sev": "Medium",
    "title": "Élévation de privilèges bloquée dans les conteneurs",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : no-new-privileges true ; un processus d'un conteneur ne peut pas gagner de privilèges (setuid).",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-003",
    "cat": "DOCKER",
    "sev": "Low",
    "title": "Conteneurs maintenus pendant un redémarrage de Docker",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : live-restore true ; les conteneurs continuent de tourner quand le démon redémarre ou est mis à jour.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-004",
    "cat": "DOCKER",
    "sev": "Low",
    "title": "Proxy réseau en espace utilisateur désactivé",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : userland-proxy false ; la redirection des ports publiés passe par le noyau, sans processus docker-proxy.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-005",
    "cat": "DOCKER",
    "sev": "Medium",
    "title": "Espaces de noms utilisateur activés (userns-remap)",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : root dans un conteneur correspond à un utilisateur sans privilège de l'hôte.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-006",
    "cat": "DOCKER",
    "sev": "Critical",
    "title": "API Docker non exposée sur le réseau sans TLS",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : une API Docker sur TCP sans vérification TLS des clients donne la main sur l'hôte à quiconque la joint.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-007",
    "cat": "DOCKER",
    "sev": "Medium",
    "title": "Socket Docker réservé à root et au groupe docker",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : /var/run/docker.sock appartient à root, sans droit pour les autres utilisateurs.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-008",
    "cat": "DOCKER",
    "sev": "Low",
    "title": "Groupe docker sans membre",
    "desc": "Bonne pratique Ataraxie (thème traité par l'ANSSI) : appartenir au groupe docker revient à être root sur l'hôte ; l'administration passe par sudo.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-009",
    "cat": "DOCKER",
    "sev": "High",
    "title": "Aucun conteneur privilégié",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : un conteneur --privileged a accès à tous les périphériques et peut prendre le contrôle de l'hôte.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-010",
    "cat": "DOCKER",
    "sev": "High",
    "title": "Socket Docker non monté dans un conteneur",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : monter docker.sock dans un conteneur lui donne la main sur tout Docker, donc sur l'hôte.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-011",
    "cat": "DOCKER",
    "sev": "Medium",
    "title": "Aucun conteneur sur le réseau de l'hôte",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark) : --network host retire l'isolation réseau du conteneur.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   },
   {
    "id": "HSF-L-DCK-012",
    "cat": "DOCKER",
    "sev": "Low",
    "title": "Conteneurs lancés avec un utilisateur non root",
    "desc": "Bonne pratique Ataraxie (thème traité par le CIS Docker Benchmark et l'ANSSI) : un processus root dans un conteneur aggrave toute évasion.",
    "extra": false,
    "roles": [],
    "refs": [],
    "lvl": "standard"
   }
  ]
 }
};
