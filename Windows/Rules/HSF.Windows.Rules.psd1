# Catalogue de règles Ataraxie - Windows. Fichier généré par Tools/gen_windows_catalog.py : ne pas modifier à la main.
@{
    SchemaVersion = '1.0'
    CatalogVersion = '0.1.1'
    Platform = 'Windows'
    Generated = '2026-11-25'
    Sources = @{
        HardeningKitty = 'https://github.com/scipag/HardeningKitty (listes de constats, licence MIT)'
        Notice = 'Valeurs Microsoft et CIS relevées automatiquement ; références ANSSI saisies et qualifiées (Exacte ou Thematique).'
    }
    Documents = @{
        'ANSSI-PA-099' = @{
            Source = 'ANSSI'
            Title = 'Recommandations relatives à l''administration sécurisée des SI reposant sur Microsoft Active Directory (ANSSI-PA-099)'
            Version = '1.0'
            Date = '2023-10-02'
            Url = 'https://messervices.cyber.gouv.fr/guides/recommandations-pour-ladministration-securisee-des-si-reposant-sur-ad'
        }
        'ANSSI-PB-090' = @{
            Source = 'ANSSI'
            Title = 'Recommandations de sécurité pour la journalisation des systèmes Microsoft Windows en environnement Active Directory (ANSSI-PB-090)'
            Version = '1.0'
            Date = '2022-01-28'
            Url = 'https://cyber.gouv.fr/publications/recommandations-de-securite-pour-la-journalisation-des-systemes-microsoft-windows-en'
        }
        'ANSSI-BP-039' = @{
            Source = 'ANSSI'
            Title = 'Mise en œuvre des fonctionnalités de sécurité de Windows 10 reposant sur la virtualisation (ANSSI-BP-039)'
            Version = '1.0'
            Date = '2017-11-08'
            Url = 'https://cyber.gouv.fr/publications/mise-en-oeuvre-des-fonctionnalites-de-securite-de-windows-10-reposant-sur-la'
        }
        'ANSSI-ESS-MBR' = @{
            Source = 'ANSSI'
            Title = 'Les Essentiels - Sécurisation initiale d''un serveur membre (AD DS)'
            Version = '1.0'
            Date = '2025-10-03'
            Url = 'https://messervices.cyber.gouv.fr/guides/mise-en-oeuvre-securisee-dun-serveur-windows'
        }
        'ANSSI-ESS-DC' = @{
            Source = 'ANSSI'
            Title = 'Les Essentiels - Sécurisation initiale d''un contrôleur de domaine'
            Version = '1.0'
            Date = '2025-10-03'
            Url = 'https://messervices.cyber.gouv.fr/guides/mise-en-oeuvre-securisee-dun-serveur-windows'
        }
        'ANSSI-ESS-AUT' = @{
            Source = 'ANSSI'
            Title = 'Les Essentiels - Sécurisation initiale d''un serveur autonome'
            Version = '1.0'
            Date = '2025-10-03'
            Url = 'https://messervices.cyber.gouv.fr/guides/mise-en-oeuvre-securisee-dun-serveur-windows'
        }
        'MS-WS2025' = @{
            Source = 'Microsoft'
            Title = 'Windows Server 2025 Security Baseline (Security Compliance Toolkit)'
            Version = '2602'
            Date = '2026-02'
            Url = 'https://www.microsoft.com/en-us/download/details.aspx?id=55319'
        }
        'MS-W11' = @{
            Source = 'Microsoft'
            Title = 'Windows 11 v25H2 Security Baseline (Security Compliance Toolkit)'
            Version = '25H2'
            Date = '2025'
            Url = 'https://www.microsoft.com/en-us/download/details.aspx?id=55319'
        }
        'MS-MDI' = @{
            Source = 'Microsoft'
            Title = 'Microsoft Defender for Identity - évaluation de sécurité : contrôleurs de domaine exposant le service Spouleur d''impression'
            Version = 'en ligne'
            Date = ''
            Url = 'https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-print-spooler'
        }
        'MS-LAPS' = @{
            Source = 'Microsoft'
            Title = 'Windows LAPS - prise en charge de Microsoft LAPS historique (obsolète)'
            Version = 'en ligne'
            Date = ''
            Url = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-scenarios-legacy'
        }
        'MS-LIFECYCLE' = @{
            Source = 'Microsoft'
            Title = 'Politique de cycle de vie Microsoft (dates de fin de support)'
            Version = 'en ligne'
            Date = ''
            Url = 'https://learn.microsoft.com/en-us/lifecycle/products/'
        }
        'CIS-WS2025' = @{
            Source = 'CIS'
            Title = 'CIS Microsoft Windows Server 2025 Benchmark'
            Version = '1.0.0'
            Date = ''
            Url = 'https://www.cisecurity.org/benchmark/microsoft_windows_server'
        }
        'CIS-W11' = @{
            Source = 'CIS'
            Title = 'CIS Microsoft Windows 11 Enterprise Benchmark'
            Version = '4.0.0'
            Date = ''
            Url = 'https://www.cisecurity.org/benchmark/microsoft_windows_desktop'
        }
    }
    Lifecycle = @(
        @{
            Build = 9600
            Name = 'Windows Server 2012 R2 / Windows 8.1'
            EndOfSupport = '2023-10-10'
            ProductType = 'Any'
        }
        @{
            Build = 14393
            Name = 'Windows 10 Entreprise LTSB 2016'
            EndOfSupport = '2026-10-13'
            ProductType = 'Workstation'
            EditionPattern = 'EnterpriseS'
        }
        @{
            Build = 14393
            Name = 'Windows Server 2016'
            EndOfSupport = '2027-01-12'
            ProductType = 'Server'
        }
        @{
            Build = 17763
            Name = 'Windows 10 Entreprise LTSC 2019'
            EndOfSupport = '2029-01-09'
            ProductType = 'Workstation'
            EditionPattern = 'EnterpriseS'
        }
        @{
            Build = 17763
            Name = 'Windows Server 2019'
            EndOfSupport = '2029-01-09'
            ProductType = 'Server'
        }
        @{
            Build = 19044
            Name = 'Windows 10 Entreprise LTSC 2021'
            EndOfSupport = '2027-01-12'
            ProductType = 'Workstation'
            EditionPattern = 'EnterpriseS'
        }
        @{
            Build = 19044
            Name = 'Windows 10 21H2'
            EndOfSupport = '2024-06-11'
            ProductType = 'Workstation'
        }
        @{
            Build = 19045
            Name = 'Windows 10 22H2'
            EndOfSupport = '2025-10-14'
            ProductType = 'Workstation'
        }
        @{
            Build = 20348
            Name = 'Windows Server 2022'
            EndOfSupport = '2031-10-14'
            ProductType = 'Server'
        }
        @{
            Build = 22621
            Name = 'Windows 11 22H2 (Entreprise)'
            EndOfSupport = '2025-10-14'
            ProductType = 'Workstation'
        }
        @{
            Build = 22631
            Name = 'Windows 11 23H2 (Entreprise)'
            EndOfSupport = '2026-11-10'
            ProductType = 'Workstation'
        }
        @{
            Build = 26100
            Name = 'Windows 11 Entreprise LTSC 2024'
            EndOfSupport = '2029-10-09'
            ProductType = 'Workstation'
            EditionPattern = 'EnterpriseS'
        }
        @{
            Build = 26100
            Name = 'Windows 11 24H2 (Entreprise)'
            EndOfSupport = '2027-10-12'
            ProductType = 'Workstation'
        }
        @{
            Build = 26100
            Name = 'Windows Server 2025'
            EndOfSupport = '2034-11-14'
            ProductType = 'Server'
        }
        @{
            Build = 26200
            Name = 'Windows 11 25H2 (Entreprise)'
            EndOfSupport = '2028-10-10'
            ProductType = 'Workstation'
        }
    )
    Categories = @{
        LAPS = 'LAPS (mot de passe de l''administrateur local)'
        ADMIN = 'Administrateurs locaux et droits de connexion'
        SMB = 'SMB (signature, SMBv1)'
        LSA = 'Protection LSA et identifiants'
        NTLM = 'NTLM et LM'
        KRB = 'Kerberos'
        LDAP = 'Signature LDAP'
        VBS = 'VBS, HVCI et Credential Guard'
        NET = 'Résolution de noms et routage'
        RDP = 'Bureau à distance'
        WINRM = 'WinRM'
        UAC = 'Contrôle de compte d''utilisateur'
        LOG = 'Journaux d''événements'
        AUDIT = 'Stratégie d''audit avancée'
        DEF = 'Microsoft Defender'
        SYS = 'Système (support, correctifs, BitLocker, pare-feu)'
    }
    CategoryOrder = @('LAPS', 'ADMIN', 'SMB', 'LSA', 'NTLM', 'KRB', 'LDAP', 'VBS', 'NET', 'RDP', 'WINRM', 'UAC', 'LOG', 'AUDIT', 'DEF', 'SYS')
    Rules = @(
        @{
            Id = 'HSF-W-LAPS-001'
            Category = 'LAPS'
            Severity = 'High'
            Title = 'Mot de passe du compte administrateur local géré par LAPS'
            Description = 'Une solution LAPS (Windows LAPS ou LAPS historique) doit diversifier et renouveler automatiquement le mot de passe du compte administrateur local, pour empêcher la réutilisation d''un même secret entre machines.'
            Roles = @('Workstation', 'MemberServer')
            RequiresDomain = $true
            Check = @{
                Type = 'Custom'
                Function = 'LapsManaged'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R30'
                    Title = 'Diversifier et renouveler automatiquement les mots de passe des comptes admin locaux'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = 'En-tête'
                    Title = 'Mots de passe administrateur locaux robustes et distincts, LAPS fortement recommandé'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Configure password backup directory'
                    Op = 'ge'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'LAPS: Configure password backup directory'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Configure password backup directory'
                    Op = 'ge'
                    Value = 1
                    Roles = @('MemberServer')
                    Id = '18.9.25.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Configure password backup directory'
                    Op = 'ge'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.9.25.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > LAPS > Configurer le répertoire de sauvegarde des mots de passe = Active Directory'
                Risks = 'Vérifier que le schéma AD est étendu pour Windows LAPS et que les comptes d''ordinateurs ont le droit d''écrire leurs attributs LAPS.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LAPS-002'
            Category = 'LAPS'
            Severity = 'Medium'
            Title = 'Windows LAPS utilisé plutôt que LAPS historique'
            Description = 'Microsoft considère LAPS historique (AdmPwd) comme obsolète ; Windows LAPS chiffre les mots de passe et sait protéger le compte DSRM.'
            Roles = @('Workstation', 'MemberServer')
            RequiresDomain = $true
            Check = @{
                Type = 'Custom'
                Function = 'LapsLegacyOnly'
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-LAPS'
                    Id = 'Legacy LAPS'
                    Title = 'Microsoft LAPS historique est obsolète'
                    Nature = 'AvisEditeur'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 0
                }
            )
            Remediation = @{
                Gpo = 'Migrer les stratégies AdmPwd vers les stratégies Système > LAPS (Windows LAPS).'
                Risks = 'Ne pas activer simultanément LAPS historique et Windows LAPS en mode émulation sur le même compte.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LAPS-003'
            Category = 'LAPS'
            Severity = 'Medium'
            Title = 'Chiffrement des mots de passe Windows LAPS dans AD'
            Description = 'Avec une sauvegarde dans Active Directory, le chiffrement limite la lecture du mot de passe au groupe de déchiffrement autorisé (niveau fonctionnel 2016 requis).'
            Roles = @('Workstation', 'MemberServer')
            RequiresDomain = $true
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
                        Name = 'ADPasswordEncryptionEnabled'
                        Default = 0
                    }
                )
                OnlyIf = @{
                    Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
                    Name = 'BackupDirectory'
                    Op = 'eq'
                    Value = 2
                }
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Enable password encryption'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'LAPS: Enable password encryption'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Enable password encryption'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer')
                    Id = '18.9.25.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Enable password encryption'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.9.25.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > LAPS > Activer le chiffrement du mot de passe = Activé'
                Risks = 'Exige le niveau fonctionnel de domaine 2016 et un groupe de déchiffrement par tier.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LAPS-004'
            Category = 'LAPS'
            Severity = 'Low'
            Title = 'Longueur et complexité des mots de passe Windows LAPS'
            Description = 'Longueur et classes de caractères des mots de passe générés par Windows LAPS.'
            Roles = @('Workstation', 'MemberServer')
            RequiresDomain = $true
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
                        Name = 'PasswordLength'
                        Default = 14
                    }
                )
                OnlyIf = @{
                    Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
                    Name = 'BackupDirectory'
                    Op = 'ge'
                    Value = 1
                }
            }
            Target = @{
                Op = 'ge'
                Value = 15
            }
            References = @(
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Password Settings: Password Length'
                    Op = 'ge'
                    Value = 15
                    Roles = @('MemberServer')
                    Id = '18.9.25.5'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Password Settings: Password Length'
                    Op = 'ge'
                    Value = 15
                    Roles = @('Workstation')
                    Id = '18.9.25.5'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > LAPS > Paramètres de mot de passe : longueur >= 15, complexité 4'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LAPS-005'
            Category = 'LAPS'
            Severity = 'Low'
            Title = 'Durée de vie des mots de passe Windows LAPS'
            Description = 'Âge maximal du mot de passe avant renouvellement automatique.'
            Roles = @('Workstation', 'MemberServer')
            RequiresDomain = $true
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
                        Name = 'PasswordAgeDays'
                        Default = 30
                    }
                )
                OnlyIf = @{
                    Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
                    Name = 'BackupDirectory'
                    Op = 'ge'
                    Value = 1
                }
            }
            Target = @{
                Op = 'le'
                Value = 30
            }
            References = @(
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Password Settings: Password Age (Days)'
                    Op = 'le'
                    Value = 30
                    Roles = @('MemberServer')
                    Id = '18.9.25.6'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'LAPS: Password Settings: Password Age (Days)'
                    Op = 'le'
                    Value = 30
                    Roles = @('Workstation')
                    Id = '18.9.25.6'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > LAPS > Paramètres de mot de passe : âge <= 30 jours'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-001'
            Category = 'ADMIN'
            Severity = 'Critical'
            Title = 'Aucun groupe large dans le groupe Administrateurs local'
            Description = 'Tout le monde, Utilisateurs authentifiés, Utilisateurs du domaine, Ordinateurs du domaine, Utilisateurs ou INTERACTIF dans le groupe Administrateurs local donnent le contrôle de la machine à presque tout le SI.'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'Custom'
                Function = 'LocalAdminBroad'
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R12'
                    Title = 'Octroyer les droits et privilèges par délégation fine'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 0
                    Level = 'Standard'
                }
            )
            Remediation = @{
                Gpo = 'Retirer ces principaux du groupe Administrateurs (Groupes restreints ou Préférences > Utilisateurs et groupes locaux, action Mettre à jour).'
                Risks = 'Identifier au préalable les applications qui reposent sur ces droits.'
            }
            ExceptionsAllowed = $false
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-002'
            Category = 'ADMIN'
            Severity = 'High'
            Title = 'Pas de groupe privilégié Tier 0 dans les administrateurs locaux hors Tier 0'
            Description = 'Admins du domaine, Administrateurs de l''entreprise ou Administrateurs du schéma dans le groupe Administrateurs d''un serveur ou poste hors Tier 0 exposent des identités Tier 0 sur des actifs moins sûrs.'
            Roles = @('Workstation', 'MemberServer')
            RequiresDomain = $true
            Check = @{
                Type = 'Custom'
                Function = 'LocalAdminTier0'
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R8'
                    Title = 'Cloisonner l''administration de chaque Tier'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 0
                    Level = 'Standard'
                }
            )
            Remediation = @{
                Gpo = 'Retirer Admins du domaine du groupe Administrateurs local (Préférences > Utilisateurs et groupes locaux) et appliquer les GPO de refus d''ouverture de session pour les comptes Tier 0.'
                Risks = 'Vérifier qu''un groupe d''administration du tier de la machine existe et est peuplé avant le retrait.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-003'
            Category = 'ADMIN'
            Severity = 'Medium'
            Title = 'Aucun compte utilisateur nominatif directement administrateur local'
            Description = 'Les droits d''administration locale doivent passer par des groupes de délégation (T1-D-..., T2-D-...), pas par des comptes ajoutés un à un ; le compte intégré (RID 500) est toléré.'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'Custom'
                Function = 'LocalAdminDirectUsers'
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R12'
                    Title = 'Octroyer les droits et privilèges par délégation fine'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 0
                    Level = 'Standard'
                }
            )
            Remediation = @{
                Gpo = 'Remplacer les comptes par le groupe de délégation du tier (Préférences > Utilisateurs et groupes locaux).'
                Risks = 'Aucun si le groupe de remplacement contient les mêmes personnes.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-004'
            Category = 'ADMIN'
            Severity = 'Medium'
            Title = 'Administrateurs locaux limités à la liste autorisée de la fiche de mission'
            Description = 'Compare les membres du groupe Administrateurs à la liste autorisée par tier (LocalAdmins.Allowed). Sans liste, la règle n''est pas évaluée.'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'Custom'
                Function = 'LocalAdminAllowed'
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R12'
                    Title = 'Octroyer les droits et privilèges par délégation fine'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 0
                    Level = 'Standard'
                }
            )
            Remediation = @{
                Gpo = 'Groupes restreints ou Préférences > Utilisateurs et groupes locaux, action Mettre à jour avec suppression des membres non listés.'
                Risks = 'Une suppression systématique des membres non listés peut retirer un compte de service : tester sur un pilote.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-005'
            Category = 'ADMIN'
            Severity = 'Medium'
            Title = 'Restrictions UAC à distance pour les comptes locaux (LocalAccountTokenFilterPolicy)'
            Description = 'Avec la valeur 0, un compte local administrateur n''obtient pas de jeton complet à travers le réseau, ce qui freine les déplacements latéraux par condensat (pass-the-hash).'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
                        Name = 'LocalAccountTokenFilterPolicy'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R61'
                    Title = 'Traiter les risques spécifiques de réutilisabilité des condensats NTLM et des secrets Kerberos'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 0
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Apply UAC restrictions to local accounts on network logons'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer')
                    Id = 'Apply UAC restrictions to local accounts on network logons'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Apply UAC restrictions to local accounts on network logons'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = 'Apply UAC restrictions to local accounts on network logons'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Apply UAC restrictions to local accounts on network logons'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer')
                    Id = '18.4.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Apply UAC restrictions to local accounts on network logons'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '18.4.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'MS Security Guide > Apply UAC restrictions to local accounts on network logons = Enabled'
                Risks = 'Les outils qui administrent à distance avec un compte local cessent de fonctionner : utiliser un compte du domaine.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-006'
            Category = 'ADMIN'
            Severity = 'Medium'
            Title = 'Comptes locaux interdits d''accès réseau'
            Description = 'Le droit « Interdire l''accès à cet ordinateur à partir du réseau » doit contenir les comptes locaux (S-1-5-114 sur les serveurs, S-1-5-113 sur les postes).'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'UserRight'
                Right = 'SeDenyNetworkLogonRight'
            }
            Target = @{
                Op = 'contains'
                Value = @('S-1-5-114')
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R61'
                    Title = 'Traiter les risques spécifiques de réutilisabilité des condensats NTLM et des secrets Kerberos'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'contains'
                    Value = @('S-1-5-114')
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Deny access to this computer from the network'
                    Op = 'contains'
                    Value = @('S-1-5-114')
                    Roles = @('MemberServer')
                    Id = 'Deny access to this computer from the network'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Deny access to this computer from the network'
                    Op = 'contains'
                    Value = @('S-1-5-113')
                    Roles = @('Workstation')
                    Id = 'Deny access to this computer from the network'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Deny access to this computer from the network'
                    Op = 'contains'
                    Value = @('S-1-5-32-546', 'S-1-5-114')
                    Roles = @('MemberServer')
                    Id = '2.2.22'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Deny access to this computer from the network'
                    Op = 'contains'
                    Value = @('S-1-5-32-546', 'S-1-5-113')
                    Roles = @('Workstation')
                    Id = '2.2.16'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Stratégies locales > Attribution des droits utilisateur > Interdire l''accès à cet ordinateur à partir du réseau'
                Risks = 'Bloque l''administration à distance par compte local : prévoir un compte du domaine.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-007'
            Category = 'ADMIN'
            Severity = 'Low'
            Title = 'Comptes locaux interdits de connexion Bureau à distance'
            Description = 'Le droit « Interdire l''ouverture de session par les services Bureau à distance » doit contenir les comptes locaux.'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'UserRight'
                Right = 'SeDenyRemoteInteractiveLogonRight'
            }
            Target = @{
                Op = 'contains'
                Value = @('S-1-5-114')
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R83'
                    Title = 'Restreindre les comptes de connexion autorisés pour le déport d''affichage'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'contains'
                    Value = @('S-1-5-114')
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Deny log on through Remote Desktop Services'
                    Op = 'contains'
                    Value = @('S-1-5-114', 'S-1-5-32-546')
                    Roles = @('MemberServer')
                    Id = 'Deny log on through Remote Desktop Services'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Deny log on through Remote Desktop Services'
                    Op = 'contains'
                    Value = @('S-1-5-113')
                    Roles = @('Workstation')
                    Id = 'Deny log on through Remote Desktop Services'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Deny log on through Remote Desktop Services'
                    Op = 'contains'
                    Value = @('S-1-5-32-546', 'S-1-5-113')
                    Roles = @('MemberServer')
                    Id = '2.2.27'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Deny log on through Remote Desktop Services'
                    Op = 'contains'
                    Value = @('S-1-5-32-546', 'S-1-5-113')
                    Roles = @('Workstation')
                    Id = '2.2.20'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Stratégies locales > Attribution des droits utilisateur > Interdire l''ouverture de session par les services Bureau à distance'
                Risks = 'Prévoir un accès console (hyperviseur, iLO/iDRAC) pour le compte de secours.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-008'
            Category = 'ADMIN'
            Severity = 'Medium'
            Title = 'Compte Invité désactivé'
            Description = 'Le compte Invité intégré (RID 501) doit rester désactivé.'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'Custom'
                Function = 'GuestEnabled'
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Accounts: Guest account status'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer')
                    Id = '2.3.1.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Accounts: Rename guest account'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer')
                    Id = '2.3.1.4'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Accounts: Guest account status ; Accounts: Rename guest account'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '2.3.1.1, 2.3.1.4'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Comptes : état du compte Invité = Désactivé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-009'
            Category = 'ADMIN'
            Severity = 'High'
            Title = 'Aucun groupe large dans le groupe Utilisateurs du Bureau à distance'
            Description = 'Utilisateurs du domaine ou Utilisateurs authentifiés dans « Utilisateurs du Bureau à distance » ouvrent la session interactive à tout le SI.'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'Custom'
                Function = 'RdpUsersBroad'
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R83'
                    Title = 'Restreindre les comptes de connexion autorisés pour le déport d''affichage'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 0
                    Level = 'Standard'
                }
            )
            Remediation = @{
                Gpo = 'Préférences > Utilisateurs et groupes locaux : groupe Utilisateurs du Bureau à distance'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-ADM-010'
            Category = 'ADMIN'
            Severity = 'Medium'
            Title = 'Privilège « Déboguer des programmes » réservé aux Administrateurs'
            Description = 'SeDebugPrivilege permet de lire la mémoire de LSASS ; il ne doit être accordé qu''au groupe Administrateurs.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'UserRight'
                Right = 'SeDebugPrivilege'
            }
            Target = @{
                Op = 'subsetof'
                Value = @('S-1-5-32-544')
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Debug programs'
                    Op = 'subsetof'
                    Value = @('S-1-5-32-544')
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Debug programs'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Debug programs'
                    Op = 'subsetof'
                    Value = @('S-1-5-32-544')
                    Roles = @('Workstation')
                    Id = 'Debug programs'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Debug programs'
                    Op = 'subsetof'
                    Value = @('S-1-5-32-544')
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.2.20'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Debug programs'
                    Op = 'subsetof'
                    Value = @('S-1-5-32-544')
                    Roles = @('Workstation')
                    Id = '2.2.15'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Stratégies locales > Attribution des droits utilisateur > Déboguer des programmes = Administrateurs'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-001'
            Category = 'SMB'
            Severity = 'High'
            Title = 'Signature SMB exigée par le serveur'
            Description = 'Sans signature exigée, un attaquant peut relayer une authentification NTLM vers le service SMB de la machine.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Services\LanManServer\Parameters'
                        Name = 'RequireSecuritySignature'
                        Default = 0
                        Effective = 'Smb.Server.RequireSecuritySignature'
                        EffectiveMap = @{
                            True = 1
                            False = 0
                        }
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R76'
                    Title = 'Protéger les services SMB du Tier 0 contre les relais NTLM'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Tier0Only = $true
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network server: Digitally sign communications (always)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('DomainController')
                    Id = 'Microsoft network server: Digitally sign communications (always)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network server: Digitally sign communications (always)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Microsoft network server: Digitally sign communications (always)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network server: Digitally sign communications (always)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.9.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network server: Digitally sign communications (always)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.9.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Serveur réseau Microsoft : communications signées numériquement (toujours) = Activé'
                Risks = 'Les clients SMB très anciens (SMB1, certains NAS ou copieurs) qui ne savent pas signer seront refusés.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-002'
            Category = 'SMB'
            Severity = 'Medium'
            Title = 'Signature SMB exigée par le client'
            Description = 'Le client SMB doit refuser une session non signée, pour se protéger des serveurs usurpés.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Services\LanmanWorkstation\Parameters'
                        Name = 'RequireSecuritySignature'
                        Default = 0
                        Effective = 'Smb.Client.RequireSecuritySignature'
                        EffectiveMap = @{
                            True = 1
                            False = 0
                        }
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network client: Digitally sign communications (always)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Microsoft network client: Digitally sign communications (always)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network client: Digitally sign communications (always)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Microsoft network client: Digitally sign communications (always)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network client: Digitally sign communications (always)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.8.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network client: Digitally sign communications (always)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.8.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Client réseau Microsoft : communications signées numériquement (toujours) = Activé'
                Risks = 'L''accès à des partages hébergés par des équipements qui ne signent pas échouera.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-003'
            Category = 'SMB'
            Severity = 'High'
            Title = 'SMBv1 désactivé côté serveur'
            Description = 'SMBv1 est obsolète et a porté des vulnérabilités exploitables à distance (EternalBlue).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
                        Name = 'SMB1'
                        Default = 1
                        Effective = 'Smb.Server.EnableSMB1Protocol'
                        EffectiveMap = @{
                            True = 1
                            False = 0
                        }
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Configure SMB v1 server'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Configure SMB v1 server'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Configure SMB v1 server'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = 'Configure SMB v1 server'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Configure SMB v1 server'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.4.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Configure SMB v1 server'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '18.4.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'MS Security Guide > Configure SMB v1 server = Disabled'
                Risks = 'Les clients SMB1 (Windows XP/2003, anciens équipements) ne pourront plus se connecter.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-004'
            Category = 'SMB'
            Severity = 'High'
            Title = 'Pilote client SMBv1 désactivé'
            Description = 'Le pilote mrxsmb10 doit être désactivé (démarrage 4).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\MrxSmb10'
                        Name = 'Start'
                        Default = 4
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 4
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Configure SMB v1 client driver'
                    Op = 'eq'
                    Value = 4
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Configure SMB v1 client driver'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Configure SMB v1 client driver'
                    Op = 'eq'
                    Value = 4
                    Roles = @('Workstation')
                    Id = 'Configure SMB v1 client driver'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Configure SMB v1 client driver'
                    Op = 'eq'
                    Value = 4
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.4.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Configure SMB v1 client driver'
                    Op = 'eq'
                    Value = 4
                    Roles = @('Workstation')
                    Id = '18.4.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'MS Security Guide > Configure SMB v1 client driver = Disable driver'
                Risks = 'L''accès à des partages SMB1 échouera.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-005'
            Category = 'SMB'
            Severity = 'Medium'
            Title = 'Connexions invité non sécurisées refusées par le client SMB'
            Description = 'Une session invité n''est ni authentifiée ni signée ; elle permet l''usurpation d''un serveur de fichiers.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\LanmanWorkstation'
                        Name = 'AllowInsecureGuestAuth'
                        Default = 1
                        Effective = 'Smb.Client.EnableInsecureGuestLogons'
                        EffectiveMap = @{
                            True = 1
                            False = 0
                        }
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Lanman Workstation: Enable insecure guest logons'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Lanman Workstation: Enable insecure guest logons'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Lanman Workstation: Enable insecure guest logons'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = 'Lanman Workstation: Enable insecure guest logons'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Lanman Workstation: Enable insecure guest logons'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.6.8.4'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Lanman Workstation: Enable insecure guest logons'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '18.6.8.4'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Réseau > Station de travail Lanman > Activer les ouvertures de session invité non sécurisées = Désactivé'
                Risks = 'Certains NAS grand public exigent l''invité.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-006'
            Category = 'SMB'
            Severity = 'Medium'
            Title = 'Pas de mot de passe en clair vers des serveurs SMB tiers'
            Description = 'Le client SMB ne doit jamais envoyer de mot de passe non chiffré.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Services\LanmanWorkstation\Parameters'
                        Name = 'EnablePlainTextPassword'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network client: Send unencrypted password to third-party SMB servers'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Microsoft network client: Send unencrypted password to third-party SMB servers'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network client: Send unencrypted password to third-party SMB servers'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = 'Microsoft network client: Send unencrypted password to third-party SMB servers'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network client: Send unencrypted password to third-party SMB servers'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.8.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft network client: Send unencrypted password to third-party SMB servers'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '2.3.8.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Client réseau Microsoft : envoyer un mot de passe non chiffré aux serveurs SMB tiers = Désactivé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-007'
            Category = 'SMB'
            Severity = 'Medium'
            Title = 'Accès anonyme aux canaux nommés et partages restreint'
            Description = 'RestrictNullSessAccess = 1 empêche les sessions nulles sur les canaux nommés et partages.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Services\LanManServer\Parameters'
                        Name = 'RestrictNullSessAccess'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Restrict anonymous access to Named Pipes and Shares'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Network access: Restrict anonymous access to Named Pipes and Shares'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Restrict anonymous access to Named Pipes and Shares'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Network access: Restrict anonymous access to Named Pipes and Shares'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Restrict anonymous access to Named Pipes and Shares'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.10.10'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Restrict anonymous access to Named Pipes and Shares'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.10.9'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Accès réseau : restreindre l''accès anonyme aux canaux nommés et aux partages = Activé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-008'
            Category = 'SMB'
            Severity = 'Medium'
            Title = 'Énumération anonyme des comptes et partages interdite'
            Description = 'RestrictAnonymousSAM = 1 et RestrictAnonymous = 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'RestrictAnonymousSAM'
                        Default = 1
                    }
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'RestrictAnonymous'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Do not allow anonymous enumeration of SAM accounts ; Network access: Do not allow anonymous enumeration of SAM accounts and shares'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Network access: Do not allow anonymous enumeration of SAM accounts ; Network access: Do not allow anonymous enumeration of SAM accounts and shares'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Do not allow anonymous enumeration of SAM accounts ; Network access: Do not allow anonymous enumeration of SAM accounts and shares'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Network access: Do not allow anonymous enumeration of SAM accounts ; Network access: Do not allow anonymous enumeration of SAM accounts and shares'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Do not allow anonymous enumeration of SAM accounts ; Network access: Do not allow anonymous enumeration of SAM accounts and shares'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer')
                    Id = '2.3.10.2, 2.3.10.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Do not allow anonymous enumeration of SAM accounts ; Network access: Do not allow anonymous enumeration of SAM accounts and shares'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.10.2, 2.3.10.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Accès réseau : ne pas autoriser l''énumération anonyme des comptes SAM (et des partages) = Activé'
                Risks = 'Des applications très anciennes peuvent dépendre de sessions anonymes.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SMB-009'
            Category = 'SMB'
            Severity = 'Low'
            Title = 'Version minimale du dialecte SMB imposée'
            Description = 'Stratégie apparue avec Windows Server 2025 et Windows 11 24H2. Microsoft impose SMB 3.0.0 (768), le CIS SMB 3.1.1 (785).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            MinBuild = 26100
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\LanmanServer'
                        Name = 'MinSmb2Dialect'
                    }
                )
            }
            Target = @{
                Op = 'ge'
                Value = 768
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Lanman Server: Mandate the minimum version of SMB'
                    Op = 'eq'
                    Value = 768
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Lanman Server: Mandate the minimum version of SMB'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Lanman Server: Mandate the minimum version of SMB'
                    Op = 'eq'
                    Value = 768
                    Roles = @('Workstation')
                    Id = 'Lanman Server: Mandate the minimum version of SMB'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Lanman Server: Mandate the minimum version of SMB'
                    Op = 'eq'
                    Value = 785
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.6.7.6'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Lanman Server: Mandate the minimum version of SMB'
                    Op = 'eq'
                    Value = 785
                    Roles = @('Workstation')
                    Id = '18.6.7.6'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Réseau > Serveur Lanman > Imposer la version minimale de SMB'
                Risks = 'Les clients antérieurs à Windows 8 / Server 2012 ne pourront plus se connecter.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-001'
            Category = 'LSA'
            Severity = 'High'
            Title = 'LSASS exécuté en processus protégé (protection LSA)'
            Description = 'RunAsPPL empêche un processus non signé par Microsoft de lire la mémoire de LSASS. 1 = activé avec verrou UEFI, 2 = activé sans verrou.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'RunAsPPL'
                    }
                )
                Evidence = 'LsaPpl'
            }
            Target = @{
                Op = 'in'
                Value = @(1, 2)
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R61'
                    Title = 'Traiter les risques spécifiques de réutilisabilité des condensats NTLM et des secrets Kerberos'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'in'
                    Value = @(1, 2)
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Local Security Authority: Configures LSASS to run as a protected process'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Local Security Authority: Configures LSASS to run as a protected process'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Local Security Authority: Configures LSASS to run as a protected process'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Local Security Authority: Configures LSASS to run as a protected process'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Local Security Authority: Configures LSASS to run as a protected process'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.9.26.2'
                    Level = 'NG'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Local Security Authority: Configures LSASS to run as a protected process'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.9.26.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > Autorité de sécurité locale > Configure LSASS to run as a protected process = Enabled with UEFI Lock'
                Risks = 'Les pilotes ou modules d''authentification tiers non signés (anciens agents, cartes à puce) ne se chargent plus : auditer d''abord (événements 3065 et 3066).'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-002'
            Category = 'LSA'
            Severity = 'High'
            Title = 'WDigest ne conserve pas les mots de passe en clair'
            Description = 'UseLogonCredential = 1 remet en mémoire les mots de passe en clair. Microsoft a retiré ce paramètre de la baseline 2025, la valeur par défaut étant sûre ; il reste vérifié car un attaquant peut le réactiver.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
                        Name = 'UseLogonCredential'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R29'
                    Title = 'Maîtriser la dissémination de toute forme de secret d''authentification réutilisable'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 0
                    Level = 'Standard'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WDigest Authentication'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.4.7'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WDigest Authentication'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '18.4.7'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'MS Security Guide > WDigest Authentication = Disabled'
                Risks = 'Aucun sur un système récent.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-003'
            Category = 'NTLM'
            Severity = 'High'
            Title = 'NTLMv2 seul (LmCompatibilityLevel = 5)'
            Description = 'Refuse LM et NTLMv1, dont les réponses se cassent hors ligne.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'LmCompatibilityLevel'
                        Default = 3
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 5
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R72'
                    Title = 'Durcir la configuration de NTLM sur les systèmes'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 5
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: LAN Manager authentication level'
                    Op = 'eq'
                    Value = 5
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Network security: LAN Manager authentication level'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: LAN Manager authentication level'
                    Op = 'eq'
                    Value = 5
                    Roles = @('Workstation')
                    Id = 'Network security: LAN Manager authentication level'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: LAN Manager authentication level'
                    Op = 'eq'
                    Value = 5
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.11.7'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: LAN Manager authentication level'
                    Op = 'eq'
                    Value = 5
                    Roles = @('Workstation')
                    Id = '2.3.11.7'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Sécurité réseau : niveau d''authentification LAN Manager = Envoyer uniquement des réponses NTLMv2. Refuser LM et NTLM'
                Risks = 'Les clients ou équipements limités à NTLMv1 échoueront : observer les événements 4624 (LmPackageName) avant.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-004'
            Category = 'NTLM'
            Severity = 'Medium'
            Title = 'Condensat LM non stocké'
            Description = 'NoLMHash = 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'NoLMHash'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R72'
                    Title = 'Durcir la configuration de NTLM sur les systèmes'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Do not store LAN Manager hash value on next password change'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Network security: Do not store LAN Manager hash value on next password change'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Do not store LAN Manager hash value on next password change'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.11.5'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Do not store LAN Manager hash value on next password change'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.11.5'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Sécurité réseau : ne pas stocker de valeur de hachage de niveau LAN Manager = Activé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-005'
            Category = 'NTLM'
            Severity = 'Medium'
            Title = 'Sécurité de session NTLM minimale (NTLMv2 et chiffrement 128 bits)'
            Description = 'NTLMMinClientSec et NTLMMinServerSec = 537395200.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0'
                        Name = 'NTLMMinClientSec'
                        Default = 536870912
                    }
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0'
                        Name = 'NTLMMinServerSec'
                        Default = 536870912
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 537395200
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R72'
                    Title = 'Durcir la configuration de NTLM sur les systèmes'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 537395200
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients ; Network security: Minimum session security for NTLM SSP based (including secure RPC) servers'
                    Op = 'eq'
                    Value = 537395200
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients ; Network security: Minimum session security for NTLM SSP based (including secure RPC) servers'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients ; Network security: Minimum session security for NTLM SSP based (including secure RPC) servers'
                    Op = 'eq'
                    Value = 537395200
                    Roles = @('Workstation')
                    Id = 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients ; Network security: Minimum session security for NTLM SSP based (including secure RPC) servers'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients ; Network security: Minimum session security for NTLM SSP based (including secure RPC) servers'
                    Op = 'eq'
                    Value = 537395200
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.11.10, 2.3.11.11'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients ; Network security: Minimum session security for NTLM SSP based (including secure RPC) servers'
                    Op = 'eq'
                    Value = 537395200
                    Roles = @('Workstation')
                    Id = '2.3.11.10, 2.3.11.11'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Sécurité réseau : sécurité de session minimale pour les clients/serveurs NTLM = NTLMv2 et chiffrement 128 bits'
                Risks = 'Aucun sur un parc récent.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-006'
            Category = 'NTLM'
            Severity = 'Low'
            Title = 'Audit du trafic NTLM entrant'
            Description = 'L''audit NTLM prépare la restriction de NTLM en identifiant les flux qui l''utilisent encore.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0'
                        Name = 'AuditReceivingNTLMTraffic'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 2
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R72'
                    Title = 'Durcir la configuration de NTLM sur les systèmes'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 2
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Restrict NTLM: Audit Incoming NTLM Traffic'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Network security: Restrict NTLM: Audit Incoming NTLM Traffic'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Restrict NTLM: Audit Incoming NTLM Traffic'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.11.12'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Restrict NTLM: Audit Incoming NTLM Traffic'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = '2.3.11.12'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Sécurité réseau : restreindre NTLM : auditer le trafic NTLM entrant = Activer l''audit pour tous les comptes'
                Risks = 'Volume d''événements dans Microsoft-Windows-NTLM/Operational.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-007'
            Category = 'LSA'
            Severity = 'Low'
            Title = 'Nombre d''ouvertures de session mises en cache limité'
            Description = 'Chaque session en cache laisse un vérificateur de mot de passe (DCC2) attaquable hors ligne. Le CIS fixe 4 au plus (niveau 1 sur serveur, 2 sur poste).'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
                        Name = 'CachedLogonsCount'
                        Default = 10
                    }
                )
            }
            Target = @{
                Op = 'le'
                Value = 4
            }
            References = @(
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Interactive logon: Number of previous logons to cache (in case domain controller is not available)'
                    Op = 'le'
                    Value = 4
                    Roles = @('MemberServer')
                    Id = '2.3.7.6'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Interactive logon: Number of previous logons to cache (in case domain controller is not available)'
                    Op = 'le'
                    Value = 4
                    Roles = @('Workstation')
                    Id = '2.3.7.7'
                    Level = 'L2'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Ouverture de session interactive : nombre d''ouvertures de session précédentes réalisées en utilisant le cache <= 4'
                Risks = 'Un portable hors réseau sans cache ne permet plus la connexion des utilisateurs absents du cache.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-008'
            Category = 'LSA'
            Severity = 'Low'
            Title = 'Pas de stockage des identifiants réseau'
            Description = 'DisableDomainCreds = 1 empêche le gestionnaire d''identifiants de conserver les mots de passe réseau.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'DisableDomainCreds'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Do not allow storage of passwords and credentials for network authentication'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.10.4'
                    Level = 'L2'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Do not allow storage of passwords and credentials for network authentication'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.10.4'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Accès réseau : ne pas autoriser le stockage de mots de passe et d''informations d''identification pour l''authentification du réseau = Activé'
                Risks = 'Les connexions qui reposent sur des identifiants enregistrés demanderont le mot de passe.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-009'
            Category = 'LSA'
            Severity = 'Medium'
            Title = 'Appels SAM distants réservés aux Administrateurs'
            Description = 'RestrictRemoteSAM limite l''énumération des comptes et groupes locaux à distance (reconnaissance de type BloodHound).'
            Roles = @('Workstation', 'MemberServer')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'RestrictRemoteSAM'
                        Default = 'O:BAG:BAD:(A;;RC;;;BA)'
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 'O:BAG:BAD:(A;;RC;;;BA)'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Restrict clients allowed to make remote calls to SAM'
                    Op = 'eq'
                    Value = 'O:BAG:BAD:(A;;RC;;;BA)'
                    Roles = @('MemberServer')
                    Id = 'Network access: Restrict clients allowed to make remote calls to SAM'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Restrict clients allowed to make remote calls to SAM'
                    Op = 'eq'
                    Value = 'O:BAG:BAD:(A;;RC;;;BA)'
                    Roles = @('Workstation')
                    Id = 'Network access: Restrict clients allowed to make remote calls to SAM'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Restrict clients allowed to make remote calls to SAM'
                    Op = 'eq'
                    Value = 'O:BAG:BAD:(A;;RC;;;BA)'
                    Roles = @('MemberServer')
                    Id = '2.3.10.11'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network access: Restrict clients allowed to make remote calls to SAM'
                    Op = 'eq'
                    Value = 'O:BAG:BAD:(A;;RC;;;BA)'
                    Roles = @('Workstation')
                    Id = '2.3.10.10'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Accès réseau : restreindre les clients autorisés à effectuer des appels distants vers SAM = Administrateurs'
                Risks = 'Certains outils d''inventaire interrogent SAM à distance avec un compte non administrateur.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LSA-010'
            Category = 'LSA'
            Severity = 'Medium'
            Title = 'Mots de passe vides limités à l''ouverture de session console'
            Description = 'LimitBlankPasswordUse = 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'LimitBlankPasswordUse'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Accounts: Limit local account use of blank passwords to console logon only'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Accounts: Limit local account use of blank passwords to console logon only'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Accounts: Limit local account use of blank passwords to console logon only'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Accounts: Limit local account use of blank passwords to console logon only'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Accounts: Limit local account use of blank passwords to console logon only'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.1.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Accounts: Limit local account use of blank passwords to console logon only'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.1.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Comptes : restreindre l''utilisation de mots de passe vides par le compte local à l''ouverture de session console = Activé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-KRB-001'
            Category = 'KRB'
            Severity = 'Medium'
            Title = 'Kerberos limité à AES (pas de DES ni RC4)'
            Description = 'SupportedEncryptionTypes = 2147483640 (AES128, AES256 et types futurs). Sans valeur, le système accepte RC4. Microsoft retire RC4 des contrôleurs de domaine par défaut depuis 2026.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
                        Name = 'SupportedEncryptionTypes'
                    }
                )
            }
            Target = @{
                Op = 'bitsclear'
                Value = 7
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R61'
                    Title = 'Traiter les risques spécifiques de réutilisabilité des condensats NTLM et des secrets Kerberos'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'bitsclear'
                    Value = 7
                    Level = 'Standard'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Configure encryption types allowed for Kerberos'
                    Op = 'eq'
                    Value = 2147483640
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.11.4'
                    Level = 'L1'
                    Note = 'Opérateur corrigé : la liste source compare avec <=, ce qui accepterait RC4 seul.'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: Configure encryption types allowed for Kerberos'
                    Op = 'eq'
                    Value = 2147483640
                    Roles = @('Workstation')
                    Id = '2.3.11.4'
                    Level = 'L1'
                    Note = 'Opérateur corrigé : la liste source compare avec <=, ce qui accepterait RC4 seul.'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Sécurité réseau : configurer les types de chiffrement autorisés pour Kerberos = AES128, AES256, types futurs'
                Risks = 'Les comptes de service sans clés AES et les applications limitées à RC4 cesseront de s''authentifier : observer les événements KDCSVC 201 à 209 sur les DC.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-KRB-002'
            Category = 'LDAP'
            Severity = 'Medium'
            Title = 'Signature LDAP demandée par le client'
            Description = 'LDAPClientIntegrity >= 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Services\LDAP'
                        Name = 'LDAPClientIntegrity'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'ge'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: LDAP client signing requirements'
                    Op = 'ge'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Network security: LDAP client signing requirements'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: LDAP client signing requirements'
                    Op = 'ge'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Network security: LDAP client signing requirements'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: LDAP client signing requirements'
                    Op = 'ge'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.11.9'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Network security: LDAP client signing requirements'
                    Op = 'ge'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.11.9'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Sécurité réseau : conditions requises pour la signature de client LDAP = Négocier la signature (ou Exiger)'
                Risks = 'Aucun avec la valeur 1.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-CRED-001'
            Category = 'LSA'
            Severity = 'Low'
            Title = 'Délégation d''identifiants non exportables acceptée (Restricted Admin / Remote Credential Guard)'
            Description = 'AllowProtectedCreds = 1 permet les connexions RDP qui n''exposent pas d''identifiants réutilisables sur le serveur. L''ANSSI (PA-099 R63) déconseille Remote Credential Guard entre zones de confiance différentes.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\CredentialsDelegation'
                        Name = 'AllowProtectedCreds'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credentials Delegation: Remote host allows delegation of non-exportable credentials'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Credentials Delegation: Remote host allows delegation of non-exportable credentials'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credentials Delegation: Remote host allows delegation of non-exportable credentials'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Credentials Delegation: Remote host allows delegation of non-exportable credentials'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credentials Delegation: Remote host allows delegation of non-exportable credentials'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.9.4.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credentials Delegation: Remote host allows delegation of non-exportable credentials'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.9.4.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > Délégation d''informations d''identification > L''hôte distant autorise la délégation d''informations d''identification non exportables = Activé'
                Risks = 'Aucun côté serveur.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-VBS-001'
            Category = 'VBS'
            Severity = 'High'
            Title = 'Sécurité basée sur la virtualisation (VBS) active'
            Description = 'La VBS isole des secrets et l''intégrité du noyau dans un environnement protégé par l''hyperviseur. État effectif lu dans Win32_DeviceGuard.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'VbsRunning'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = '§3'
                    Title = 'Activer la VBS et les composants qui en dépendent'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-DC'
                    Id = '§3'
                    Title = 'Activer la VBS et HVCI, sans Credential Guard'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-BP-039'
                    Id = '§2.5'
                    Title = 'Activation de la sécurité reposant sur la virtualisation'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('Workstation')
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Turn On Virtualization Based Security'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Device Guard: Turn On Virtualization Based Security'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Turn On Virtualization Based Security'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Device Guard: Turn On Virtualization Based Security'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Turn On Virtualization Based Security'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.9.5.1'
                    Level = 'NG'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Turn On Virtualization Based Security'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.9.5.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > Device Guard > Activer la sécurité basée sur la virtualisation = Activé'
                Risks = 'Exige UEFI, Secure Boot et un hyperviseur compatible (virtualisation imbriquée pour une VM). Incompatible avec certains hyperviseurs tiers de poste.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-VBS-002'
            Category = 'VBS'
            Severity = 'Medium'
            Title = 'Intégrité du code protégée par l''hyperviseur (HVCI) active'
            Description = 'Protection de l''intégrité de la mémoire ; état effectif lu dans Win32_DeviceGuard.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'HvciRunning'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-DC'
                    Id = '§3'
                    Title = 'Activer la VBS et HVCI (intégrité de la mémoire)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = '§3'
                    Title = 'Activer la VBS et les composants qui en dépendent'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Virtualization Based Protection of Code Integrity'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Device Guard: Virtualization Based Protection of Code Integrity'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Virtualization Based Protection of Code Integrity'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Device Guard: Virtualization Based Protection of Code Integrity'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Virtualization Based Protection of Code Integrity'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.9.5.3'
                    Level = 'NG'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Virtualization Based Protection of Code Integrity'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.9.5.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > Device Guard > Activer la sécurité basée sur la virtualisation : Protection de l''intégrité du code = Activé avec verrou UEFI'
                Risks = 'Les pilotes incompatibles HVCI ne se chargent plus : vérifier avec l''outil de préparation HVCI.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-VBS-003'
            Category = 'VBS'
            Severity = 'High'
            Title = 'Credential Guard : actif hors DC, inactif sur les DC'
            Description = 'Credential Guard isole les secrets NTLM et Kerberos de LSASS. Sur un contrôleur de domaine, il n''apporte pas de protection et n''est pas recommandé : Microsoft, le CIS et l''ANSSI attendent 0.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'CredentialGuardRunning'
            }
            Target = @{
                Op = 'eq'
                Value = 1
                Roles = @('Workstation', 'MemberServer')
                AltForOtherRoles = 0
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = '§3'
                    Title = 'Activer la VBS et les composants qui en dépendent (Credential Guard)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-DC'
                    Id = '§3'
                    Title = 'Ne pas activer Credential Guard sur un contrôleur de domaine'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 0
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R62'
                    Title = 'Utiliser WDCG uniquement dans une démarche de défense en profondeur'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('Workstation')
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Credential Guard Configuration'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer')
                    Id = 'Device Guard: Credential Guard Configuration'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Credential Guard Configuration'
                    Op = 'eq'
                    Value = 0
                    Roles = @('DomainController')
                    Id = 'Device Guard: Credential Guard Configuration'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Credential Guard Configuration'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Device Guard: Credential Guard Configuration'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Credential Guard Configuration'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer')
                    Id = '18.9.5.5'
                    Level = 'NG'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Credential Guard Configuration'
                    Op = 'eq'
                    Value = 0
                    Roles = @('DomainController')
                    Id = '18.9.5.6'
                    Level = 'NG'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Device Guard: Credential Guard Configuration'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.9.5.5'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > Device Guard > Configuration de Credential Guard = Activé avec verrou UEFI (hors DC) ; Désactivé (DC)'
                Risks = 'Casse l''authentification NTLMv1, la délégation Kerberos non contrainte et MS-CHAPv2 sur la machine protégée.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-VBS-004'
            Category = 'VBS'
            Severity = 'Medium'
            Title = 'Démarrage sécurisé UEFI (Secure Boot) actif'
            Description = 'Prérequis de la VBS et protection contre les bootkits.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
                        Name = 'UEFISecureBootEnabled'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = '§1'
                    Title = 'Activer un TPM 2.0 et le démarrage UEFI Secure Boot'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-DC'
                    Id = '§1'
                    Title = 'Activer un TPM 2.0, UEFI Secure Boot et Kernel DMA Protection'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-BP-039'
                    Id = '§2.5'
                    Title = 'Activation de la sécurité reposant sur la virtualisation'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('Workstation')
                }
            )
            Remediation = @{
                Gpo = 'Réglage du micrologiciel (UEFI) ou de la VM (génération 2, modèle de démarrage sécurisé).'
                Risks = 'Les systèmes installés en mode BIOS hérité doivent être convertis (MBR2GPT) avant l''activation.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-NET-001'
            Category = 'NET'
            Severity = 'Medium'
            Title = 'LLMNR désactivé'
            Description = 'LLMNR permet l''empoisonnement de résolution de noms (Responder) et la capture de condensats NTLM.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient'
                        Name = 'EnableMulticast'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'DNS Client: Turn off multicast name resolution (LLMNR)'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'DNS Client: Turn off multicast name resolution (LLMNR)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'DNS Client: Turn off multicast name resolution (LLMNR)'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = 'DNS Client: Turn off multicast name resolution (LLMNR)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'DNS Client: Turn off multicast name resolution (LLMNR)'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.6.4.4'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'DNS Client: Turn off multicast name resolution (LLMNR)'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '18.6.4.4'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Réseau > Client DNS > Désactiver la résolution de noms multidiffusion = Activé'
                Risks = 'Résolution de noms locale sans DNS impossible (rare en entreprise).'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-NET-002'
            Category = 'NET'
            Severity = 'Medium'
            Title = 'NetBIOS désactivé ou restreint'
            Description = 'Microsoft désactive NetBIOS (0), le CIS le désactive sur les réseaux publics seulement (2).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient'
                        Name = 'EnableNetbios'
                    }
                )
            }
            Target = @{
                Op = 'in'
                Value = @(0, 2)
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'DNS Client: Configure NetBIOS settings'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'DNS Client: Configure NetBIOS settings'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'DNS Client: Configure NetBIOS settings'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = 'DNS Client: Configure NetBIOS settings'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'DNS Client: Configure NetBIOS settings'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.6.4.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'DNS Client: Configure NetBIOS settings'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = '18.6.4.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Réseau > Client DNS > Configurer les paramètres NetBIOS'
                Risks = 'Les applications qui résolvent encore des noms courts par NetBIOS échoueront.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-NET-003'
            Category = 'NET'
            Severity = 'Low'
            Title = 'Type de nœud NetBT = P (requêtes WINS uniquement, pas de diffusion)'
            Description = 'NodeType = 2.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
                        Name = 'NodeType'
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 2
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'NetBT NodeType configuration'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'NetBT NodeType configuration'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'NetBT NodeType configuration'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = 'NetBT NodeType configuration'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'NetBT NodeType configuration'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.4.6'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'NetBT NodeType configuration'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = '18.4.6'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'MS Security Guide > NetBT NodeType configuration = P-node'
                Risks = 'Aucun sans WINS.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-NET-004'
            Category = 'NET'
            Severity = 'Low'
            Title = 'Routage par la source IP refusé (IPv4 et IPv6)'
            Description = 'DisableIPSourceRouting = 2 pour Tcpip et Tcpip6.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters'
                        Name = 'DisableIPSourceRouting'
                        Default = 1
                    }
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Services\Tcpip6\Parameters'
                        Name = 'DisableIPSourceRouting'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 2
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing) ; MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing)'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing) ; MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing) ; MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing)'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = 'MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing) ; MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing) ; MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing)'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.5.3, 18.5.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing) ; MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing)'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = '18.5.3, 18.5.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'MSS (Legacy) > DisableIPSourceRouting = Highest protection'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-RDP-001'
            Category = 'RDP'
            Severity = 'High'
            Title = 'Authentification au niveau du réseau (NLA) exigée pour RDP'
            Description = 'Sans NLA, l''écran d''ouverture de session est exposé avant authentification. Évalué seulement si RDP est activé.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            OnlyIfRdpEnabled = $true
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
                        Name = 'UserAuthentication'
                        Fallback = @{
                            Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
                            Name = 'UserAuthentication'
                        }
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = 'En-tête'
                    Title = 'Si RDP est utilisé, laisser NLA activé'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-AUT'
                    Id = 'En-tête'
                    Title = 'Si RDP est utilisé, laisser NLA activé'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('Workstation')
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Session Host: Security: Require user authentication for remote connections by using Network Level Authentication'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.57.3.9.4'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Session Host: Security: Require user authentication for remote connections by using Network Level Authentication'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.10.57.3.9.4'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Services Bureau à distance > Hôte de session > Sécurité > Requérir l''authentification utilisateur pour les connexions à distance par NLA = Activé'
                Risks = 'Les clients RDP très anciens échoueront.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-RDP-002'
            Category = 'RDP'
            Severity = 'Medium'
            Title = 'Couche de sécurité RDP = TLS'
            Description = 'SecurityLayer = 2.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            OnlyIfRdpEnabled = $true
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
                        Name = 'SecurityLayer'
                        Fallback = @{
                            Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
                            Name = 'SecurityLayer'
                        }
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 2
            }
            References = @(
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Session Host: Security: Require use of specific security layer for remote (RDP) connections'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.57.3.9.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Session Host: Security: Require use of specific security layer for remote (RDP) connections'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = '18.10.57.3.9.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Services Bureau à distance > Hôte de session > Sécurité > Exiger l''utilisation d''une couche de sécurité spécifique = SSL'
                Risks = 'Remplacer le certificat auto-signé par un certificat de l''IGC interne (recommandation ANSSI).'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-RDP-003'
            Category = 'RDP'
            Severity = 'Medium'
            Title = 'Chiffrement RDP de niveau élevé'
            Description = 'MinEncryptionLevel = 3.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            OnlyIfRdpEnabled = $true
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
                        Name = 'MinEncryptionLevel'
                        Fallback = @{
                            Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
                            Name = 'MinEncryptionLevel'
                        }
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 3
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Session Host: Security: Set client connection encryption level'
                    Op = 'eq'
                    Value = 3
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Remote Desktop Session Host: Security: Set client connection encryption level'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Session Host: Security: Set client connection encryption level'
                    Op = 'eq'
                    Value = 3
                    Roles = @('Workstation')
                    Id = 'Remote Desktop Session Host: Security: Set client connection encryption level'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Session Host: Security: Set client connection encryption level'
                    Op = 'eq'
                    Value = 3
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.57.3.9.5'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Session Host: Security: Set client connection encryption level'
                    Op = 'eq'
                    Value = 3
                    Roles = @('Workstation')
                    Id = '18.10.57.3.9.5'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Services Bureau à distance > Hôte de session > Sécurité > Définir le niveau de chiffrement de la connexion client = Élevé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-RDP-004'
            Category = 'RDP'
            Severity = 'Medium'
            Title = 'Bureau à distance désactivé sur les contrôleurs de domaine'
            Description = 'L''ANSSI demande d''administrer les DC par MMC, WinRM et PowerShell depuis des postes dédiés, sans activer RDP.'
            Roles = @('DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
                        Name = 'fDenyTSConnections'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-DC'
                    Id = '§2'
                    Title = 'Ne pas activer l''administration par Bureau à distance'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Services Bureau à distance > Hôte de session > Connexions > Autoriser les utilisateurs à se connecter à distance = Désactivé'
                Risks = 'Prévoir un accès console (hyperviseur, iLO/iDRAC) et des outils MMC/PowerShell depuis les PAW Tier 0.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-RDP-005'
            Category = 'RDP'
            Severity = 'Low'
            Title = 'Client RDP : enregistrement des mots de passe interdit'
            Description = 'DisablePasswordSaving = 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
                        Name = 'DisablePasswordSaving'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R79'
                    Title = 'Durcir les clients de connexion distante dont les politiques de sécurité autorisent l''usage'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Connection Client: Do not allow passwords to be saved'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Remote Desktop Connection Client: Do not allow passwords to be saved'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Connection Client: Do not allow passwords to be saved'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Remote Desktop Connection Client: Do not allow passwords to be saved'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Connection Client: Do not allow passwords to be saved'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.57.2.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Remote Desktop Connection Client: Do not allow passwords to be saved'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.10.57.2.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Services Bureau à distance > Client de connexion Bureau à distance > Ne pas autoriser l''enregistrement des mots de passe = Activé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-WRM-001'
            Category = 'WINRM'
            Severity = 'High'
            Title = 'Service WinRM : authentification Basic et trafic non chiffré interdits'
            Description = 'AllowBasic = 0 et AllowUnencryptedTraffic = 0 pour le service.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\WinRM\Service'
                        Name = 'AllowBasic'
                        Default = 0
                    }
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\WinRM\Service'
                        Name = 'AllowUnencryptedTraffic'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Service: Allow Basic authentication ; WinRM Service: Allow unencrypted traffic'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'WinRM Service: Allow Basic authentication ; WinRM Service: Allow unencrypted traffic'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Service: Allow Basic authentication ; WinRM Service: Allow unencrypted traffic'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = 'WinRM Service: Allow Basic authentication ; WinRM Service: Allow unencrypted traffic'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Service: Allow Basic authentication ; WinRM Service: Allow unencrypted traffic'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.89.2.1, 18.10.89.2.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Service: Allow Basic authentication ; WinRM Service: Allow unencrypted traffic'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '18.10.89.2.1, 18.10.89.2.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Gestion à distance de Windows > Service WinRM > Autoriser l''authentification de base / le trafic non chiffré = Désactivé'
                Risks = 'Aucun avec Kerberos.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-WRM-002'
            Category = 'WINRM'
            Severity = 'Medium'
            Title = 'Client WinRM : Basic, Digest et trafic non chiffré interdits'
            Description = 'Sans stratégie, le client WinRM accepte Basic et Digest.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\WinRM\Client'
                        Name = 'AllowBasic'
                        Default = 1
                    }
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\WinRM\Client'
                        Name = 'AllowUnencryptedTraffic'
                        Default = 0
                    }
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\WinRM\Client'
                        Name = 'AllowDigest'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 0
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Client: Allow Basic authentication ; WinRM Client: Allow unencrypted traffic ; WinRM Client: Disallow Digest authentication'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'WinRM Client: Allow Basic authentication ; WinRM Client: Allow unencrypted traffic ; WinRM Client: Disallow Digest authentication'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Client: Allow Basic authentication ; WinRM Client: Allow unencrypted traffic ; WinRM Client: Disallow Digest authentication'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = 'WinRM Client: Allow Basic authentication ; WinRM Client: Allow unencrypted traffic ; WinRM Client: Disallow Digest authentication'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Client: Allow Basic authentication ; WinRM Client: Allow unencrypted traffic ; WinRM Client: Disallow Digest authentication'
                    Op = 'eq'
                    Value = 0
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.89.1.1, 18.10.89.1.2, 18.10.89.1.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Client: Allow Basic authentication ; WinRM Client: Allow unencrypted traffic ; WinRM Client: Disallow Digest authentication'
                    Op = 'eq'
                    Value = 0
                    Roles = @('Workstation')
                    Id = '18.10.89.1.1, 18.10.89.1.2, 18.10.89.1.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Gestion à distance de Windows > Client WinRM > Autoriser l''authentification de base / le trafic non chiffré = Désactivé ; Interdire l''authentification Digest = Activé'
                Risks = 'Aucun avec Kerberos.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-WRM-003'
            Category = 'WINRM'
            Severity = 'Low'
            Title = 'WinRM ne stocke pas d''identifiants RunAs'
            Description = 'DisableRunAs = 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\Software\Policies\Microsoft\Windows\WinRM\Service'
                        Name = 'DisableRunAs'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Service: Disallow WinRM from storing RunAs credentials'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'WinRM Service: Disallow WinRM from storing RunAs credentials'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Service: Disallow WinRM from storing RunAs credentials'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'WinRM Service: Disallow WinRM from storing RunAs credentials'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Service: Disallow WinRM from storing RunAs credentials'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.89.2.4'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'WinRM Service: Disallow WinRM from storing RunAs credentials'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.10.89.2.4'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Gestion à distance de Windows > Service WinRM > Interdire à WinRM de stocker les informations d''identification RunAs = Activé'
                Risks = 'Les points de terminaison JEA configurés avec RunAs devront utiliser un compte virtuel ou un gMSA.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-UAC-001'
            Category = 'UAC'
            Severity = 'High'
            Title = 'Contrôle de compte d''utilisateur (UAC) activé'
            Description = 'EnableLUA = 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
                        Name = 'EnableLUA'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = 'En-tête'
                    Title = 'Ne pas désactiver les fonctionnalités de sécurité natives, dont l''UAC'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Run all administrators in Admin Approval Mode'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'User Account Control: Run all administrators in Admin Approval Mode'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Run all administrators in Admin Approval Mode'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'User Account Control: Run all administrators in Admin Approval Mode'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Run all administrators in Admin Approval Mode'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.17.6'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Run all administrators in Admin Approval Mode'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.17.6'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Contrôle de compte d''utilisateur : exécuter tous les administrateurs en mode d''approbation d''administrateur = Activé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-UAC-002'
            Category = 'UAC'
            Severity = 'Medium'
            Title = 'Élévation des administrateurs avec consentement sur le bureau sécurisé'
            Description = 'ConsentPromptBehaviorAdmin = 2.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
                        Name = 'ConsentPromptBehaviorAdmin'
                        Default = 5
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 2
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode'
                    Op = 'eq'
                    Value = 2
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.17.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode'
                    Op = 'eq'
                    Value = 2
                    Roles = @('Workstation')
                    Id = '2.3.17.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Contrôle de compte d''utilisateur : comportement de l''invite d''élévation pour les administrateurs = Demande de consentement sur le Bureau sécurisé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-UAC-003'
            Category = 'UAC'
            Severity = 'Medium'
            Title = 'Mode d''approbation administrateur pour le compte Administrateur intégré'
            Description = 'FilterAdministratorToken = 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
                        Name = 'FilterAdministratorToken'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Admin Approval Mode for the Built-in Administrator account'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'User Account Control: Admin Approval Mode for the Built-in Administrator account'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Admin Approval Mode for the Built-in Administrator account'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'User Account Control: Admin Approval Mode for the Built-in Administrator account'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Admin Approval Mode for the Built-in Administrator account'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.17.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Control: Admin Approval Mode for the Built-in Administrator account'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.17.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Contrôle de compte d''utilisateur : mode Approbation administrateur pour le compte Administrateur intégré = Activé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LOG-001'
            Category = 'LOG'
            Severity = 'Medium'
            Title = 'Journalisation des blocs de script PowerShell'
            Description = 'EnableScriptBlockLogging = 1 (événement 4104).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
                        Name = 'EnableScriptBlockLogging'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R2'
                    Title = 'Identifier et activer les journaux Windows utiles (annexe B.4.1)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Windows PowerShell: Turn on PowerShell Script Block Logging'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Windows PowerShell: Turn on PowerShell Script Block Logging'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Windows PowerShell: Turn on PowerShell Script Block Logging'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Windows PowerShell: Turn on PowerShell Script Block Logging'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Windows PowerShell: Turn on PowerShell Script Block Logging'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.87.1'
                    Level = 'L2'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Windows PowerShell: Turn on PowerShell Script Block Logging'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.10.87.1'
                    Level = 'L2'
                }
            )
            Remediation = @{
                Gpo = 'Windows PowerShell > Activer la journalisation de blocs de scripts PowerShell = Activé'
                Risks = 'Restreindre la lecture du journal Microsoft-Windows-PowerShell/Operational : des secrets peuvent y apparaître.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LOG-002'
            Category = 'LOG'
            Severity = 'Medium'
            Title = 'Ligne de commande incluse dans les événements de création de processus'
            Description = 'ProcessCreationIncludeCmdLine_Enabled = 1 (événement 4688).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
                        Name = 'ProcessCreationIncludeCmdLine_Enabled'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R2'
                    Title = 'Identifier et activer les journaux Windows utiles (annexe B.4.2)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit Process Creation: Include command line in process creation events'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Audit Process Creation: Include command line in process creation events'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit Process Creation: Include command line in process creation events'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Audit Process Creation: Include command line in process creation events'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit Process Creation: Include command line in process creation events'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.9.3.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit Process Creation: Include command line in process creation events'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.9.3.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Système > Audit de création de processus > Inclure la ligne de commande dans les événements de création de processus = Activé'
                Risks = 'Des mots de passe passés en ligne de commande apparaîtront dans le journal Sécurité.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LOG-003'
            Category = 'LOG'
            Severity = 'Medium'
            Title = 'Taille du journal Sécurité'
            Description = 'Microsoft et le CIS fixent 196 608 Ko au moins ; l''ANSSI 409 600 Ko sur les postes et 1 048 576 Ko sur les serveurs, soit environ six mois de rétention.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'EventLogSizeKB'
                Log = 'Security'
            }
            Target = @{
                Op = 'ge'
                Value = 196608
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R5'
                    Title = 'Paramétrer le stockage local et la rétention des journaux (annexe C, tableau 3)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'ge'
                    Value = 409600
                    Level = 'Standard'
                    Roles = @('Workstation')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R5'
                    Title = 'Paramétrer le stockage local et la rétention des journaux (annexe C, tableau 3)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'ge'
                    Value = 1048576
                    Level = 'Standard'
                    Roles = @('MemberServer', 'DomainController')
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Event Log Service: Security: Specify the maximum log file size (KB)'
                    Op = 'ge'
                    Value = 196608
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Event Log Service: Security: Specify the maximum log file size (KB)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Event Log Service: Security: Specify the maximum log file size (KB)'
                    Op = 'ge'
                    Value = 196608
                    Roles = @('Workstation')
                    Id = 'Event Log Service: Security: Specify the maximum log file size (KB)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Event Log Service: Security: Specify the maximum log file size (KB)'
                    Op = 'ge'
                    Value = 196608
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.26.2.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Event Log Service: Security: Specify the maximum log file size (KB)'
                    Op = 'ge'
                    Value = 196608
                    Roles = @('Workstation')
                    Id = '18.10.26.2.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Service Journal des événements > Sécurité > Spécifier la taille maximale du fichier journal (Ko)'
                Risks = 'Espace disque.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LOG-004'
            Category = 'LOG'
            Severity = 'Low'
            Title = 'Taille des journaux Application et Système'
            Description = 'Microsoft et le CIS fixent 32 768 Ko au moins ; l''ANSSI 51 200 Ko.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'EventLogSizeKB'
                Log = 'ApplicationSystem'
            }
            Target = @{
                Op = 'ge'
                Value = 32768
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R5'
                    Title = 'Paramétrer le stockage local et la rétention des journaux (annexe C, tableau 3)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'ge'
                    Value = 51200
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Event Log Service: Application: Specify the maximum log file size (KB) ; Event Log Service: System: Specify the maximum log file size (KB)'
                    Op = 'ge'
                    Value = 32768
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Event Log Service: Application: Specify the maximum log file size (KB) ; Event Log Service: System: Specify the maximum log file size (KB)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Event Log Service: Application: Specify the maximum log file size (KB) ; Event Log Service: System: Specify the maximum log file size (KB)'
                    Op = 'ge'
                    Value = 32768
                    Roles = @('Workstation')
                    Id = 'Event Log Service: Application: Specify the maximum log file size (KB) ; Event Log Service: System: Specify the maximum log file size (KB)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Event Log Service: Application: Specify the maximum log file size (KB) ; Event Log Service: System: Specify the maximum log file size (KB)'
                    Op = 'ge'
                    Value = 32768
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.26.1.2, 18.10.26.4.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Event Log Service: Application: Specify the maximum log file size (KB) ; Event Log Service: System: Specify the maximum log file size (KB)'
                    Op = 'ge'
                    Value = 32768
                    Roles = @('Workstation')
                    Id = '18.10.26.1.2, 18.10.26.4.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Service Journal des événements > Application et Système > Spécifier la taille maximale du fichier journal (Ko)'
                Risks = 'Espace disque.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LOG-005'
            Category = 'LOG'
            Severity = 'Medium'
            Title = 'Stratégie d''audit avancée prioritaire sur la stratégie héritée'
            Description = 'SCENoApplyLegacyAuditPolicy = 1.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa'
                        Name = 'SCENoApplyLegacyAuditPolicy'
                        Default = 1
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées des systèmes Windows'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit: Force audit policy subcategory settings to override audit policy category settings'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Audit: Force audit policy subcategory settings to override audit policy category settings'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit: Force audit policy subcategory settings to override audit policy category settings'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Audit: Force audit policy subcategory settings to override audit policy category settings'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit: Force audit policy subcategory settings to override audit policy category settings'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '2.3.2.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit: Force audit policy subcategory settings to override audit policy category settings'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '2.3.2.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Options de sécurité > Audit : forcer le remplacement des paramètres de catégorie de stratégie d''audit par des paramètres de sous-catégorie = Activé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LOG-006'
            Category = 'LOG'
            Severity = 'Low'
            Title = 'Sysmon déployé'
            Description = 'L''ANSSI recommande Sysmon au niveau renforcé pour une journalisation avancée et persistante.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'SysmonPresent'
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R7+'
                    Title = 'Mettre en œuvre sysmon sur les systèmes'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Renforce'
                }
            )
            Remediation = @{
                Gpo = 'Déploiement logiciel (Sysmon et sa configuration, R8+).'
                Risks = 'Proscrire les agents tiers de collecte sur les ressources sensibles de l''AD (PB-090 R18) ; Sysmon est un outil Microsoft.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-DEF-001'
            Category = 'DEF'
            Severity = 'High'
            Title = 'Protection en temps réel Microsoft Defender active'
            Description = 'Non applicable si un autre antivirus est déclaré actif (Defender en mode passif ou désactivé par le produit tiers).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'DefenderRealtime'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft Defender Antivirus: Real-time Protection: Turn off real-time protection'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Microsoft Defender Antivirus: Real-time Protection: Turn off real-time protection'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft Defender Antivirus: Real-time Protection: Turn off real-time protection'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Microsoft Defender Antivirus: Real-time Protection: Turn off real-time protection'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft Defender Antivirus: Real-time Protection: Turn off real-time protection'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.43.10.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft Defender Antivirus: Real-time Protection: Turn off real-time protection'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.10.43.10.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Microsoft Defender Antivirus > Protection en temps réel > Désactiver la protection en temps réel = Désactivé'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-DEF-002'
            Category = 'DEF'
            Severity = 'Medium'
            Title = 'Règle ASR « vol d''identifiants depuis LSASS » en mode blocage'
            Description = 'Règle de réduction de la surface d''attaque 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 = 1 (Bloquer).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'AsrLsass'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.43.6.1.2.7.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.10.43.6.1.2.7.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Microsoft Defender Antivirus > Exploit Guard > Réduction de la surface d''attaque > Configurer les règles ASR : 9e6c4e1f-... = 1'
                Risks = 'Faux positifs possibles avec des outils d''administration qui ouvrent LSASS : passer d''abord en mode audit (2).'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SYS-001'
            Category = 'SYS'
            Severity = 'Critical'
            Title = 'Version de Windows supportée par Microsoft'
            Description = 'Une version hors support ne reçoit plus de correctifs de sécurité. Table de cycle de vie dans le catalogue (Lifecycle), à tenir à jour.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'OsSupported'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R16'
                    Title = 'Procéder aux montées de versions Windows des systèmes du Tier 0'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Tier0Only = $true
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-LIFECYCLE'
                    Id = 'Lifecycle'
                    Title = 'Fin de support étendu'
                    Nature = 'AvisEditeur'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                }
            )
            Remediation = @{
                Gpo = 'Migration vers une version supportée (ou souscription ESU, à documenter en dérogation).'
                Risks = 'Projet de migration applicative.'
            }
            ExceptionsAllowed = $false
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SYS-002'
            Category = 'SYS'
            Severity = 'High'
            Title = 'Correctifs de sécurité récents'
            Description = 'Âge du dernier correctif installé (Win32_QuickFixEngineering), comparé au seuil de la fiche de mission (Thresholds.MaxDaysSinceLastUpdate, 45 jours par défaut).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'DaysSinceLastUpdate'
            }
            Target = @{
                Op = 'le'
                Value = 'Threshold:MaxDaysSinceLastUpdate'
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PA-099'
                    Id = 'R17'
                    Title = 'Assurer un MCS réactif des systèmes du Tier 0'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'le'
                    Value = 'Threshold:MaxDaysSinceLastUpdate'
                    Level = 'Standard'
                    Tier0Only = $true
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = 'En-tête'
                    Title = 'Mettre à jour le serveur avant sa connexion au réseau de production'
                    Nature = 'Recommandation'
                    Precision = 'Thematique'
                    Op = 'le'
                    Value = 'Threshold:MaxDaysSinceLastUpdate'
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
            )
            Remediation = @{
                Gpo = 'Windows Update / WSUS : vérifier l''approbation et l''installation des cumulatifs mensuels.'
                Risks = 'Redémarrage.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SYS-003'
            Category = 'SYS'
            Severity = 'High'
            Title = 'Spouleur d''impression arrêté et désactivé sur les contrôleurs de domaine'
            Description = 'Le spouleur d''un DC permet de forcer son authentification vers une machine de l''attaquant (PrinterBug) et a porté PrintNightmare.'
            Roles = @('DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'SpoolerDisabled'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-MDI'
                    Id = 'Print spooler'
                    Title = 'Désactiver le service Spouleur sur les contrôleurs de domaine'
                    Nature = 'AvisEditeur'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Roles = @('DomainController')
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Id = '5.1.1, 5.1.2'
                    Title = 'Print Spooler (Spooler) (DC only) = Disabled'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Roles = @('DomainController')
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Paramètres de sécurité > Services système > Spouleur d''impression = Désactivé'
                Risks = 'Plus d''impression ni de publication d''imprimantes depuis le DC (sans usage normal).'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SYS-004'
            Category = 'SYS'
            Severity = 'Medium'
            Title = 'Volume système chiffré par BitLocker'
            Description = 'L''ANSSI demande le chiffrement BitLocker des disques système et de données des serveurs ; Ataraxie l''attend aussi sur les postes.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'BitLockerOsVolume'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = '§3'
                    Title = 'Chiffrer les disques système et de données avec BitLocker'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-DC'
                    Id = '§3'
                    Title = 'Chiffrer les disques système et de données avec BitLocker'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Chiffrement de lecteur BitLocker > Lecteurs du système d''exploitation, puis activation (manage-bde) avec protecteur TPM et sauvegarde de la clé dans AD.'
                Risks = 'Sauvegarder les clés de récupération avant activation ; sur VM, vTPM requis.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SYS-005'
            Category = 'SYS'
            Severity = 'High'
            Title = 'Pare-feu Windows actif sur tous les profils'
            Description = 'État effectif (Get-NetFirewallProfile -PolicyStore ActiveStore).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'FirewallEnabled'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-MBR'
                    Id = 'En-tête'
                    Title = 'Ne pas désactiver le pare-feu Windows Defender'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('MemberServer')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-ESS-DC'
                    Id = '§2'
                    Title = 'Garder le pare-feu actif, règles MMC limitées aux postes d''administration'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'eq'
                    Value = 1
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'EnableFirewall (Domain Profile, Policy) ; EnableFirewall (Private Profile, Policy) ; EnableFirewall (Public Profile, Policy)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'EnableFirewall (Domain Profile, Policy) ; EnableFirewall (Private Profile, Policy) ; EnableFirewall (Public Profile, Policy)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'EnableFirewall (Domain Profile, Policy) ; EnableFirewall (Private Profile, Policy) ; EnableFirewall (Public Profile, Policy)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'EnableFirewall (Domain Profile, Policy) ; EnableFirewall (Private Profile, Policy) ; EnableFirewall (Public Profile, Policy)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'EnableFirewall (Domain Profile, Policy) ; EnableFirewall (Private Profile, Policy) ; EnableFirewall (Public Profile, Policy)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '9.1.1, 9.2.1, 9.3.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'EnableFirewall (Domain Profile, Policy) ; EnableFirewall (Private Profile, Policy) ; EnableFirewall (Public Profile, Policy)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '9.1.1, 9.2.1, 9.3.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Pare-feu Windows Defender avec fonctions avancées de sécurité > Propriétés > État du pare-feu = Activé (domaine, privé, public)'
                Risks = 'Recenser les flux entrants légitimes avant activation.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SYS-006'
            Category = 'SYS'
            Severity = 'Medium'
            Title = 'Pare-feu : connexions entrantes bloquées par défaut'
            Description = 'DefaultInboundAction = Block sur les profils domaine et privé (état effectif).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'FirewallInboundBlock'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Inbound Connections (Domain Profile, Policy) ; Inbound Connections (Private Profile, Policy)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Inbound Connections (Domain Profile, Policy) ; Inbound Connections (Private Profile, Policy)'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Inbound Connections (Domain Profile, Policy) ; Inbound Connections (Private Profile, Policy)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'Inbound Connections (Domain Profile, Policy) ; Inbound Connections (Private Profile, Policy)'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Inbound Connections (Domain Profile, Policy) ; Inbound Connections (Private Profile, Policy)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '9.1.2, 9.2.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Inbound Connections (Domain Profile, Policy) ; Inbound Connections (Private Profile, Policy)'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '9.1.2, 9.2.2'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Pare-feu Windows Defender > Propriétés > Connexions entrantes = Bloquer (par défaut)'
                Risks = 'Recenser les flux entrants légitimes avant activation.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SYS-007'
            Category = 'SYS'
            Severity = 'Low'
            Title = 'Exécution automatique (AutoRun) désactivée'
            Description = 'NoAutorun = 1 et NoDriveTypeAutoRun = 255.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'AutorunDisabled'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'AutoPlay Policies: Set the default behavior for AutoRun ; AutoPlay Policies: Turn off Autoplay'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'AutoPlay Policies: Set the default behavior for AutoRun ; AutoPlay Policies: Turn off Autoplay'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'AutoPlay Policies: Set the default behavior for AutoRun ; AutoPlay Policies: Turn off Autoplay'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = 'AutoPlay Policies: Set the default behavior for AutoRun ; AutoPlay Policies: Turn off Autoplay'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'AutoPlay Policies: Set the default behavior for AutoRun ; AutoPlay Policies: Turn off Autoplay'
                    Op = 'eq'
                    Value = 1
                    Roles = @('MemberServer', 'DomainController')
                    Id = '18.10.8.2, 18.10.8.3'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'AutoPlay Policies: Set the default behavior for AutoRun ; AutoPlay Policies: Turn off Autoplay'
                    Op = 'eq'
                    Value = 1
                    Roles = @('Workstation')
                    Id = '18.10.8.2, 18.10.8.3'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Stratégies d''exécution automatique > Désactiver l''exécution automatique = Activé (tous les lecteurs) ; Comportement par défaut d''AutoRun = Ne pas exécuter'
                Risks = 'Aucun.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-SYS-008'
            Category = 'SYS'
            Severity = 'Medium'
            Title = 'Moteur Windows PowerShell 2.0 absent'
            Description = 'PowerShell 2.0 contourne la journalisation des blocs de script et AMSI. Microsoft l''a retiré de Windows 11 24H2 et Windows Server 2025.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Custom'
                Function = 'PowerShellV2Absent'
            }
            Target = @{
                Op = 'eq'
                Value = 1
            }
            References = @()
            Remediation = @{
                Gpo = 'Désinstaller la fonctionnalité MicrosoftWindowsPowerShellV2Root (poste) ou PowerShell-V2 (serveur).'
                Risks = 'Les scripts qui forcent -Version 2 échoueront.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-NTLM-005'
            Category = 'NTLM'
            Severity = 'Low'
            Extra = $true
            Title = 'Trafic NTLM sortant refusé'
            Description = 'Bonne pratique Ataraxie : refuser NTLM vers les serveurs distants impose Kerberos et empêche le relais ou la capture d''empreintes NTLM. Le CIS demande seulement de l''auditer.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0'
                        Name = 'RestrictSendingNTLMTraffic'
                        Default = 0
                    }
                )
            }
            Target = @{
                Op = 'eq'
                Value = 2
            }
            References = @()
            Remediation = @{
                Gpo = 'Sécurité réseau : restreindre NTLM : trafic NTLM sortant vers des serveurs distants = Refuser tout'
                Risks = 'Les accès aux serveurs qui n''acceptent que NTLM échouent : passer d''abord par la valeur Auditer tout et lire le journal NTLM.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-LOG-007'
            Category = 'LOG'
            Severity = 'Low'
            Extra = $true
            Title = 'Sysmon installé et actif'
            Description = 'Bonne pratique Ataraxie : Sysmon (Sysinternals) journalise les créations de processus, les connexions réseau et les chargements de pilotes, bien au-delà de la stratégie d''audit.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'Registry'
                Items = @(
                    @{
                        Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv'
                        Name = 'Start'
                        Default = 4
                    }
                )
            }
            Target = @{
                Op = 'le'
                Value = 3
            }
            References = @()
            Remediation = @{
                Gpo = 'Déployer Sysmon avec une configuration éprouvée et collecter son journal (Microsoft-Windows-Sysmon/Operational).'
                Risks = 'Volume de journaux : filtrer par la configuration Sysmon et dimensionner la collecte.'
            }
            ExceptionsAllowed = $true
            Version = '1.0'
        }
        @{
            Id = 'HSF-W-AUD-001'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Validation des informations d''identification'
            Description = 'Sous-catégorie d''audit avancé « Validation des informations d''identification » (Credential Validation).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Credential Validation'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credential Validation'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer')
                    Id = 'Credential Validation'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credential Validation'
                    Op = 'includes'
                    Value = 'Failure'
                    Roles = @('DomainController')
                    Id = 'Credential Validation'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credential Validation'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = 'Credential Validation'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credential Validation'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.1.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Credential Validation'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = '17.1.1'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer')
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'Failure'
                    Level = 'Standard'
                    Roles = @('DomainController')
                    Note = 'Annexe D, tableau 4 ; note a : sur un DC, ne pas journaliser les succès sauf exception.'
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Validation des informations d''identification'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-002'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Service d''authentification Kerberos'
            Description = 'Sous-catégorie d''audit avancé « Service d''authentification Kerberos » (Kerberos Authentication Service).'
            Roles = @('DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Kerberos Authentication Service'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Kerberos Authentication Service'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('DomainController')
                    Id = 'Kerberos Authentication Service'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Kerberos Authentication Service'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('DomainController')
                    Id = '17.1.2'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Service d''authentification Kerberos'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-003'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Opérations de ticket de service Kerberos'
            Description = 'Sous-catégorie d''audit avancé « Opérations de ticket de service Kerberos » (Kerberos Service Ticket Operations).'
            Roles = @('DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Kerberos Service Ticket Operations'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Kerberos Service Ticket Operations'
                    Op = 'includes'
                    Value = 'Failure'
                    Roles = @('DomainController')
                    Id = 'Kerberos Service Ticket Operations'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Kerberos Service Ticket Operations'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('DomainController')
                    Id = '17.1.3'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Opérations de ticket de service Kerberos'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-004'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Ouverture de session'
            Description = 'Sous-catégorie d''audit avancé « Ouverture de session » (Logon).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Logon'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Logon'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Logon'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Logon'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = 'Logon'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Logon'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.5.4'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Logon'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = '17.5.4'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Ouverture de session'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-005'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Ouverture de session spéciale'
            Description = 'Sous-catégorie d''audit avancé « Ouverture de session spéciale » (Special Logon).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Special Logon'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Special Logon'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Special Logon'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Special Logon'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = 'Special Logon'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Special Logon'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.5.6'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Special Logon'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = '17.5.6'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'Success'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Ouverture de session spéciale'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-006'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Low'
            Title = 'Audit : Verrouillage du compte'
            Description = 'Sous-catégorie d''audit avancé « Verrouillage du compte » (Account Lockout).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Account Lockout'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Account Lockout'
                    Op = 'includes'
                    Value = 'Failure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Account Lockout'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Account Lockout'
                    Op = 'includes'
                    Value = 'Failure'
                    Roles = @('Workstation')
                    Id = 'Account Lockout'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Account Lockout'
                    Op = 'includes'
                    Value = 'Failure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.5.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Account Lockout'
                    Op = 'includes'
                    Value = 'Failure'
                    Roles = @('Workstation')
                    Id = '17.5.1'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Verrouillage du compte'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-007'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Création du processus'
            Description = 'Sous-catégorie d''audit avancé « Création du processus » (Process Creation).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Process Creation'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Process Creation'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Process Creation'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Process Creation'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = 'Process Creation'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Process Creation'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.3.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Process Creation'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = '17.3.2'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Création du processus'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-008'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Gestion des groupes de sécurité'
            Description = 'Sous-catégorie d''audit avancé « Gestion des groupes de sécurité » (Security Group Management).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Security Group Management'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Security Group Management'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Security Group Management'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Security Group Management'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = 'Security Group Management'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Security Group Management'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.2.5'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Security Group Management'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = '17.2.2'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Gestion des groupes de sécurité'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-009'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Gestion des comptes d''utilisateur'
            Description = 'Sous-catégorie d''audit avancé « Gestion des comptes d''utilisateur » (User Account Management).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'
                Subcategory = 'User Account Management'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Management'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'User Account Management'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Management'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = 'User Account Management'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Management'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.2.6'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'User Account Management'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = '17.2.3'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Gestion des comptes d''utilisateur'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-010'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Low'
            Title = 'Audit : Gestion des comptes d''ordinateur'
            Description = 'Sous-catégorie d''audit avancé « Gestion des comptes d''ordinateur » (Computer Account Management).'
            Roles = @('DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9236-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Computer Account Management'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Computer Account Management'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('DomainController')
                    Id = 'Computer Account Management'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Computer Account Management'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('DomainController')
                    Id = '17.2.2'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Gestion des comptes d''ordinateur'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-011'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Modifications du service d''annuaire'
            Description = 'Sous-catégorie d''audit avancé « Modifications du service d''annuaire » (Directory Service Changes).'
            Roles = @('DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE923C-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Directory Service Changes'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Directory Service Changes'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('DomainController')
                    Id = 'Directory Service Changes'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Directory Service Changes'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('DomainController')
                    Id = '17.4.2'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Modifications du service d''annuaire'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-012'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Modification de la stratégie d''audit'
            Description = 'Sous-catégorie d''audit avancé « Modification de la stratégie d''audit » (Audit Policy Change).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Audit Policy Change'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit Policy Change'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Audit Policy Change'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit Policy Change'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = 'Audit Policy Change'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit Policy Change'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.7.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Audit Policy Change'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = '17.7.1'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Modification de la stratégie d''audit'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-013'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Low'
            Title = 'Audit : Modification de la stratégie d''authentification'
            Description = 'Sous-catégorie d''audit avancé « Modification de la stratégie d''authentification » (Authentication Policy Change).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9230-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Authentication Policy Change'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Authentication Policy Change'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Authentication Policy Change'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Authentication Policy Change'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = 'Authentication Policy Change'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Authentication Policy Change'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.7.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Authentication Policy Change'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = '17.7.2'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Modification de la stratégie d''authentification'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-014'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Low'
            Title = 'Audit : Utilisation de privilèges sensibles'
            Description = 'Sous-catégorie d''audit avancé « Utilisation de privilèges sensibles » (Sensitive Privilege Use). L''ANSSI (PB-090, annexe D) recommande au contraire de ne pas auditer cette sous-catégorie, pour le volume d''événements : aucune référence ANSSI n''est donc portée.'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9228-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Sensitive Privilege Use'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Sensitive Privilege Use'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Sensitive Privilege Use'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Sensitive Privilege Use'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = 'Sensitive Privilege Use'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Sensitive Privilege Use'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.8.1'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Sensitive Privilege Use'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = '17.8.1'
                    Level = 'L1'
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Utilisation de privilèges sensibles'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-015'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Low'
            Title = 'Audit : Stockage amovible'
            Description = 'Sous-catégorie d''audit avancé « Stockage amovible » (Removable Storage).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9245-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Removable Storage'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Removable Storage'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Removable Storage'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Removable Storage'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = 'Removable Storage'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Removable Storage'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.6.4'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Removable Storage'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = '17.6.4'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Stockage amovible'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-016'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Medium'
            Title = 'Audit : Extension du système de sécurité'
            Description = 'Sous-catégorie d''audit avancé « Extension du système de sécurité » (Security System Extension).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'
                Subcategory = 'Security System Extension'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Security System Extension'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'Security System Extension'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Security System Extension'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = 'Security System Extension'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Security System Extension'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.9.4'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'Security System Extension'
                    Op = 'includes'
                    Value = 'Success'
                    Roles = @('Workstation')
                    Id = '17.9.4'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Extension du système de sécurité'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-017'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Low'
            Title = 'Audit : Intégrité du système'
            Description = 'Sous-catégorie d''audit avancé « Intégrité du système » (System Integrity).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9212-69AE-11D9-BED3-505054503030}'
                Subcategory = 'System Integrity'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'System Integrity'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'System Integrity'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'System Integrity'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = 'System Integrity'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'System Integrity'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.9.5'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'System Integrity'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = '17.9.5'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Intégrité du système'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
        @{
            Id = 'HSF-W-AUD-018'
            Version = '1.0'
            Category = 'AUDIT'
            Severity = 'Low'
            Title = 'Audit : Partage de fichiers'
            Description = 'Sous-catégorie d''audit avancé « Partage de fichiers » (File Share).'
            Roles = @('Workstation', 'MemberServer', 'DomainController')
            Check = @{
                Type = 'AuditPolicy'
                Guid = '{0CCE9224-69AE-11D9-BED3-505054503030}'
                Subcategory = 'File Share'
            }
            Target = @{
                Op = 'includes'
                Value = 'Success'
            }
            References = @(
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'File Share'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = 'File Share'
                }
                @{
                    Source = 'Microsoft'
                    Doc = 'MS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'File Share'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = 'File Share'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-WS2025'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'File Share'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('MemberServer', 'DomainController')
                    Id = '17.6.2'
                    Level = 'L1'
                }
                @{
                    Source = 'CIS'
                    Doc = 'CIS-W11'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Title = 'File Share'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Roles = @('Workstation')
                    Id = '17.6.2'
                    Level = 'L1'
                }
                @{
                    Source = 'ANSSI'
                    Doc = 'ANSSI-PB-090'
                    Id = 'R6'
                    Title = 'Paramétrer les stratégies d''audit avancées (annexe D, tableau 4)'
                    Nature = 'Recommandation'
                    Precision = 'Exacte'
                    Op = 'includes'
                    Value = 'SuccessAndFailure'
                    Level = 'Standard'
                    Roles = @('Workstation', 'MemberServer', 'DomainController')
                }
            )
            Remediation = @{
                Gpo = 'Configuration de stratégie d''audit avancée > Partage de fichiers'
                Risks = 'Volume d''événements ; dimensionner le journal Sécurité.'
            }
            ExceptionsAllowed = $true
        }
    )
}
