@{
    # Fiche de mission HostSecFramework (Windows). Copier ce fichier hors du dossier du framework,
    # le renseigner, puis le passer avec -MissionPath. Même logique que la fiche ADSecFramework.
    SchemaVersion     = '1.0'
    Client            = 'ClientA'
    MissionReference  = 'M-2026-014'
    Mandate           = 'BC-2026-0457'
    StartDate         = '2026-11-16'
    EndDate           = '2026-12-18'

    # Profil le plus élevé autorisé par le client : Standard ou Privileged.
    AuthorizedProfile = 'Privileged'
    Authorizations    = @{
        # Référence de l'autorisation écrite du client pour le profil Privilégié (obligatoire).
        Privileged = 'AUT-2026-031 (courriel du RSSI du 14/11/2026)'
    }

    # Périmètre : la collecte WinRM refuse tout hôte qui ne correspond à aucun motif.
    Scope             = @{
        Hosts   = @('SRV-*', 'PC-*', 'DC*')
        Domains = @('corp.exemple.fr')
    }

    # Référentiels retenus pour le statut et le score. Les verdicts des autres restent dans results.json.
    Referentials      = @('ANSSI', 'Microsoft', 'CIS')
    # Niveau ANSSI visé : Minimal, Intermediaire, Renforce, Eleve. Les recommandations « R+ »
    # (renforcées) ne sont retenues qu'à partir de Renforce.
    AnssiLevel        = 'Intermediaire'
    # Niveaux CIS retenus : L1, L2 (inclut L1), NG (Next Generation Windows Security).
    CisLevels         = @('L1')

    Thresholds        = @{
        # Âge maximal du dernier correctif installé (proposition HSF, pas une valeur officielle).
        MaxDaysSinceLastUpdate = 45
    }

    # Tier des hôtes (motifs génériques). Sans correspondance : DC = 0, serveur = 1, poste = 2.
    HostTiers         = @{
        'SRV-PKI*' = 0
        'SRV-ADFS*' = 0
        'SRV-BKP*' = 0
    }

    # Principaux Tier 0 supplémentaires (SID ou DOMAINE\Nom) à repérer dans les administrateurs
    # locaux des actifs Tier 1 et 2, en plus des groupes intégrés (RID 512, 518, 519).
    Tier0Principals   = @('CORP\T0-R-AdminsAD')

    # Membres autorisés du groupe Administrateurs local, par tier (SID, DOMAINE\Nom ou nom).
    # Le compte intégré (RID 500) et le compte géré par LAPS sont toujours acceptés.
    LocalAdmins       = @{
        Allowed = @{
            Tier1 = @('CORP\T1-D-Serveurs-AdminLocal')
            Tier2 = @('CORP\T2-D-Postes-AdminLocal')
        }
    }

    Execution         = @{
        # Postes d'administration approuvés pour le profil Privilégié.
        TrustedHosts   = @('PAW-T0-01', 'PAW-T0-02')
        # Warn : autorisé avec -AcknowledgeUntrustedHost (journalisé) ; Block : toujours refusé.
        PawEnforcement = 'Warn'
    }

    # Fichier de dérogations (optionnel).
    ExceptionsPath    = ''
}
