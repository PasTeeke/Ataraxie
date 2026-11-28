@{
    # Dérogations HostSecFramework. Chaque dérogation exige un périmètre, une justification, un
    # propriétaire, un approbateur et une date d'expiration au plus 12 mois après sa création.
    # Expirée, elle redevient un écart. Les règles de sévérité Critical n'admettent pas de dérogation.
    SchemaVersion = '1.0'
    Exceptions    = @(
        @{
            RuleId        = 'HSF-W-SMB-001'
            Scope         = @('SRV-NAS-GW01')
            Justification = 'Passerelle vers un NAS qui ne sait pas signer SMB ; remplacement prévu au T2 2027.'
            Owner         = 'J. Dupont (responsable infrastructure)'
            ApprovedBy    = 'M. Martin (RSSI)'
            Created       = '2026-11-20'
            Expires       = '2027-05-20'
            Ticket        = 'CHG-2026-1182'
        }
    )
}
