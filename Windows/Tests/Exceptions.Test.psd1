@{
    SchemaVersion = '1.0'
    Exceptions    = @(
        @{
            # Valide : l'écart RDP du DC passe en Exception.
            # shortcut: dérogation valide jusqu'au 2027-10-31 (12 mois au plus), à décaler ensuite
            RuleId = 'HSF-W-RDP-004'; Scope = @('DC01'); Justification = 'Test'; Owner = 'Test'; ApprovedBy = 'Test'
            Created = '2026-11-01'; Expires = '2027-10-31'
        }
        @{
            # Durée supérieure à 12 mois mais créée récemment : rejetée au chargement.
            RuleId = 'HSF-W-LSA-003'; Scope = @('PC-0042'); Justification = 'Test'; Owner = 'Test'; ApprovedBy = 'Test'
            Created = '2026-11-01'; Expires = '2028-11-01'
        }
        @{
            # Règle Critical : la dérogation est refusée et l'écart demeure.
            RuleId = 'HSF-W-ADM-001'; Scope = @('PC-0042'); Justification = 'Test'; Owner = 'Test'; ApprovedBy = 'Test'
            Created = '2026-11-01'; Expires = '2027-06-01'
        }
        @{
            # Expirée : l'écart demeure, avec la mention de la dérogation expirée.
            RuleId = 'HSF-W-SYS-003'; Scope = @('DC*'); Justification = 'Test'; Owner = 'Test'; ApprovedBy = 'Test'
            Created = '2025-01-01'; Expires = '2025-12-31'
        }
    )
}
