# Dates relatives au jour du test : '@J-30@' = il y a 30 jours ; les tests Pester les remplacent.
@{
    SchemaVersion = '1.0'
    Exceptions    = @(
        @{
            # Valide : l'écart RDP du DC passe en Exception.
            RuleId = 'HSF-W-RDP-004'; Scope = @('DC01'); Justification = 'Test'; Owner = 'Test'; ApprovedBy = 'Test'
            Created = '@J-30@'; Expires = '@J+300@'
        }
        @{
            # Durée supérieure à 12 mois mais créée récemment : rejetée au chargement.
            RuleId = 'HSF-W-LSA-003'; Scope = @('PC-0042'); Justification = 'Test'; Owner = 'Test'; ApprovedBy = 'Test'
            Created = '@J-30@'; Expires = '@J+700@'
        }
        @{
            # Règle Critical : la dérogation est refusée et l'écart demeure.
            RuleId = 'HSF-W-ADM-001'; Scope = @('PC-0042'); Justification = 'Test'; Owner = 'Test'; ApprovedBy = 'Test'
            Created = '@J-30@'; Expires = '@J+150@'
        }
        @{
            # Expirée : l'écart demeure, avec la mention de la dérogation expirée.
            RuleId = 'HSF-W-SYS-003'; Scope = @('DC*'); Justification = 'Test'; Owner = 'Test'; ApprovedBy = 'Test'
            Created = '@J-400@'; Expires = '@J-35@'
        }
    )
}
