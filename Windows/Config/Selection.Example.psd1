# HostSecFramework - modèle de sélection de contrôles (Windows).
# Utilisation : .\Invoke-HSFWindowsAudit.ps1 -SelectionPath .\Selection.psd1 [autres paramètres]
# Les paramètres explicites (-Referential, -Category, -RuleId, -ExcludeRuleId, -MinimumSeverity)
# remplacent la valeur correspondante du fichier. L'assistant (-Interactive) peut aussi l'enregistrer.
#
# Règles retenues : catégories choisies (toutes si Categories et Rules sont vides), filtrées par la
# sévérité minimale ; plus les règles nommées, quelle que soit leur sévérité ; moins les exclusions.
# La sélection restreint l'évaluation, jamais la collecte.
#
# Niveau (facultatif) : Level = 'Essentiel' | 'Standard' | 'Renforce' | 'Eleve' | 'Maximal' ; -Level le remplace.
# Catégories : LAPS, ADMIN, SMB, LSA, NTLM, KRB, LDAP, VBS, NET, RDP, WINRM, UAC, LOG, AUDIT, DEF, SYS
# Exemple : les cinq thèmes « identifiants et administration locale », règles High et Critical,
# plus la taille du journal Sécurité (LOG-003), sans la liste d'administrateurs autorisés (ADM-004).
@{
    Referentials    = @('ANSSI', 'Microsoft', 'CIS')
    Categories      = @('LAPS', 'ADMIN', 'SMB', 'LSA', 'VBS')
    Rules           = @('LOG-003')
    ExcludeRules    = @('ADM-004')
    MinimumSeverity = 'High'
}
