#Requires -Version 5.1
<#
.SYNOPSIS
    Ataraxie - audit du durcissement des hôtes Windows, en lecture seule.

.DESCRIPTION
    Compare des serveurs et postes Windows aux référentiels ANSSI, Microsoft Security Baseline et
    CIS, toujours distingués : chaque règle donne un verdict séparé pour chaque référentiel, et le
    rapport calcule un indice de conformité par référentiel, sans jamais les fusionner.

    Principes repris d'ADSecFramework :
      - Collecte, analyse et action séparées. La collecte produit un instantané (snapshot) haché ;
        l'évaluation ne lit que cet instantané et peut être rejouée hors ligne (-FromSnapshot).
      - Lecture seule. Le script ne modifie aucun hôte audité. Seules écritures sur la cible :
        deux fichiers temporaires (export secedit et auditpol), supprimés aussitôt.
      - Dégradation explicite. Une donnée impossible à collecter donne NotEvaluated avec sa cause,
        jamais un faux « conforme ».
      - Profils d'exécution. Standard : exécution locale sans droits d'administration. Privilégié :
        administrateur local ou collecte WinRM, sur autorisation écrite référencée dans la fiche de
        mission.
      - Journal JSONL chaîné par empreintes SHA-256, dérogations à échéance, score de risque par
        catégorie (Critical 40, High 15, Medium 5, Low 1).
      - Remédiation proposée, jamais appliquée : le plan indique le paramètre de GPO à poser.

.PARAMETER ComputerName
    Hôtes à auditer par WinRM (profil Privilégié). Sans ce paramètre ni -ComputerListPath, la
    machine locale est auditée.

.PARAMETER ComputerListPath
    Fichier texte, un hôte par ligne (lignes vides et commentaires # ignorés).

.PARAMETER Credential
    Identifiants pour WinRM. Gardés en mémoire pour l'exécution, jamais écrits.

.PARAMETER ExecutionProfile
    Standard (défaut) ou Privileged.

.PARAMETER MissionPath
    Fiche de mission (.psd1). Obligatoire en profil Privilégié.

.PARAMETER ExceptionsPath
    Fichier de dérogations (.psd1). Par défaut, celui désigné par la fiche de mission.

.PARAMETER OutputPath
    Dossier de sortie. Par défaut : %ProgramData%\Ataraxie\<Client>\<Mission>\<RunId>
    en profil Privilégié, %LOCALAPPDATA%\Ataraxie\... en profil Standard.

.PARAMETER FromSnapshot
    Évalue hors ligne les instantanés d'un dossier produit par une exécution précédente.

.PARAMETER CollectOnly
    Collecte et enregistre les instantanés sans les évaluer.

.PARAMETER Referential
    Référentiels retenus pour le statut et le score (ANSSI, Microsoft, CIS). Par défaut, ceux de
    la fiche de mission, sinon les trois. Les verdicts des autres restent dans results.json.

.PARAMETER VerifyLog
    Vérifie la chaîne d'empreintes d'un journal journal.jsonl, puis s'arrête.

.PARAMETER AcknowledgeUntrustedHost
    Acquitte l'usage du profil Privilégié depuis une machine absente de Execution.TrustedHosts,
    après accord écrit du client. L'acquittement est journalisé.

.PARAMETER Category
    Catégories de règles à évaluer (LAPS, ADMIN, SMB, LSA, NTLM, KRB, LDAP, VBS, NET, RDP, WINRM, UAC,
    LOG, AUDIT, DEF, SYS). Par défaut, toutes. La sélection restreint l'évaluation, jamais la
    collecte : l'instantané reste complet.

.PARAMETER RuleId
    Règles ajoutées à la sélection, quelle que soit leur sévérité (LSA-001, SMB-*, HSF-W-ADM-004…).

.PARAMETER ExcludeRuleId
    Règles exclues de la sélection.

.PARAMETER MinimumSeverity
    Sévérité minimale des règles des catégories retenues : Critical, High, Medium, Low ou Info (toutes).

.PARAMETER SelectionPath
    Sélection enregistrée (.psd1 : Referentials, Categories, Rules, ExcludeRules, MinimumSeverity).
    Les paramètres explicites la complètent.

.PARAMETER SaveSelectionPath
    Enregistre la sélection retenue dans ce fichier, pour la réutiliser avec -SelectionPath.

.PARAMETER Interactive
    Assistant en console : action, profil, cibles, référentiels, catégories, sévérité, puis règle
    par règle (liste à cocher ou fenêtre Out-GridView). Il affiche la commande équivalente et peut
    enregistrer la sélection. Les contrôles avant opération s'appliquent ensuite comme d'habitude.

.EXAMPLE
    .\Invoke-HSFWindowsAudit.ps1 -Interactive
    Assistant : listes à choix et à cocher, puis récapitulatif avant lancement.

.EXAMPLE
    .\Invoke-HSFWindowsAudit.ps1 -FromSnapshot .\snapshot -Category LAPS,ADMIN,SMB,LSA,VBS -MinimumSeverity High
    Réévaluation limitée aux règles High et Critical de cinq catégories.

.EXAMPLE
    .\Invoke-HSFWindowsAudit.ps1
    Audit local en profil Standard : les contrôles qui exigent des droits d'administration sont
    marqués NotEvaluated.

.EXAMPLE
    .\Invoke-HSFWindowsAudit.ps1 -ExecutionProfile Privileged -MissionPath .\Mission.psd1 `
        -ComputerListPath .\serveurs.txt
    Collecte WinRM sur une liste de serveurs, évaluation et rapports.

.EXAMPLE
    .\Invoke-HSFWindowsAudit.ps1 -FromSnapshot D:\Audits\ClientA\M-2026-014\HSF-20261124-101500\snapshot
    Réévaluation hors ligne, par exemple après mise à jour du catalogue ou des dérogations.

.NOTES
    Ataraxie 1.2.0. Windows PowerShell 5.1 ou PowerShell 7.2 et ultérieur.
#>
[CmdletBinding(DefaultParameterSetName = 'Audit')]
param(
    [Parameter(ParameterSetName = 'Audit')]
    [string[]] $ComputerName,

    [Parameter(ParameterSetName = 'Audit')]
    [string] $ComputerListPath,

    [Parameter(ParameterSetName = 'Audit')]
    [System.Management.Automation.PSCredential] $Credential,

    [Parameter(ParameterSetName = 'Audit')]
    [switch] $CollectOnly,

    [Parameter(ParameterSetName = 'Offline', Mandatory = $true)]
    [string] $FromSnapshot,

    [Parameter(ParameterSetName = 'VerifyLog', Mandatory = $true)]
    [string] $VerifyLog,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [ValidateSet('Standard', 'Privileged')]
    [string] $ExecutionProfile = 'Standard',

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string] $MissionPath,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string] $ExceptionsPath,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string] $OutputPath,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string] $CatalogPath,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [ValidateSet('ANSSI', 'Microsoft', 'CIS')]
    [string[]] $Referential,

    [Parameter(ParameterSetName = 'Audit')]
    [switch] $AcknowledgeUntrustedHost,

    [Parameter(ParameterSetName = 'Audit')]
    [ValidateRange(1, 128)]
    [int] $ThrottleLimit = 16,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [switch] $NoHtml,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string[]] $Category,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string[]] $RuleId,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string[]] $ExcludeRuleId,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
    [string] $MinimumSeverity,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [ValidateSet('Essentiel', 'Standard', 'Renforce', 'Eleve', 'Maximal')]
    [string] $Level,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string] $SelectionPath,

    [Parameter(ParameterSetName = 'Audit')]
    [Parameter(ParameterSetName = 'Offline')]
    [string] $SaveSelectionPath,

    [Parameter(ParameterSetName = 'Audit')]
    [switch] $Interactive
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:HSFVersion = '1.2.0'
$script:SelectedIds = $null
$script:HSFSchemaVersion = '1.0'
$script:HSFPlatform = 'Windows'
$script:Points = @{ Critical = 40; High = 15; Medium = 5; Low = 1; Info = 0 }
$script:SeverityOrder = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$script:OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or ((Get-Variable -Name IsWindows -ErrorAction SilentlyContinue) -and (Get-Variable -Name IsWindows -ValueOnly))
$script:Journal = $null

#region Outils généraux ----------------------------------------------------------------------

function New-HSFError {
    <# Erreur typée HSF.<MODULE>.<NNN>, comme dans ADSecFramework. #>
    param([string] $Code, [string] $Message, [object] $Target)
    $ex = New-Object System.InvalidOperationException ('[{0}] {1}' -f $Code, $Message)
    $record = New-Object System.Management.Automation.ErrorRecord ($ex, $Code, [System.Management.Automation.ErrorCategory]::InvalidOperation, $Target)
    return $record
}

function Get-HSFSha256Text {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        return (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}

function Get-HSFSha256File {
    param([Parameter(Mandatory = $true)] [string] $Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        return (($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $stream.Dispose(); $sha.Dispose() }
}

function Write-HSFTextFile {
    <# Écrit un fichier texte en UTF-8 sans BOM (JSON, JSONL). #>
    param([string] $Path, [string] $Text)
    $enc = New-Object System.Text.UTF8Encoding ($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function ConvertTo-HSFHashtable {
    <# Convertit récursivement un objet issu de ConvertFrom-Json en tables de hachage (PowerShell 5.1 n'a pas -AsHashtable). #>
    param([Parameter(ValueFromPipeline = $true)] [AllowNull()] $InputObject)
    process {
        if ($null -eq $InputObject) { return $null }
        if ($InputObject -is [System.Collections.IDictionary]) {
            $h = @{}
            foreach ($k in $InputObject.Keys) { $h[$k] = ConvertTo-HSFHashtable -InputObject $InputObject[$k] }
            return $h
        }
        if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
            $h = @{}
            foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-HSFHashtable -InputObject $p.Value }
            return $h
        }
        if (($InputObject -is [System.Collections.IEnumerable]) -and -not ($InputObject -is [string])) {
            $list = New-Object System.Collections.ArrayList
            foreach ($i in $InputObject) { [void]$list.Add((ConvertTo-HSFHashtable -InputObject $i)) }
            return , ($list.ToArray())
        }
        return $InputObject
    }
}

function Get-HSFValue {
    <# Lit une valeur dans des tables imbriquées par un chemin pointé (ex. Smb.Server.RequireSecuritySignature). #>
    param($Root, [string] $Path)
    $cur = $Root
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) { $cur = $cur[$part] } else { return $null }
    }
    return $cur
}

function ConvertTo-HSFDate {
    <# Date depuis une chaîne ISO ou AAAA-MM-JJ, ou depuis un DateTime (PowerShell 7 convertit les dates JSON). #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    $ci = [System.Globalization.CultureInfo]::InvariantCulture
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact([string]$Value, 'yyyy-MM-dd', $ci, [System.Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    if ([datetime]::TryParse([string]$Value, $ci, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$d)) { return $d }
    return $null
}

function ConvertTo-HSFJson {
    param($InputObject, [switch] $Compress)
    if ($Compress) { return ($InputObject | ConvertTo-Json -Depth 16 -Compress) }
    return ($InputObject | ConvertTo-Json -Depth 16)
}

function Format-HSFValue {
    <# Représentation lisible d'une valeur observée ou attendue. #>
    param($Value)
    if ($null -eq $Value) { return 'non configuré' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [bool]) { if ($Value) { return 'vrai' } else { return 'faux' } }
    if (($Value -is [System.Collections.IEnumerable])) { return ((@($Value) | ForEach-Object { [string]$_ }) -join ', ') }
    return [string]$Value
}

#endregion

#region Journal chaîné -----------------------------------------------------------------------

function Start-HSFJournal {
    param([string] $Path, [string] $RunId)
    $script:Journal = @{ Path = $Path; RunId = $RunId; Seq = 0; Prev = ('0' * 64) }
}

function Write-HSFJournal {
    <#
        Une ligne JSON par événement. Hash = SHA-256 de la ligne sans son champ Hash ; chaque ligne
        porte le Hash de la précédente (Prev). Même algorithme que la version Linux.
    #>
    param(
        [ValidateSet('Debug', 'Info', 'Warning', 'Error', 'Audit')] [string] $Level = 'Info',
        [string] $EventName,
        [string] $Message,
        [string] $TargetHost = '',
        [string] $RuleId = '',
        $Data = $null
    )
    $color = @{ Debug = 'DarkGray'; Info = 'Gray'; Warning = 'Yellow'; Error = 'Red'; Audit = 'Cyan' }[$Level]
    if ($Level -ne 'Debug') { Write-Host ('[{0}] {1}' -f $Level, $Message) -ForegroundColor $color }
    if ($null -eq $script:Journal) { return }
    $script:Journal.Seq++
    $entry = [ordered]@{
        Seq     = $script:Journal.Seq
        TimeUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        Level   = $Level
        RunId   = $script:Journal.RunId
        Event   = $EventName
        Host    = $TargetHost
        RuleId  = $RuleId
        Message = $Message
        Data    = $Data
        Prev    = $script:Journal.Prev
    }
    $json = ConvertTo-HSFJson -InputObject $entry -Compress
    $hash = Get-HSFSha256Text -Text $json
    $line = $json.Substring(0, $json.Length - 1) + ',"Hash":"' + $hash + '"}'
    $enc = New-Object System.Text.UTF8Encoding ($false)
    [System.IO.File]::AppendAllText($script:Journal.Path, $line + "`n", $enc)
    $script:Journal.Prev = $hash
}

function Test-HSFJournal {
    <# Vérifie la chaîne d'un journal. Retourne un objet : Valid, Lines, FirstBrokenLine, Reason. #>
    param([Parameter(Mandatory = $true)] [string] $Path)
    $prev = '0' * 64
    $n = 0
    $expectedSeq = 1
    foreach ($line in [System.IO.File]::ReadAllLines($Path, [System.Text.Encoding]::UTF8)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $n++
        $m = [regex]::Match($line, '^(.*),"Hash":"([0-9a-f]{64})"\}$')
        if (-not $m.Success) { return [pscustomobject]@{ Valid = $false; Lines = $n; FirstBrokenLine = $n; Reason = 'Ligne sans empreinte' } }
        $body = $m.Groups[1].Value + '}'
        if ((Get-HSFSha256Text -Text $body) -ne $m.Groups[2].Value) {
            return [pscustomobject]@{ Valid = $false; Lines = $n; FirstBrokenLine = $n; Reason = 'Empreinte incorrecte : ligne modifiée' }
        }
        $pm = [regex]::Match($body, '"Prev":"([0-9a-f]{64})"')
        if ((-not $pm.Success) -or ($pm.Groups[1].Value -ne $prev)) {
            return [pscustomobject]@{ Valid = $false; Lines = $n; FirstBrokenLine = $n; Reason = 'Chaînage rompu : ligne supprimée, insérée ou déplacée' }
        }
        $sm = [regex]::Match($body, '^\{"Seq":(\d+),')
        if ((-not $sm.Success) -or ([int]$sm.Groups[1].Value -ne $expectedSeq)) {
            return [pscustomobject]@{ Valid = $false; Lines = $n; FirstBrokenLine = $n; Reason = 'Numéro de séquence inattendu' }
        }
        $expectedSeq++
        $prev = $m.Groups[2].Value
    }
    return [pscustomobject]@{ Valid = $true; Lines = $n; FirstBrokenLine = $null; Reason = 'Chaîne intègre' }
}

#endregion

#region Configuration : catalogue, fiche de mission, dérogations ----------------------------

function Set-HSFLevel {
    <# Niveau de sécurité : règle les niveaux ANSSI et CIS de la mission. Renvoie la sévérité minimale
       à appliquer (« Essentiel » : High) quand aucune n'a été choisie explicitement. #>
    param($Mission, [string] $Level, [string] $Severity, [bool] $SeverityExplicit)
    switch ($Level) {
        'Essentiel' { $Mission.AnssiLevel = 'Minimal'; $Mission.CisLevels = @('L1'); if (-not $SeverityExplicit) { $Severity = 'High' } }
        'Standard' { $Mission.AnssiLevel = 'Intermediaire'; $Mission.CisLevels = @('L1') }
        'Renforce' { $Mission.AnssiLevel = 'Renforce'; $Mission.CisLevels = @('L1', 'L2') }
        { $_ -in 'Eleve', 'Maximal' } { $Mission.AnssiLevel = 'Eleve'; $Mission.CisLevels = @('L1', 'L2') }
    }
    $Mission.Level = $Level
    return $Severity
}

function Import-HSFDataFile {
    <# Lit un .psd1 en langage restreint (aucune commande, seulement $true, $false et $null).
       Import-PowerShellDataFile refuse le catalogue complet (limite de taille, levable seulement en 7.2+). #>
    param([string] $Path)
    $text = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath, [System.Text.Encoding]::UTF8)
    $sb = [scriptblock]::Create($text)
    $sb.CheckRestrictedLanguage([string[]]@(), [string[]]@('true', 'false', 'null'), $false)
    return (& $sb)
}

function Import-HSFCatalog {
    param([string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw (New-HSFError 'HSF.CONF.001' "Catalogue introuvable : $Path" $Path) }
    $cat = Import-HSFDataFile -Path $Path
    foreach ($k in 'SchemaVersion', 'Documents', 'Rules', 'Lifecycle') {
        if (-not $cat.ContainsKey($k)) { throw (New-HSFError 'HSF.CONF.002' "Catalogue invalide : clé $k absente" $Path) }
    }
    $ids = @{}
    foreach ($r in $cat.Rules) {
        foreach ($k in 'Id', 'Category', 'Severity', 'Title', 'Roles', 'Check', 'References') {
            if (-not $r.ContainsKey($k)) { throw (New-HSFError 'HSF.CONF.003' ("Règle invalide ({0}) : clé {1} absente" -f $r['Id'], $k) $Path) }
        }
        if ($ids.ContainsKey($r.Id)) { throw (New-HSFError 'HSF.CONF.004' "Identifiant de règle en double : $($r.Id)" $Path) }
        $ids[$r.Id] = $true
        if (-not $script:Points.ContainsKey($r.Severity)) { throw (New-HSFError 'HSF.CONF.005' "Sévérité inconnue pour $($r.Id)" $Path) }
        foreach ($ref in $r.References) {
            if (-not $cat.Documents.ContainsKey($ref.Doc)) { throw (New-HSFError 'HSF.CONF.006' "Document $($ref.Doc) inconnu ($($r.Id))" $Path) }
        }
    }
    # Libellés et ordre des catégories ; catalogue sans libellés (version antérieure) : codes repris tels quels.
    if (-not $cat.ContainsKey('Categories') -or -not ($cat['Categories'] -is [System.Collections.IDictionary])) { $cat['Categories'] = @{} }
    $order = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($cat['CategoryOrder'])) { if ($c -and -not $order.Contains([string]$c)) { $order.Add([string]$c) } }
    foreach ($r in $cat.Rules) { if (-not $order.Contains([string]$r.Category)) { $order.Add([string]$r.Category) } }
    foreach ($c in $order) { if (-not $cat['Categories'].ContainsKey($c)) { $cat['Categories'][$c] = $c } }
    $cat['CategoryOrder'] = $order.ToArray()
    $cat['Sha256'] = Get-HSFSha256File -Path $Path
    return $cat
}

function Import-HSFMission {
    <# Charge et valide la fiche de mission ; complète les valeurs par défaut. #>
    param([string] $Path)
    $defaults = @{
        Client           = 'NonRenseigne'
        MissionReference = 'SansMission'
        Mandate          = ''
        StartDate        = $null
        EndDate          = $null
        AuthorizedProfile = 'Standard'
        Authorizations   = @{ Privileged = '' }
        Scope            = @{ Hosts = @('*'); Domains = @() }
        Referentials     = @('ANSSI', 'Microsoft', 'CIS')
        AnssiLevel       = 'Intermediaire'
        CisLevels        = @('L1')
        Thresholds       = @{ MaxDaysSinceLastUpdate = 45 }
        HostTiers        = @{}
        Tier0Principals  = @()
        LocalAdmins      = @{ Allowed = @{} }
        Execution        = @{ TrustedHosts = @(); PawEnforcement = 'Warn' }
        ExceptionsPath   = ''
        Loaded           = $false
        Path             = ''
    }
    if ([string]::IsNullOrWhiteSpace($Path)) { return $defaults }
    if (-not (Test-Path -LiteralPath $Path)) { throw (New-HSFError 'HSF.CONF.010' "Fiche de mission introuvable : $Path" $Path) }
    $m = Import-PowerShellDataFile -LiteralPath $Path
    foreach ($k in @($m.Keys)) { $defaults[$k] = $m[$k] }
    foreach ($k in 'Client', 'MissionReference', 'StartDate', 'EndDate') {
        if ([string]::IsNullOrWhiteSpace([string]$defaults[$k])) { throw (New-HSFError 'HSF.CONF.011' "Fiche de mission incomplète : $k manquant" $Path) }
    }
    foreach ($k in 'StartDate', 'EndDate') {
        $d = [datetime]::MinValue
        if (-not [datetime]::TryParseExact([string]$defaults[$k], 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$d)) {
            throw (New-HSFError 'HSF.CONF.012' "Date $k invalide (format attendu AAAA-MM-JJ)" $Path)
        }
        $defaults[$k] = $d
    }
    if ($defaults.AuthorizedProfile -notin 'Standard', 'Privileged') { throw (New-HSFError 'HSF.CONF.013' 'AuthorizedProfile doit valoir Standard ou Privileged' $Path) }
    foreach ($r in @($defaults.Referentials)) {
        if ($r -notin 'ANSSI', 'Microsoft', 'CIS') { throw (New-HSFError 'HSF.CONF.014' "Référentiel inconnu : $r" $Path) }
    }
    if ($defaults.AnssiLevel -notin 'Minimal', 'Intermediaire', 'Renforce', 'Eleve') { throw (New-HSFError 'HSF.CONF.015' 'AnssiLevel : Minimal, Intermediaire, Renforce ou Eleve' $Path) }
    if (-not $defaults.Thresholds.ContainsKey('MaxDaysSinceLastUpdate')) { $defaults.Thresholds['MaxDaysSinceLastUpdate'] = 45 }
    $defaults.Loaded = $true
    $defaults.Path = (Resolve-Path -LiteralPath $Path).Path
    return $defaults
}

function Import-HSFExceptions {
    <# Charge les dérogations ; une dérogation sans justification, propriétaire, approbateur ou d'une durée supérieure à 12 mois est rejetée. #>
    param([string] $Path)
    $result = @{ Valid = @(); Rejected = @() }
    if ([string]::IsNullOrWhiteSpace($Path)) { return $result }
    if (-not (Test-Path -LiteralPath $Path)) { throw (New-HSFError 'HSF.CONF.020' "Fichier de dérogations introuvable : $Path" $Path) }
    $data = Import-PowerShellDataFile -LiteralPath $Path
    $valid = New-Object System.Collections.ArrayList
    $rejected = New-Object System.Collections.ArrayList
    foreach ($e in @($data['Exceptions'] | Where-Object { $null -ne $_ })) {
        $problems = @()
        foreach ($k in 'RuleId', 'Scope', 'Justification', 'Owner', 'ApprovedBy', 'Created', 'Expires') {
            if (-not $e.ContainsKey($k) -or [string]::IsNullOrWhiteSpace(([string]($e[$k] -join ',')))) { $problems += "$k manquant" }
        }
        $created = [datetime]::MinValue; $expires = [datetime]::MinValue
        if ($problems.Count -eq 0) {
            $ci = [System.Globalization.CultureInfo]::InvariantCulture
            if (-not [datetime]::TryParseExact([string]$e.Created, 'yyyy-MM-dd', $ci, 'None', [ref]$created)) { $problems += 'Created invalide' }
            if (-not [datetime]::TryParseExact([string]$e.Expires, 'yyyy-MM-dd', $ci, 'None', [ref]$expires)) { $problems += 'Expires invalide' }
            if ($problems.Count -eq 0 -and ($expires - $created).TotalDays -gt 366) { $problems += 'durée supérieure à 12 mois' }
        }
        $copy = @{}
        foreach ($k in $e.Keys) { $copy[$k] = $e[$k] }
        if ($problems.Count -gt 0) {
            $copy['Problems'] = $problems
            [void]$rejected.Add($copy)
        } else {
            $copy['CreatedDate'] = $created
            $copy['ExpiresDate'] = $expires
            [void]$valid.Add($copy)
        }
    }
    $result.Valid = $valid.ToArray()
    $result.Rejected = $rejected.ToArray()
    return $result
}

function Test-HSFIntegrity {
    <# Compare les fichiers du paquet au manifeste HSF.sha256 s'il existe. Retourne la liste des écarts. #>
    param([string] $Root)
    $manifest = Join-Path -Path $Root -ChildPath 'HSF.sha256'
    if (-not (Test-Path -LiteralPath $manifest)) { return @('Manifeste HSF.sha256 absent : intégrité non vérifiable') }
    $issues = @()
    foreach ($line in Get-Content -LiteralPath $manifest) {
        if ($line -notmatch '^([0-9a-f]{64})\s+\*?(.+)$') { continue }
        $rel = $Matches[2].Trim()
        if ($rel -notlike 'Windows/*' -and $rel -notlike 'Windows\*') { continue }
        $file = Join-Path -Path $Root -ChildPath ($rel -replace '/', [System.IO.Path]::DirectorySeparatorChar)
        if (-not (Test-Path -LiteralPath $file)) { $issues += "absent : $rel"; continue }
        if ((Get-HSFSha256File -Path $file) -ne $Matches[1]) { $issues += "modifié : $rel" }
    }
    return $issues
}

#endregion

#region Sélection des contrôles --------------------------------------------------------------
# La sélection restreint l'évaluation, jamais la collecte : l'instantané reste complet et peut être
# réévalué hors ligne avec une autre sélection.
# Les fonctions qui renvoient un tableau le font avec « return , » : les appeler par affectation
# simple ($x = Fonction), jamais dans @() ni dans un pipeline.

function ConvertTo-HSFList {
    <# « ssh; acc , ssh » ou @('ssh', 'acc') → @('SSH', 'ACC') : majuscules, sans doublons. #>
    param($Value)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($v in @($Value)) {
        if ($null -eq $v) { continue }
        foreach ($p in ([string]$v -split '[,;\s]+')) {
            $x = $p.Trim().ToUpperInvariant()
            if ($x -and -not $out.Contains($x)) { $out.Add($x) }
        }
    }
    return , $out.ToArray()
}

function ConvertTo-HSFRulePattern {
    <# Identifiants courts admis : « LSA-003 » ou « LSA-* » deviennent « HSF-W-LSA-003 », « HSF-W-LSA-* ». #>
    param($Value)
    $list = ConvertTo-HSFList -Value $Value
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($p in $list) { if ($p -like 'HSF-*') { $out.Add($p) } else { $out.Add('HSF-W-' + $p) } }
    return , $out.ToArray()
}

function ConvertTo-HSFSeverity {
    <# Sévérité normalisée ; $null si inconnue. #>
    param([string] $Value)
    switch -Regex (([string]$Value).Trim().ToLowerInvariant()) {
        '^(critical|critique)$' { return 'Critical' }
        '^(high|haute|elevee)$' { return 'High' }
        '^(medium|moyenne)$' { return 'Medium' }
        '^(low|faible|basse)$' { return 'Low' }
        '^(info|toutes|all|)$' { return 'Info' }
    }
    return $null
}

function Import-HSFSelection {
    <# Fichier de sélection (.psd1) : Referentials, Categories, Rules, ExcludeRules, MinimumSeverity, Level. #>
    param([string] $Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw (New-HSFError 'HSF.CONF.030' "Fichier de sélection introuvable : $Path" $Path) }
    $d = Import-PowerShellDataFile -LiteralPath $Path
    foreach ($k in @($d.Keys)) {
        if ($k -notin 'Referentials', 'Categories', 'Rules', 'ExcludeRules', 'MinimumSeverity', 'Level') {
            throw (New-HSFError 'HSF.CONF.031' "Clé inconnue dans le fichier de sélection : $k" $Path)
        }
    }
    return $d
}

function Resolve-HSFSelection {
    <#
        Règles retenues : catégories choisies (toutes si ni catégorie ni règle nommée), filtrées par la
        sévérité minimale ; plus les règles nommées, quelle que soit leur sévérité ; moins les exclusions.
    #>
    param($Catalog, $Categories, $Rules, $Exclude, [string] $MinimumSeverity, [string] $Origin)
    $cats = ConvertTo-HSFList -Value $Categories
    $inc = ConvertTo-HSFRulePattern -Value $Rules
    $exc = ConvertTo-HSFRulePattern -Value $Exclude
    $sev = ConvertTo-HSFSeverity -Value $MinimumSeverity
    if ($null -eq $sev) { throw (New-HSFError 'HSF.CONF.034' ('Sévérité minimale inconnue : {0} (Critical, High, Medium, Low ou Info)' -f $MinimumSeverity) $null) }
    $known = @($Catalog['CategoryOrder'])
    foreach ($c in $cats) {
        if ($known -notcontains $c) { throw (New-HSFError 'HSF.CONF.032' ('Catégorie inconnue : {0} (catégories : {1})' -f $c, ($known -join ', ')) $null) }
    }
    foreach ($p in (@($inc) + @($exc))) {
        $hit = $false
        foreach ($r in $Catalog.Rules) { if ($r.Id -like $p) { $hit = $true; break } }
        if (-not $hit) { throw (New-HSFError 'HSF.CONF.033' "Aucune règle ne correspond à : $p" $null) }
    }
    $minRank = $script:SeverityOrder[$sev]
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($r in $Catalog.Rules) {
        $in = $false
        if ($cats.Count -eq 0 -and $inc.Count -eq 0) { $in = $true }
        elseif ($cats -contains ([string]$r.Category).ToUpperInvariant()) { $in = $true }
        if ($in -and $script:SeverityOrder[$r.Severity] -gt $minRank) { $in = $false }
        foreach ($p in $inc) { if ($r.Id -like $p) { $in = $true } }
        foreach ($p in $exc) { if ($r.Id -like $p) { $in = $false } }
        if ($in) { $ids.Add([string]$r.Id) }
    }
    if ($ids.Count -eq 0) { throw (New-HSFError 'HSF.CONF.036' 'Aucune règle ne correspond à la sélection' $null) }
    $total = @($Catalog.Rules).Count
    $partial = ($ids.Count -lt $total)
    # Description lisible, reprise dans les avertissements et le rapport
    $parts = New-Object System.Collections.Generic.List[string]
    if (-not $partial) { $parts.Add('toutes les règles') }
    else {
        if ($cats.Count -gt 0) { $parts.Add('catégories ' + ($cats -join ', ')) }
        elseif ($inc.Count -eq 0) { $parts.Add('toutes les catégories') }
        if ($sev -eq 'Critical') { $parts.Add('sévérité Critical seulement') }
        elseif ($sev -ne 'Info') { $parts.Add("sévérité $sev ou plus") }
        if ($inc.Count -gt 0) { $parts.Add('règles nommées ' + ($inc -join ', ')) }
        if ($exc.Count -gt 0) { $parts.Add('exclues ' + ($exc -join ', ')) }
    }
    return [ordered]@{
        Origin          = $Origin
        Partial         = $partial
        SelectedRules   = $ids.Count
        CatalogRules    = $total
        Categories      = $cats
        IncludeRules    = $inc
        ExcludeRules    = $exc
        MinimumSeverity = $sev
        Description     = ($parts -join ' ; ')
        Ids             = $ids.ToArray()
    }
}

function Export-HSFSelection {
    <# Enregistre la sélection (.psd1, UTF-8 avec BOM) pour la réutiliser avec -SelectionPath. #>
    param([string] $Path, $Selection, [string[]] $Referentials)
    $q = { param($a) $items = @($a | Where-Object { $null -ne $_ } | ForEach-Object { "'" + ([string]$_ -replace "'", "''") + "'" }); '@(' + ($items -join ', ') + ')' }
    $lines = @(
        ('# Ataraxie {0} - sélection de contrôles (Windows), enregistrée le {1:yyyy-MM-dd HH:mm} par {2}.' -f $script:HSFVersion, (Get-Date), [Environment]::UserName),
        '# Réutilisation : .\Invoke-HSFWindowsAudit.ps1 -SelectionPath <ce fichier> [autres paramètres]',
        ('# {0} règles sur {1} : {2}' -f $Selection.SelectedRules, $Selection.CatalogRules, $Selection.Description),
        '@{',
        ('    Referentials    = {0}' -f (& $q $Referentials)),
        ('    Categories      = {0}' -f (& $q $Selection.Categories)),
        ('    Rules           = {0}' -f (& $q $Selection.IncludeRules)),
        ('    ExcludeRules    = {0}' -f (& $q $Selection.ExcludeRules)),
        ('    MinimumSeverity = ''{0}''' -f $Selection.MinimumSeverity),
        '}'
    )
    $enc = New-Object System.Text.UTF8Encoding ($true)
    try { [System.IO.File]::WriteAllText($Path, (($lines -join "`r`n") + "`r`n"), $enc) }
    catch { throw (New-HSFError 'HSF.CORE.014' "Écriture impossible : $Path" $Path) }
}

#endregion

#region Collecte (exécutée localement ou sur la cible par WinRM) ----------------------------

$script:HSFCollector = {
    <#
        Collecteur en lecture seule. Retourne l'instantané sérialisé en JSON. Aucune donnée secrète
        n'est collectée : ni mot de passe, ni condensat, ni clé de récupération.
    #>
    param([string[]] $RegistryItems, [string] $CollectorVersion)
    $ErrorActionPreference = 'Stop'
    $snap = @{
        SchemaVersion    = '1.0'
        CollectorVersion = $CollectorVersion
        CollectedAt      = (Get-Date).ToUniversalTime().ToString('o')
        Errors           = @{}
        Facts            = @{}
        Registry         = @{}
        LocalUsers       = @()
        LocalGroups      = @{}
        UserRights       = $null
        SecurityOptions  = $null
        AuditPolicy      = $null
        DeviceGuard      = $null
        Smb              = @{}
        Defender         = $null
        BitLocker        = $null
        Firewall         = $null
        Services         = @{}
        Hotfix           = $null
        PowerShellV2     = $null
        Evidence         = @{}
    }

    # --- Faits sur l'hôte
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $isAdmin = (New-Object System.Security.Principal.WindowsPrincipal ($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $ubr = $null; $display = $null; $edition = $null; $itype = $null
        foreach ($p in $cv.PSObject.Properties) {
            switch ($p.Name) {
                'UBR' { $ubr = [int]$p.Value }
                'DisplayVersion' { $display = [string]$p.Value }
                'EditionID' { $edition = [string]$p.Value }
                'InstallationType' { $itype = [string]$p.Value }
            }
        }
        $model = '{0} {1}' -f $cs.Manufacturer, $cs.Model
        $snap.Facts = @{
            ComputerName     = $env:COMPUTERNAME
            Domain           = [string]$cs.Domain
            PartOfDomain     = [bool]$cs.PartOfDomain
            DomainRole       = [int]$cs.DomainRole
            ProductType      = [int]$os.ProductType
            Caption          = [string]$os.Caption
            Version          = [string]$os.Version
            Build            = [int]$os.BuildNumber
            UBR              = $ubr
            DisplayVersion   = $display
            EditionID        = $edition
            InstallationType = $itype
            Model            = $model
            IsVirtual        = [bool]($model -match 'Virtual|VMware|KVM|HVM|Xen|QEMU|Hyper-V|VirtualBox|Amazon EC2|Google Compute')
            LastBoot         = ([datetime]$os.LastBootUpTime).ToUniversalTime().ToString('o')
            OSLanguage       = [int]$os.OSLanguage
            IsAdmin          = [bool]$isAdmin
            CollectedAs      = $id.Name
            PSVersion        = $PSVersionTable.PSVersion.ToString()
        }
        if ($cs.PartOfDomain) { $snap.Facts['Fqdn'] = ('{0}.{1}' -f $env:COMPUTERNAME, $cs.Domain).ToLowerInvariant() } else { $snap.Facts['Fqdn'] = $env:COMPUTERNAME.ToLowerInvariant() }
    } catch { $snap.Errors['Facts'] = $_.Exception.Message; $isAdmin = $false }
    $isDc = ($snap.Facts['DomainRole'] -ge 4)

    # --- Registre : valeurs demandées par le catalogue (chemin|nom)
    # Vue 64 bits explicite : une console PowerShell 32 bits lirait sinon la vue WOW6432Node.
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    foreach ($item in $RegistryItems) {
        $parts = $item.Split('|')
        $sub = $parts[0] -replace '^HKLM:\\', ''
        $name = $parts[1]
        $entry = @{ Exists = $false }
        try {
            $key = $hklm.OpenSubKey($sub)
            if ($null -ne $key) {
                try {
                    if (@($key.GetValueNames()) -contains $name) {
                        $kind = $key.GetValueKind($name).ToString()
                        $v = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        if ($v -is [byte[]]) { $v = [System.BitConverter]::ToString($v) }
                        elseif ($kind -eq 'DWord') { $v = [int64]$v; if ($v -lt 0) { $v += 4294967296 } }
                        elseif ($kind -eq 'QWord') { $v = [int64]$v }
                        elseif ($kind -eq 'MultiString') { $v = @($v) }
                        else { $v = [string]$v }
                        $entry = @{ Exists = $true; Value = $v; Kind = $kind }
                    }
                } finally { $key.Close() }
            }
        } catch { $entry = @{ Exists = $false; Error = $_.Exception.Message } }
        $snap.Registry[$item] = $entry
    }

    # --- SID de la machine (comptes locaux), comptes locaux hors DC
    if (-not $isDc) {
        try {
            $users = @()
            if (Get-Command -Name Get-LocalUser -ErrorAction SilentlyContinue) {
                foreach ($u in @(Get-LocalUser)) {
                    $users += @{ Name = [string]$u.Name; Sid = [string]$u.SID.Value; Enabled = [bool]$u.Enabled; PasswordRequired = [bool]$u.PasswordRequired }
                }
            } else {
                foreach ($u in @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True')) {
                    $users += @{ Name = [string]$u.Name; Sid = [string]$u.SID; Enabled = (-not [bool]$u.Disabled); PasswordRequired = [bool]$u.PasswordRequired }
                }
            }
            $snap.LocalUsers = $users
            $admin = @($users | Where-Object { $_.Sid -match '-500$' })
            if ($admin.Count -gt 0) { $snap.Facts['MachineSid'] = ($admin[0].Sid -replace '-500$', '') }
        } catch { $snap.Errors['LocalUsers'] = $_.Exception.Message }

        foreach ($g in @(@{ Key = 'Administrators'; Sid = 'S-1-5-32-544' }, @{ Key = 'RemoteDesktopUsers'; Sid = 'S-1-5-32-555' })) {
            try {
                $gName = (New-Object System.Security.Principal.SecurityIdentifier ($g.Sid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
                $group = [ADSI]('WinNT://{0}/{1},group' -f $env:COMPUTERNAME, $gName)
                $members = @()
                foreach ($m in @($group.Invoke('Members'))) {
                    $t = $m.GetType()
                    $mName = [string]$t.InvokeMember('Name', 'GetProperty', $null, $m, $null)
                    $mPath = [string]$t.InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
                    $mClass = [string]$t.InvokeMember('Class', 'GetProperty', $null, $m, $null)
                    $mSid = $null
                    try {
                        $bytes = $t.InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                        $mSid = (New-Object System.Security.Principal.SecurityIdentifier ($bytes, 0)).Value
                    } catch { $mSid = $null }
                    $members += @{ Name = $mName; Path = $mPath; Class = $mClass; Sid = $mSid }
                }
                $snap.LocalGroups[$g.Key] = @{ Sid = $g.Sid; Name = $gName; Members = $members }
            } catch { $snap.Errors['LocalGroups.' + $g.Key] = $_.Exception.Message }
        }
    }

    # --- Droits utilisateur et options de sécurité (secedit, administrateur requis)
    if ($isAdmin) {
        $cfg = Join-Path -Path $env:TEMP -ChildPath ('hsf-{0}.inf' -f [guid]::NewGuid())
        $log = Join-Path -Path $env:TEMP -ChildPath ('hsf-{0}.log' -f [guid]::NewGuid())
        try {
            $null = & secedit.exe /export /cfg $cfg /areas USER_RIGHTS SECURITYPOLICY /log $log /quiet
            $rights = @{}; $options = @{}; $section = ''
            foreach ($line in Get-Content -LiteralPath $cfg) {
                if ($line -match '^\[(.+)\]$') { $section = $Matches[1]; continue }
                if ($line -notmatch '^\s*([^=]+?)\s*=\s*(.*)$') { continue }
                $k = $Matches[1]; $v = $Matches[2]
                if ($section -eq 'Privilege Rights') {
                    $sids = @()
                    foreach ($p in ($v -split ',')) {
                        $p = $p.Trim()
                        if ($p -eq '') { continue }
                        if ($p.StartsWith('*')) { $sids += $p.Substring(1) }
                        else {
                            try { $sids += (New-Object System.Security.Principal.NTAccount ($p)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
                            catch { $sids += $p }
                        }
                    }
                    $rights[$k] = $sids
                } elseif ($section -eq 'System Access') {
                    $options[$k] = $v.Trim().Trim('"')
                }
            }
            $snap.UserRights = $rights
            $snap.SecurityOptions = $options
        } catch { $snap.Errors['SecurityPolicy'] = $_.Exception.Message }
        finally {
            Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
        }

        # --- Stratégie d'audit avancée effective (auditpol, administrateur requis, indépendant de la langue)
        $csv = Join-Path -Path $env:TEMP -ChildPath ('hsf-{0}.csv' -f [guid]::NewGuid())
        try {
            $null = & auditpol.exe /backup /file:$csv
            $lines = @(Get-Content -LiteralPath $csv)
            $audit = @{}
            if ($lines.Count -gt 1) {
                $rows = $lines[1..($lines.Count - 1)] | ConvertFrom-Csv -Header 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion', 'Value'
                foreach ($r in $rows) {
                    if ([string]::IsNullOrWhiteSpace($r.Guid)) { continue }
                    $val = 0
                    [void][int]::TryParse([string]$r.Value, [ref]$val)
                    $audit[$r.Guid.ToUpperInvariant()] = @{ Name = [string]$r.Subcategory; Value = $val }
                }
            }
            $snap.AuditPolicy = $audit
        } catch { $snap.Errors['AuditPolicy'] = $_.Exception.Message }
        finally { Remove-Item -LiteralPath $csv -Force -ErrorAction SilentlyContinue }
    } else {
        $snap.Errors['SecurityPolicy'] = 'NotAdmin'
        $snap.Errors['AuditPolicy'] = 'NotAdmin'
    }

    # --- VBS, HVCI, Credential Guard (état effectif)
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
        $snap.DeviceGuard = @{
            VbsStatus  = [int]$dg.VirtualizationBasedSecurityStatus
            Configured = @(@($dg.SecurityServicesConfigured) | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
            Running    = @(@($dg.SecurityServicesRunning) | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
            Available  = @(@($dg.AvailableSecurityProperties) | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
        }
    } catch { $snap.Errors['DeviceGuard'] = $_.Exception.Message }

    # --- Protection LSA : événement Wininit 12 depuis le dernier démarrage (preuve complémentaire)
    try {
        $boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Wininit'; Id = 12; StartTime = $boot } -MaxEvents 1 -ErrorAction Stop
        $snap.Evidence['LsaPplEvent'] = ([string]$ev.Message).Substring(0, [Math]::Min(200, ([string]$ev.Message).Length))
    } catch { $snap.Evidence['LsaPplEvent'] = 'Absent' }

    # --- SMB (état effectif)
    try {
        $s = Get-SmbServerConfiguration
        $snap.Smb['Server'] = @{ RequireSecuritySignature = [bool]$s.RequireSecuritySignature; EnableSMB1Protocol = [bool]$s.EnableSMB1Protocol }
    } catch { $snap.Errors['Smb.Server'] = $_.Exception.Message }
    try {
        $c = Get-SmbClientConfiguration
        $client = @{ RequireSecuritySignature = [bool]$c.RequireSecuritySignature }
        if ($c.PSObject.Properties['EnableInsecureGuestLogons']) { $client['EnableInsecureGuestLogons'] = [bool]$c.EnableInsecureGuestLogons }
        $snap.Smb['Client'] = $client
    } catch { $snap.Errors['Smb.Client'] = $_.Exception.Message }

    # --- Microsoft Defender et antivirus tiers déclarés
    try {
        $mp = Get-MpComputerStatus
        $def = @{
            AMServiceEnabled          = [bool]$mp.AMServiceEnabled
            AntivirusEnabled          = [bool]$mp.AntivirusEnabled
            RealTimeProtectionEnabled = [bool]$mp.RealTimeProtectionEnabled
            AMRunningMode             = ''
            IsTamperProtected         = $null
            Asr                       = @{}
            ThirdParty                = @()
        }
        if ($mp.PSObject.Properties['AMRunningMode']) { $def.AMRunningMode = [string]$mp.AMRunningMode }
        if ($mp.PSObject.Properties['IsTamperProtected']) { $def.IsTamperProtected = [bool]$mp.IsTamperProtected }
        try {
            $pref = Get-MpPreference
            $ids = @($pref.AttackSurfaceReductionRules_Ids)
            $acts = @($pref.AttackSurfaceReductionRules_Actions)
            for ($i = 0; $i -lt $ids.Count; $i++) {
                if ($ids[$i]) { $def.Asr[([string]$ids[$i]).ToLowerInvariant()] = [int]$acts[$i] }
            }
        } catch { $snap.Errors['Defender.Preference'] = $_.Exception.Message }
        $snap.Defender = $def
    } catch { $snap.Errors['Defender'] = $_.Exception.Message }
    try {
        $av = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct)
        if ($null -ne $snap.Defender) {
            $snap.Defender.ThirdParty = @($av | Where-Object { $_.displayName -notmatch 'Defender' } | ForEach-Object { @{ Name = [string]$_.displayName; State = [int]$_.productState } })
        }
    } catch { $null = $_ }  # Espace de noms absent sur les serveurs : normal.

    # --- BitLocker sur le volume système (administrateur requis)
    try {
        $vol = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='{0}'" -f $env:SystemDrive)
        if ($null -eq $vol) { $snap.BitLocker = @{ State = 'VolumeNotFound' } }
        else { $snap.BitLocker = @{ State = 'Ok'; ProtectionStatus = [int]$vol.ProtectionStatus } }
    } catch {
        if ($_.Exception.Message -match 'namespace|espace de noms') { $snap.BitLocker = @{ State = 'FeatureAbsent' } }
        else { $snap.Errors['BitLocker'] = $_.Exception.Message }
    }

    # --- Pare-feu (état effectif)
    try {
        $fw = @{}
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
            $fw[[string]$p.Name] = @{ Enabled = [string]$p.Enabled; DefaultInboundAction = [string]$p.DefaultInboundAction }
        }
        $snap.Firewall = $fw
    } catch { $snap.Errors['Firewall'] = $_.Exception.Message }

    # --- Services
    try {
        foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -Filter "Name='Spooler' OR Name='WinRM' OR Name='TermService' OR Name LIKE 'Sysmon%'")) {
            $snap.Services[[string]$svc.Name] = @{ State = [string]$svc.State; StartMode = [string]$svc.StartMode }
        }
    } catch { $snap.Errors['Services'] = $_.Exception.Message }

    # --- Correctifs installés
    try {
        $dates = @()
        foreach ($h in @(Get-HotFix)) {
            if ($null -ne $h.InstalledOn) { $dates += [datetime]$h.InstalledOn }
        }
        if ($dates.Count -gt 0) {
            $latest = ($dates | Sort-Object -Descending)[0]
            $snap.Hotfix = @{ Count = $dates.Count; LatestInstalledOn = $latest.ToString('yyyy-MM-dd') }
        } else { $snap.Hotfix = @{ Count = 0; LatestInstalledOn = $null } }
    } catch { $snap.Errors['Hotfix'] = $_.Exception.Message }

    # --- Moteur PowerShell 2.0 (administrateur requis)
    if ($isAdmin) {
        try {
            if ($snap.Facts['ProductType'] -eq 1) {
                $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction Stop
                if ($null -eq $f) { $snap.PowerShellV2 = 'Absent' } else { $snap.PowerShellV2 = [string]$f.State }
            } else {
                Import-Module -Name ServerManager -ErrorAction Stop
                $f = Get-WindowsFeature -Name PowerShell-V2
                if ($null -eq $f) { $snap.PowerShellV2 = 'Absent' } else { $snap.PowerShellV2 = [string]$f.InstallState }
            }
        } catch {
            if ($_.Exception.Message -match 'not found|introuvable|unknown|inconnu') { $snap.PowerShellV2 = 'Absent' }
            else { $snap.Errors['PowerShellV2'] = $_.Exception.Message }
        }
    } else { $snap.Errors['PowerShellV2'] = 'NotAdmin' }

    return ($snap | ConvertTo-Json -Depth 12 -Compress)
}

function Get-HSFRegistryItemList {
    <# Liste « chemin|nom » des valeurs de registre à collecter, déduite du catalogue, plus celles des contrôles spécifiques. #>
    param($Catalog)
    $items = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $Catalog.Rules) {
        $c = $r.Check
        if ($c.Type -eq 'Registry') {
            foreach ($i in $c.Items) {
                [void]$items.Add(('{0}|{1}' -f $i.Path, $i.Name))
                if ($i.ContainsKey('Fallback')) { [void]$items.Add(('{0}|{1}' -f $i.Fallback.Path, $i.Fallback.Name)) }
            }
            if ($c.ContainsKey('OnlyIf')) { [void]$items.Add(('{0}|{1}' -f $c.OnlyIf.Path, $c.OnlyIf.Name)) }
        }
    }
    $extra = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS|BackupDirectory'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS|AdministratorAccountName'
        'HKLM:\SOFTWARE\Microsoft\Policies\LAPS|BackupDirectory'
        'HKLM:\SOFTWARE\Microsoft\Policies\LAPS|AdministratorAccountName'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config|BackupDirectory'
        'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd|AdmPwdEnabled'
        'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd|AdminAccountName'
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{D76B9641-3288-4f75-942D-087DE603E3EA}|DllName'
        'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fDenyTSConnections'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security|MaxSize'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application|MaxSize'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System|MaxSize'
        'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security|MaxSize'
        'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application|MaxSize'
        'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System|MaxSize'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoAutorun'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoDriveTypeAutoRun'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard|EnableVirtualizationBasedSecurity'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard|HypervisorEnforcedCodeIntegrity'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard|LsaCfgFlags'
        'HKLM:\System\CurrentControlSet\Control\Lsa|LsaCfgFlags'
    )
    foreach ($e in $extra) { [void]$items.Add($e) }
    return [string[]]@($items)
}

function Invoke-HSFCollection {
    <# Collecte locale ou distante. Retourne une liste @{ Target; Json; Error }. #>
    param([string[]] $Targets, [string[]] $RegistryItems, [System.Management.Automation.PSCredential] $Credential, [int] $ThrottleLimit, [bool] $Local)
    $results = New-Object System.Collections.ArrayList
    if ($Local) {
        try {
            $json = & $script:HSFCollector -RegistryItems $RegistryItems -CollectorVersion $script:HSFVersion
            [void]$results.Add(@{ Target = $env:COMPUTERNAME; Json = $json; Error = $null })
        } catch { [void]$results.Add(@{ Target = $env:COMPUTERNAME; Json = $null; Error = $_.Exception.Message }) }
        return $results.ToArray()
    }
    $opt = New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 600000 -NoMachineProfile
    $icm = @{
        ComputerName  = $Targets
        ScriptBlock   = $script:HSFCollector
        ArgumentList  = @(, $RegistryItems) + @($script:HSFVersion)
        ThrottleLimit = $ThrottleLimit
        SessionOption = $opt
        ErrorAction   = 'SilentlyContinue'
        ErrorVariable = 'remoteErrors'
    }
    if ($null -ne $Credential) { $icm['Credential'] = $Credential }
    $remoteErrors = $null
    $out = @(Invoke-Command @icm)
    $seen = @{}
    foreach ($o in $out) {
        $name = [string]$o.PSComputerName
        $seen[$name.ToLowerInvariant()] = $true
        [void]$results.Add(@{ Target = $name; Json = [string]$o; Error = $null })
    }
    foreach ($t in $Targets) {
        if ($seen.ContainsKey($t.ToLowerInvariant())) { continue }
        $msg = 'Aucune réponse'
        foreach ($e in @($remoteErrors)) {
            $origin = $null
            if ($e.PSObject.Properties['OriginInfo'] -and $null -ne $e.OriginInfo) { $origin = [string]$e.OriginInfo.PSComputerName }
            if ((-not $origin) -and $null -ne $e.TargetObject) { $origin = [string]$e.TargetObject }
            if ($origin -and $origin -ieq $t) { $msg = $e.Exception.Message; break }
        }
        [void]$results.Add(@{ Target = $t; Json = $null; Error = $msg })
    }
    return $results.ToArray()
}

#endregion

#region Évaluation ----------------------------------------------------------------------------

$script:BroadSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-5-7', 'S-1-5-32-545')

function Get-HSFHostContext {
    <# Rôle, tier et faits utiles à l'évaluation d'un instantané. #>
    param($Snap, $Mission)
    $f = $Snap.Facts
    $role = 'MemberServer'
    if ($f['DomainRole'] -ge 4) { $role = 'DomainController' }
    elseif ($f['ProductType'] -eq 1) { $role = 'Workstation' }
    $tier = $null
    foreach ($pattern in @($Mission.HostTiers.Keys)) {
        if (($f['ComputerName'] -like $pattern) -or ([string]$f['Fqdn'] -like $pattern)) { $tier = [int]$Mission.HostTiers[$pattern]; break }
    }
    $tierOrigin = 'Fiche de mission'
    if ($null -eq $tier) {
        $tierOrigin = 'Déduit du rôle'
        if ($role -eq 'DomainController') { $tier = 0 } elseif ($role -eq 'MemberServer') { $tier = 1 } else { $tier = 2 }
    }
    return @{
        Snap = $Snap; Facts = $f; Role = $role; Tier = $tier; TierOrigin = $tierOrigin
        Joined = [bool]$f['PartOfDomain']; Build = [int]$f['Build']; IsAdmin = [bool]$f['IsAdmin']
        MachineSid = $f['MachineSid']; Mission = $Mission
    }
}

function Resolve-HSFExpected {
    param($Value, $Mission)
    if (($Value -is [string]) -and $Value.StartsWith('Threshold:')) {
        $name = $Value.Substring(10)
        return $Mission.Thresholds[$name]
    }
    return $Value
}

function Test-HSFNumeric { param($v) return (($v -is [int]) -or ($v -is [long]) -or ($v -is [double]) -or ($v -is [decimal]) -or ($v -is [int16]) -or ($v -is [byte])) }

function Test-HSFOperator {
    <# Compare une valeur observée à une valeur attendue. Une valeur absente ne satisfait jamais l'attendu. #>
    param($Observed, [string] $Op, $Expected)
    if ($null -eq $Observed) { return $false }
    # Une valeur numérique écrite en REG_SZ (préférences de GPO) est comparée comme un nombre.
    if (($Observed -is [string]) -and ($Observed -match '^\s*\d{1,18}\s*$') -and (Test-HSFNumeric $Expected)) { $Observed = [int64]$Observed.Trim() }
    switch ($Op) {
        'eq' {
            if ((Test-HSFNumeric $Observed) -and (Test-HSFNumeric $Expected)) { return ([int64]$Observed -eq [int64]$Expected) }
            return ([string]$Observed -ieq [string]$Expected)
        }
        'ne' { return -not (Test-HSFOperator -Observed $Observed -Op 'eq' -Expected $Expected) }
        'ge' { if (-not (Test-HSFNumeric $Observed)) { return $false }; return ([int64]$Observed -ge [int64]$Expected) }
        'le' { if (-not (Test-HSFNumeric $Observed)) { return $false }; return ([int64]$Observed -le [int64]$Expected) }
        'le_nonzero' { if (-not (Test-HSFNumeric $Observed)) { return $false }; return (([int64]$Observed -le [int64]$Expected) -and ([int64]$Observed -ne 0)) }
        'in' {
            foreach ($e in @($Expected)) { if (Test-HSFOperator -Observed $Observed -Op 'eq' -Expected $e) { return $true } }
            return $false
        }
        'bitsclear' {
            if (-not (Test-HSFNumeric $Observed)) { return $false }
            return ((([int64]$Observed -band [int64]$Expected) -eq 0) -and ([int64]$Observed -ne 0))
        }
        'includes' {
            $map = @{ Success = 1; Failure = 2; SuccessAndFailure = 3; NoAuditing = 0 }
            $need = $map[[string]$Expected]
            if ($need -eq 0) { return ([int]$Observed -eq 0) }
            return (([int]$Observed -band $need) -eq $need)
        }
        'contains' {
            $obs = @($Observed | ForEach-Object { [string]$_ })
            foreach ($e in @($Expected)) {
                $ok = $obs -contains [string]$e
                # « Compte local » (S-1-5-113) couvre « compte local membre du groupe Administrateurs » (S-1-5-114).
                if ((-not $ok) -and ([string]$e -eq 'S-1-5-114') -and ($obs -contains 'S-1-5-113')) { $ok = $true }
                if (-not $ok) { return $false }
            }
            return $true
        }
        'subsetof' {
            $exp = @($Expected | ForEach-Object { [string]$_ })
            foreach ($o in @($Observed)) { if ($exp -notcontains [string]$o) { return $false } }
            return $true
        }
        default { throw (New-HSFError 'HSF.EVAL.001' "Opérateur inconnu : $Op" $Op) }
    }
}

function Format-HSFExpected {
    param([string] $Op, $Value)
    $v = Format-HSFValue $Value
    switch ($Op) {
        'eq' { return "= $v" }
        'ne' { return "≠ $v" }
        'ge' { return ">= $v" }
        'le' { return "<= $v" }
        'le_nonzero' { return "<= $v (≠ 0)" }
        'in' { return "∈ {$v}" }
        'bitsclear' { return "sans DES ni RC4 (bits $v à 0)" }
        'includes' { return "inclut $v" }
        'contains' { return "contient $v" }
        'subsetof' { return "uniquement $v" }
    }
    return "$Op $v"
}

function Get-HSFRegistryReading {
    <# Lit une valeur de l'instantané : état effectif, registre, configuration locale de repli, défaut système. #>
    param($Snap, $Item)
    $key = '{0}|{1}' -f $Item.Path, $Item.Name
    if ($Item.ContainsKey('Effective')) {
        $eff = Get-HSFValue -Root $Snap -Path $Item.Effective
        if ($null -ne $eff) {
            $v = $eff
            if ($Item.ContainsKey('EffectiveMap')) { $v = $Item.EffectiveMap[[string]$eff] }
            return @{ Value = $v; Origin = 'État effectif'; Error = $null }
        }
    }
    $entry = $Snap.Registry[$key]
    if ($null -eq $entry) { return @{ Value = $null; Origin = 'Non collecté'; Error = 'Valeur non collectée (catalogue plus récent que l''instantané ?)' } }
    if ($entry['Error']) { return @{ Value = $null; Origin = 'Erreur'; Error = ('Lecture refusée : {0}' -f $entry['Error']) } }
    if ($entry['Exists']) { return @{ Value = $entry['Value']; Origin = 'Registre'; Error = $null } }
    if ($Item.ContainsKey('Fallback')) {
        $fb = $Snap.Registry[('{0}|{1}' -f $Item.Fallback.Path, $Item.Fallback.Name)]
        if (($null -ne $fb) -and $fb['Exists']) { return @{ Value = $fb['Value']; Origin = 'Configuration locale'; Error = $null } }
    }
    if ($Item.ContainsKey('Default')) { return @{ Value = $Item.Default; Origin = 'Défaut système (non configuré)'; Error = $null } }
    return @{ Value = $null; Origin = 'Non configuré'; Error = $null }
}

function Get-HSFRegValue {
    param($Snap, [string] $Path, [string] $Name)
    $e = $Snap.Registry[('{0}|{1}' -f $Path, $Name)]
    if (($null -ne $e) -and $e['Exists']) { return $e['Value'] }
    return $null
}

function Get-HSFGroupMembers {
    param($Ctx, [string] $Key)
    $g = $Ctx.Snap.LocalGroups[$Key]
    if ($null -eq $g) { return $null }
    # La virgule empêche PowerShell de dérouler un tableau vide en $null.
    return , @($g['Members'])
}

function Test-HSFDomainRid {
    <# Vrai si le SID est un SID de domaine (pas celui de la machine) se terminant par un des RID donnés. #>
    param([string] $Sid, [int[]] $Rids, $MachineSid)
    if ($Sid -notmatch '^(S-1-5-21-\d+-\d+-\d+)-(\d+)$') { return $false }
    if ($MachineSid -and ($Matches[1] -eq $MachineSid)) { return $false }
    return ($Rids -contains [int]$Matches[2])
}

function Format-HSFMember {
    param($m)
    $label = $m['Name']
    if ($m['Path']) { $label = ($m['Path'] -replace '^WinNT://', '') }
    if ($m['Sid']) { $label = '{0} ({1})' -f $label, $m['Sid'] }
    return $label
}

function Invoke-HSFCustomCheck {
    <# Contrôles spécifiques. Retourne @{ Value; Observed; Origin; Evidence } ou @{ NotEvaluated } ou @{ NotApplicable }. #>
    param([string] $Name, $Ctx, $Check)
    $s = $Ctx.Snap
    switch ($Name) {
        'LapsManaged' {
            $paths = @('HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config')
            foreach ($p in $paths) {
                $bd = Get-HSFRegValue -Snap $s -Path $p -Name 'BackupDirectory'
                if (($null -ne $bd) -and ([int]$bd -ge 1)) {
                    $dest = @{ 1 = 'Microsoft Entra ID'; 2 = 'Active Directory' }[[int]$bd]
                    return @{ Value = 1; Observed = "Windows LAPS, sauvegarde : $dest"; Origin = "Registre ($p)" }
                }
            }
            $legacy = Get-HSFRegValue -Snap $s -Path 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -Name 'AdmPwdEnabled'
            if (($null -ne $legacy) -and ([int]$legacy -eq 1)) {
                $cse = Get-HSFRegValue -Snap $s -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{D76B9641-3288-4f75-942D-087DE603E3EA}' -Name 'DllName'
                $how = 'émulation par Windows LAPS'
                if ($cse) { $how = 'extension AdmPwd installée' }
                return @{ Value = 1; Observed = "LAPS historique ($how)"; Origin = 'Registre' }
            }
            return @{ Value = 0; Observed = 'Aucune stratégie LAPS'; Origin = 'Registre' }
        }
        'LapsLegacyOnly' {
            foreach ($p in @('HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config')) {
                $bd = Get-HSFRegValue -Snap $s -Path $p -Name 'BackupDirectory'
                if (($null -ne $bd) -and ([int]$bd -ge 1)) { return @{ Value = 0; Observed = 'Windows LAPS'; Origin = 'Registre' } }
            }
            $legacy = Get-HSFRegValue -Snap $s -Path 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -Name 'AdmPwdEnabled'
            if (($null -ne $legacy) -and ([int]$legacy -eq 1)) { return @{ Value = 1; Observed = 'LAPS historique (AdmPwd)'; Origin = 'Registre' } }
            return @{ NotApplicable = 'Aucun LAPS configuré (voir HSF-W-LAPS-001)' }
        }
        { $_ -in 'LocalAdminBroad', 'RdpUsersBroad' } {
            $key = 'Administrators'
            if ($Name -eq 'RdpUsersBroad') { $key = 'RemoteDesktopUsers' }
            $members = Get-HSFGroupMembers -Ctx $Ctx -Key $key
            if ($null -eq $members) { return @{ NotEvaluated = ('Membres du groupe non collectés : {0}' -f $s.Errors[('LocalGroups.' + $key)]) } }
            $bad = @($members | Where-Object { ($script:BroadSids -contains $_['Sid']) -or (Test-HSFDomainRid -Sid $_['Sid'] -Rids 513, 515 -MachineSid $Ctx.MachineSid) })
            $obs = 'Aucun'
            if ($bad.Count -gt 0) { $obs = (@($bad | ForEach-Object { Format-HSFMember $_ }) -join ' ; ') }
            return @{ Value = $bad.Count; Observed = $obs; Origin = 'Groupe local (ADSI)'; Evidence = @($members | ForEach-Object { Format-HSFMember $_ }) }
        }
        'LocalAdminTier0' {
            if ($Ctx.Tier -eq 0) { return @{ NotApplicable = 'Actif Tier 0' } }
            $members = Get-HSFGroupMembers -Ctx $Ctx -Key 'Administrators'
            if ($null -eq $members) { return @{ NotEvaluated = ('Membres du groupe non collectés : {0}' -f $s.Errors['LocalGroups.Administrators']) } }
            $t0 = @($Ctx.Mission.Tier0Principals | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $bad = @($members | Where-Object {
                    (Test-HSFDomainRid -Sid $_['Sid'] -Rids 512, 518, 519 -MachineSid $Ctx.MachineSid) -or ($t0 -contains [string]$_['Sid']) -or ($t0 -contains (([string]$_['Path']) -replace '^WinNT://', '' -replace '/', '\'))
                })
            $obs = 'Aucun'
            if ($bad.Count -gt 0) { $obs = (@($bad | ForEach-Object { Format-HSFMember $_ }) -join ' ; ') }
            return @{ Value = $bad.Count; Observed = $obs; Origin = 'Groupe local (ADSI)' }
        }
        'LocalAdminDirectUsers' {
            $members = Get-HSFGroupMembers -Ctx $Ctx -Key 'Administrators'
            if ($null -eq $members) { return @{ NotEvaluated = ('Membres du groupe non collectés : {0}' -f $s.Errors['LocalGroups.Administrators']) } }
            $lapsName = $null
            foreach ($p in @('HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS')) {
                $n = Get-HSFRegValue -Snap $s -Path $p -Name 'AdministratorAccountName'
                if ($n) { $lapsName = [string]$n }
            }
            $n2 = Get-HSFRegValue -Snap $s -Path 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -Name 'AdminAccountName'
            if ((-not $lapsName) -and $n2) { $lapsName = [string]$n2 }
            $bad = @($members | Where-Object {
                    ($_['Class'] -eq 'User') -and (-not ([string]$_['Sid'] -match '-500$' -and $Ctx.MachineSid -and ([string]$_['Sid']).StartsWith([string]$Ctx.MachineSid))) -and (-not ($lapsName -and $_['Name'] -ieq $lapsName))
                })
            $obs = 'Aucun'
            if ($bad.Count -gt 0) { $obs = (@($bad | ForEach-Object { Format-HSFMember $_ }) -join ' ; ') }
            return @{ Value = $bad.Count; Observed = $obs; Origin = 'Groupe local (ADSI)' }
        }
        'LocalAdminAllowed' {
            $allowedCfg = $Ctx.Mission.LocalAdmins['Allowed']
            $allowed = @()
            if ($null -ne $allowedCfg) {
                foreach ($k in @('All', ('Tier{0}' -f $Ctx.Tier))) { if ($allowedCfg.ContainsKey($k)) { $allowed += @($allowedCfg[$k]) } }
            }
            if ($allowed.Count -eq 0) { return @{ NotEvaluated = ('Aucune liste autorisée pour le Tier {0} dans la fiche de mission (LocalAdmins.Allowed)' -f $Ctx.Tier) } }
            $members = Get-HSFGroupMembers -Ctx $Ctx -Key 'Administrators'
            if ($null -eq $members) { return @{ NotEvaluated = ('Membres du groupe non collectés : {0}' -f $s.Errors['LocalGroups.Administrators']) } }
            $bad = @($members | Where-Object {
                    $sid = [string]$_['Sid']
                    $acct = (([string]$_['Path']) -replace '^WinNT://', '' -replace '/', '\')
                    $isBuiltin500 = ($sid -match '-500$') -and $Ctx.MachineSid -and $sid.StartsWith([string]$Ctx.MachineSid)
                    -not ($isBuiltin500 -or ($allowed -contains $sid) -or ($allowed -contains $acct) -or ($allowed -contains [string]$_['Name']))
                })
            $obs = 'Aucun'
            if ($bad.Count -gt 0) { $obs = (@($bad | ForEach-Object { Format-HSFMember $_ }) -join ' ; ') }
            return @{ Value = $bad.Count; Observed = "Membres hors liste : $obs"; Origin = 'Groupe local (ADSI)' }
        }
        'GuestEnabled' {
            if ($null -ne $s.SecurityOptions -and $s.SecurityOptions.ContainsKey('EnableGuestAccount')) {
                return @{ Value = [int]$s.SecurityOptions['EnableGuestAccount']; Observed = ('EnableGuestAccount = {0}' -f $s.SecurityOptions['EnableGuestAccount']); Origin = 'secedit' }
            }
            $g = @($s.LocalUsers | Where-Object { [string]$_['Sid'] -match '-501$' })
            if ($g.Count -eq 0) { return @{ NotEvaluated = 'Comptes locaux non collectés' } }
            $v = 0; if ($g[0]['Enabled']) { $v = 1 }
            return @{ Value = $v; Observed = ('{0} : {1}' -f $g[0]['Name'], (@{ 0 = 'désactivé'; 1 = 'activé' }[$v])); Origin = 'Comptes locaux' }
        }
        { $_ -in 'VbsRunning', 'HvciRunning', 'CredentialGuardRunning' } {
            $dg = $s.DeviceGuard
            if ($null -eq $dg) { return @{ NotEvaluated = ('Win32_DeviceGuard indisponible : {0}' -f $s.Errors['DeviceGuard']) } }
            $evidence = 'VBS={0} ; configurés={1} ; actifs={2} ; disponibles={3}' -f $dg['VbsStatus'], (@($dg['Configured']) -join ','), (@($dg['Running']) -join ','), (@($dg['Available']) -join ',')
            if ($Name -eq 'VbsRunning') {
                $v = 0; if ([int]$dg['VbsStatus'] -eq 2) { $v = 1 }
                $txt = @{ 0 = 'non active'; 1 = 'active' }[$v]
                if (($v -eq 0) -and (@($dg['Available']) -notcontains 1)) { $txt += ' (hyperviseur indisponible : matériel ou virtualisation imbriquée)' }
                return @{ Value = $v; Observed = "VBS $txt"; Origin = 'État effectif (Win32_DeviceGuard)'; Evidence = $evidence }
            }
            $svc = 2; $label = 'HVCI'
            if ($Name -eq 'CredentialGuardRunning') { $svc = 1; $label = 'Credential Guard' }
            $v = 0; if (@($dg['Running']) -contains $svc) { $v = 1 }
            return @{ Value = $v; Observed = ('{0} {1}' -f $label, (@{ 0 = 'inactif'; 1 = 'actif' }[$v])); Origin = 'État effectif (Win32_DeviceGuard)'; Evidence = $evidence }
        }
        'EventLogSizeKB' {
            $logs = @('Security')
            if ($Check['Log'] -eq 'ApplicationSystem') { $logs = @('Application', 'System') }
            $sizes = @(); $parts = @(); $origin = @()
            foreach ($l in $logs) {
                $pol = Get-HSFRegValue -Snap $s -Path ('HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\{0}' -f $l) -Name 'MaxSize'
                if ($null -ne $pol) { $kb = [int64]$pol; $origin += 'stratégie' }
                else {
                    $raw = Get-HSFRegValue -Snap $s -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\{0}' -f $l) -Name 'MaxSize'
                    if ($null -eq $raw) { return @{ NotEvaluated = "Taille du journal $l non lue" } }
                    $kb = [int64][Math]::Floor([int64]$raw / 1024); $origin += 'configuration locale'
                }
                $sizes += $kb; $parts += ('{0} = {1} Ko' -f $l, $kb)
            }
            return @{ Value = (($sizes | Measure-Object -Minimum).Minimum); Observed = ($parts -join ' ; '); Origin = (($origin | Select-Object -Unique) -join ', ') }
        }
        'SysmonPresent' {
            $sys = @($s.Services.Keys | Where-Object { $_ -like 'Sysmon*' })
            if ($s.Errors.ContainsKey('Services')) { return @{ NotEvaluated = 'Services non collectés' } }
            if ($sys.Count -eq 0) { return @{ Value = 0; Observed = 'Service Sysmon absent'; Origin = 'Services' } }
            $running = @($sys | Where-Object { $s.Services[$_]['State'] -eq 'Running' })
            $v = 0; if ($running.Count -gt 0) { $v = 1 }
            return @{ Value = $v; Observed = ('{0} ({1})' -f ($sys -join ', '), $s.Services[$sys[0]]['State']); Origin = 'Services' }
        }
        'DefenderRealtime' {
            $d = $s.Defender
            if ($null -eq $d) { return @{ NotEvaluated = ('État de Microsoft Defender non lu : {0}' -f $s.Errors['Defender']) } }
            $third = @($d['ThirdParty'])
            if (([string]$d['AMRunningMode']) -match 'Passive|EDR|Passif') { return @{ NotApplicable = ('Defender en mode {0} : antivirus tiers' -f $d['AMRunningMode']) } }
            if ($third.Count -gt 0) { return @{ NotApplicable = ('Antivirus tiers déclaré : {0}' -f ((@($third | ForEach-Object { $_['Name'] })) -join ', ')) } }
            $v = 0; if ($d['RealTimeProtectionEnabled']) { $v = 1 }
            return @{ Value = $v; Observed = ('Protection en temps réel {0}' -f (@{ 0 = 'désactivée'; 1 = 'active' }[$v])); Origin = 'Get-MpComputerStatus' }
        }
        'AsrLsass' {
            $guid = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
            $d = $s.Defender
            if (($null -ne $d) -and (([string]$d['AMRunningMode']) -match 'Passive|EDR|Passif' -or @($d['ThirdParty']).Count -gt 0)) { return @{ NotApplicable = 'Microsoft Defender n''est pas l''antivirus actif' } }
            $names = @{ 0 = 'désactivée'; 1 = 'blocage'; 2 = 'audit'; 6 = 'avertissement' }
            if (($null -ne $d) -and ($null -ne $d['Asr']) -and $d['Asr'].ContainsKey($guid)) {
                $v = [int]$d['Asr'][$guid]
                return @{ Value = $v; Observed = ('Règle en mode {0}' -f $names[$v]); Origin = 'Get-MpPreference' }
            }
            $pol = Get-HSFRegValue -Snap $s -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules' -Name $guid
            if ($null -ne $pol) { $v = [int]$pol; return @{ Value = $v; Observed = ('Règle en mode {0}' -f $names[$v]); Origin = 'Stratégie (registre)' } }
            if ($null -eq $d) { return @{ NotEvaluated = 'Préférences Defender non lues' } }
            return @{ Value = 0; Observed = 'Règle non configurée'; Origin = 'Get-MpPreference' }
        }
        'OsSupported' {
            $f = $Ctx.Facts
            $type = 'Server'; if ($f['ProductType'] -eq 1) { $type = 'Workstation' }
            $edition = [string]$f['EditionID']
            $match = @($script:Catalog.Lifecycle | Where-Object {
                    ([int]$_.Build -eq [int]$f['Build']) -and (($_.ProductType -eq 'Any') -or ($_.ProductType -eq $type)) -and ((-not $_.ContainsKey('EditionPattern')) -or ($edition -match $_.EditionPattern))
                })
            if ($match.Count -eq 0) { return @{ NotEvaluated = ('Build {0} absent de la table de cycle de vie du catalogue' -f $f['Build']) } }
            $eos = [datetime]::ParseExact($match[0].EndOfSupport, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
            $days = [int][Math]::Floor(($eos - (Get-Date).Date).TotalDays)
            $v = 0; if ($days -ge 0) { $v = 1 }
            $txt = '{0} (build {1}.{2}) : fin de support le {3:yyyy-MM-dd}' -f $match[0].Name, $f['Build'], $f['UBR'], $eos
            if ($days -ge 0) { $txt += (', dans {0} jours' -f $days) } else { $txt += (', dépassée de {0} jours' -f (-$days)) }
            return @{ Value = $v; Observed = $txt; Origin = 'Table Lifecycle du catalogue' }
        }
        'DaysSinceLastUpdate' {
            $h = $s.Hotfix
            if ($null -eq $h) { return @{ NotEvaluated = ('Correctifs non lus : {0}' -f $s.Errors['Hotfix']) } }
            if (-not $h['LatestInstalledOn']) { return @{ NotEvaluated = 'Aucune date d''installation de correctif disponible' } }
            $d = ConvertTo-HSFDate $h['LatestInstalledOn']
            $collected = ConvertTo-HSFDate $s.CollectedAt
            if (($null -eq $d) -or ($null -eq $collected)) { return @{ NotEvaluated = 'Date du dernier correctif illisible' } }
            $days = [int][Math]::Floor(($collected.Date - $d).TotalDays)
            return @{ Value = $days; Observed = ('Dernier correctif installé le {0:yyyy-MM-dd} ({1} jours avant la collecte)' -f $d, $days); Origin = 'Get-HotFix' }
        }
        'SpoolerDisabled' {
            if ($s.Errors.ContainsKey('Services')) { return @{ NotEvaluated = 'Services non collectés' } }
            $sp = $s.Services['Spooler']
            if ($null -eq $sp) { return @{ Value = 1; Observed = 'Service absent'; Origin = 'Services' } }
            $v = 0; if (($sp['StartMode'] -eq 'Disabled') -and ($sp['State'] -eq 'Stopped')) { $v = 1 }
            return @{ Value = $v; Observed = ('État {0}, démarrage {1}' -f $sp['State'], $sp['StartMode']); Origin = 'Services' }
        }
        'BitLockerOsVolume' {
            $b = $s.BitLocker
            if ($null -eq $b) {
                $err = [string]$s.Errors['BitLocker']
                if ((-not $Ctx.IsAdmin) -or ($err -match 'denied|refusé')) { return @{ NotEvaluated = 'Nécessite le profil Privilégié (droits administrateur)' } }
                return @{ NotEvaluated = "État BitLocker non lu : $err" }
            }
            if ($b['State'] -eq 'FeatureAbsent') { return @{ Value = 0; Observed = 'Fonctionnalité BitLocker absente'; Origin = 'WMI' } }
            if ($b['State'] -ne 'Ok') { return @{ NotEvaluated = 'Volume système introuvable' } }
            $v = 0; if ([int]$b['ProtectionStatus'] -eq 1) { $v = 1 }
            return @{ Value = $v; Observed = ('Protection {0}' -f (@{ 0 = 'désactivée'; 1 = 'active' }[$v])); Origin = 'Win32_EncryptableVolume' }
        }
        { $_ -in 'FirewallEnabled', 'FirewallInboundBlock' } {
            $fw = $s.Firewall
            if ($null -eq $fw) { return @{ NotEvaluated = ('Pare-feu non lu : {0}' -f $s.Errors['Firewall']) } }
            $parts = @(); $ok = $true
            $profiles = @('Domain', 'Private', 'Public')
            if ($Name -eq 'FirewallInboundBlock') { $profiles = @('Domain', 'Private') }
            foreach ($p in $profiles) {
                $pr = $fw[$p]
                if ($null -eq $pr) { $ok = $false; $parts += "$p : absent"; continue }
                if ($Name -eq 'FirewallEnabled') {
                    if ($pr['Enabled'] -ne 'True') { $ok = $false }
                    $parts += ('{0} : {1}' -f $p, $pr['Enabled'])
                } else {
                    if ($pr['DefaultInboundAction'] -notin 'Block', 'NotConfigured') { $ok = $false }
                    $parts += ('{0} : {1}' -f $p, $pr['DefaultInboundAction'])
                }
            }
            $v = 0; if ($ok) { $v = 1 }
            return @{ Value = $v; Observed = ($parts -join ' ; '); Origin = 'État effectif (ActiveStore)' }
        }
        'AutorunDisabled' {
            $na = Get-HSFRegValue -Snap $s -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoAutorun'
            $nd = Get-HSFRegValue -Snap $s -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun'
            $v = 0; if (($null -ne $na) -and ([int]$na -eq 1) -and ($null -ne $nd) -and ([int]$nd -eq 255)) { $v = 1 }
            return @{ Value = $v; Observed = ('NoAutorun = {0} ; NoDriveTypeAutoRun = {1}' -f (Format-HSFValue $na), (Format-HSFValue $nd)); Origin = 'Registre' }
        }
        'PowerShellV2Absent' {
            $st = $s.PowerShellV2
            if ($null -eq $st) {
                if ($s.Errors['PowerShellV2'] -eq 'NotAdmin') { return @{ NotEvaluated = 'Nécessite le profil Privilégié (droits administrateur)' } }
                return @{ NotEvaluated = ('État de la fonctionnalité non lu : {0}' -f $s.Errors['PowerShellV2']) }
            }
            $v = 1; if ([string]$st -in 'Enabled', 'Installed', 'EnablePending', 'InstallPending') { $v = 0 }
            return @{ Value = $v; Observed = "Fonctionnalité PowerShell 2.0 : $st"; Origin = 'Fonctionnalités Windows' }
        }
        default { throw (New-HSFError 'HSF.EVAL.002' "Contrôle spécifique inconnu : $Name" $Name) }
    }
}

function Get-HSFObservation {
    <# Lit la valeur observée d'une règle selon son type de contrôle. #>
    param($Rule, $Ctx)
    $c = $Rule.Check
    $s = $Ctx.Snap
    switch ($c.Type) {
        'Registry' {
            if ($c.ContainsKey('OnlyIf')) {
                $cond = Get-HSFRegValue -Snap $s -Path $c.OnlyIf.Path -Name $c.OnlyIf.Name
                if (-not (Test-HSFOperator -Observed $cond -Op $c.OnlyIf.Op -Expected $c.OnlyIf.Value)) {
                    return @{ NotApplicable = ('Condition non remplie : {0} {1}' -f $c.OnlyIf.Name, (Format-HSFExpected $c.OnlyIf.Op $c.OnlyIf.Value)) }
                }
            }
            $readings = @()
            foreach ($item in $c.Items) {
                $rd = Get-HSFRegistryReading -Snap $s -Item $item
                if ($rd.Error) { return @{ NotEvaluated = $rd.Error } }
                $readings += @{ Name = $item.Name; Path = $item.Path; Value = $rd.Value; Origin = $rd.Origin }
            }
            $obs = (@($readings | ForEach-Object { '{0} = {1}' -f $_.Name, (Format-HSFValue $_.Value) }) -join ' ; ')
            $orig = ((@($readings | ForEach-Object { $_.Origin }) | Select-Object -Unique) -join ', ')
            return @{ ValueList = @($readings | ForEach-Object { , $_.Value }); Observed = $obs; Origin = $orig; Multi = $true }
        }
        'AuditPolicy' {
            if ($null -eq $s.AuditPolicy) {
                if ($s.Errors['AuditPolicy'] -eq 'NotAdmin') { return @{ NotEvaluated = 'Nécessite le profil Privilégié (droits administrateur)' } }
                return @{ NotEvaluated = ('Stratégie d''audit non lue : {0}' -f $s.Errors['AuditPolicy']) }
            }
            $e = $s.AuditPolicy[$c.Guid.ToUpperInvariant()]
            $v = 0
            if ($null -ne $e) { $v = [int]$e['Value'] }
            $names = @{ 0 = 'Pas d''audit'; 1 = 'Succès'; 2 = 'Échec'; 3 = 'Succès et échec' }
            return @{ Value = $v; Observed = $names[$v]; Origin = 'Stratégie effective (auditpol)' }
        }
        'UserRight' {
            if ($null -eq $s.UserRights) {
                if ($s.Errors['SecurityPolicy'] -eq 'NotAdmin') { return @{ NotEvaluated = 'Nécessite le profil Privilégié (droits administrateur)' } }
                return @{ NotEvaluated = ('Droits utilisateur non lus : {0}' -f $s.Errors['SecurityPolicy']) }
            }
            $v = @()
            if ($s.UserRights.ContainsKey($c.Right)) { $v = @($s.UserRights[$c.Right]) }
            $obs = 'Personne'
            if ($v.Count -gt 0) { $obs = ($v -join ', ') }
            return @{ Value = $v; Observed = $obs; Origin = 'Stratégie effective (secedit)'; IsList = $true }
        }
        'Custom' { return (Invoke-HSFCustomCheck -Name $c.Function -Ctx $Ctx -Check $c) }
        default { throw (New-HSFError 'HSF.EVAL.003' "Type de contrôle inconnu : $($c.Type)" $Rule.Id) }
    }
}

function Test-HSFObservation {
    <# Vrai si l'observation satisfait l'opérateur ; pour plusieurs valeurs de registre, toutes doivent le satisfaire. #>
    param($Obs, [string] $Op, $Expected)
    if ($Obs.ContainsKey('Multi')) {
        foreach ($v in $Obs['ValueList']) { if (-not (Test-HSFOperator -Observed $v -Op $Op -Expected $Expected)) { return $false } }
        return $true
    }
    return (Test-HSFOperator -Observed $Obs['Value'] -Op $Op -Expected $Expected)
}

function Get-HSFRefApplicability {
    <# Raison de non-applicabilité d'une référence pour cet hôte et cette mission, ou $null si applicable. #>
    param($Ref, $Rule, $Ctx, $Mission)
    $roles = $Rule.Roles
    if ($Ref.ContainsKey('Roles')) { $roles = $Ref.Roles }
    if ($roles -notcontains $Ctx.Role) { return 'Rôle non couvert par cette référence' }
    if ($Ref.ContainsKey('Tier0Only') -and $Ref.Tier0Only -and $Ctx.Tier -ne 0) { return 'Référence limitée au Tier 0' }
    if ($Ref.Source -eq 'CIS' -and $Ref.ContainsKey('Level')) {
        $lvls = @($Mission.CisLevels)
        if ($lvls -contains 'L2') { $lvls += 'L1' }
        if ($lvls -notcontains $Ref.Level) { return ('Niveau CIS {0} non retenu par la mission' -f $Ref.Level) }
    }
    if ($Ref.Source -eq 'ANSSI' -and $Ref.ContainsKey('Level') -and $Ref.Level -eq 'Renforce') {
        if ($Mission.AnssiLevel -notin 'Renforce', 'Eleve') { return 'Niveau ANSSI renforcé non retenu par la mission' }
    }
    return $null
}

function Invoke-HSFRuleEvaluation {
    <# Évalue une règle sur un hôte. Retourne le constat (finding). #>
    param($Rule, $Ctx, $Mission, [string[]] $Selected, $Exceptions)
    $finding = [ordered]@{
        RuleId = $Rule.Id; Title = $Rule.Title; Category = $Rule.Category; Severity = $Rule.Severity
        Points = 0; Status = ''; Basis = ''; Cause = ''; Observed = ''; Origin = ''
        Referentials = @(); Exception = $null; Remediation = $Rule.Remediation
    }
    # Applicabilité de la règle
    $na = $null
    # Ajout de durcissement Ataraxie (Extra, hors référentiels) : évalué seulement au niveau Maximal.
    if ($Rule.ContainsKey('Extra') -and $Rule.Extra -and $Mission.Level -ne 'Maximal') { $na = 'Ajout de durcissement Ataraxie : évalué au niveau Maximal' }
    elseif ($Rule.Roles -notcontains $Ctx.Role) { $na = 'Rôle {0} non concerné' -f $Ctx.Role }
    elseif ($Rule.ContainsKey('RequiresDomain') -and $Rule.RequiresDomain -and -not $Ctx.Joined) { $na = 'Machine hors domaine' }
    elseif ($Rule.ContainsKey('MinBuild') -and $Ctx.Build -lt [int]$Rule.MinBuild) { $na = 'Paramètre absent de cette version (build {0} < {1})' -f $Ctx.Build, $Rule.MinBuild }
    elseif ($Rule.ContainsKey('OnlyIfRdpEnabled') -and $Rule.OnlyIfRdpEnabled) {
        $deny = Get-HSFRegValue -Snap $Ctx.Snap -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name 'fDenyTSConnections'
        if ($null -eq $deny) { $deny = Get-HSFRegValue -Snap $Ctx.Snap -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' }
        if (($null -ne $deny) -and ([int]$deny -eq 1)) { $na = 'Bureau à distance désactivé' }
    }
    if ($na) { $finding.Status = 'NotApplicable'; $finding.Cause = $na; return $finding }

    $obs = Get-HSFObservation -Rule $Rule -Ctx $Ctx
    if ($obs.ContainsKey('NotApplicable')) { $finding.Status = 'NotApplicable'; $finding.Cause = [string]$obs['NotApplicable']; return $finding }
    if ($obs.ContainsKey('NotEvaluated')) { $finding.Status = 'NotEvaluated'; $finding.Cause = [string]$obs['NotEvaluated']; return $finding }
    $finding.Observed = [string]$obs['Observed']
    $finding.Origin = [string]$obs['Origin']

    # Verdict par référence, puis par référentiel
    $refResults = New-Object System.Collections.ArrayList
    foreach ($ref in $Rule.References) {
        $doc = $script:Catalog.Documents[$ref.Doc]
        $r = [ordered]@{
            Source = $ref.Source; Doc = $ref.Doc; DocTitle = $doc.Title; DocVersion = $doc.Version
            Id = $ref.Id; Title = $ref['Title']; Nature = $ref.Nature; Precision = $ref.Precision
            Level = $ref['Level']; Expected = ''; Verdict = ''; Reason = ''; Selected = ($Selected -contains $ref.Source)
        }
        $expected = Resolve-HSFExpected -Value $ref.Value -Mission $Mission
        $r.Expected = Format-HSFExpected $ref.Op $expected
        $why = Get-HSFRefApplicability -Ref $ref -Rule $Rule -Ctx $Ctx -Mission $Mission
        if ($why) { $r.Verdict = 'NotApplicable'; $r.Reason = $why }
        elseif (Test-HSFObservation -Obs $obs -Op $ref.Op -Expected $expected) { $r.Verdict = 'Compliant' }
        else { $r.Verdict = 'NonCompliant' }
        if ($ref.ContainsKey('Note')) { $r.Reason = (($r.Reason, $ref.Note) | Where-Object { $_ }) -join ' ; ' }
        [void]$refResults.Add($r)
    }
    $finding.Referentials = $refResults.ToArray()

    $applicable = @($refResults | Where-Object { $_.Selected -and $_.Verdict -in 'Compliant', 'NonCompliant' })
    if ($applicable.Count -gt 0) {
        $finding.Basis = 'Référentiels'
        if (@($applicable | Where-Object { $_.Verdict -eq 'NonCompliant' }).Count -gt 0) { $finding.Status = 'NonCompliant' } else { $finding.Status = 'Compliant' }
    } elseif ($Rule.ContainsKey('Target')) {
        $finding.Basis = 'Cible Ataraxie'
        $t = $Rule.Target
        $tv = $t.Value
        if ($t.ContainsKey('Roles') -and ($t.Roles -notcontains $Ctx.Role)) { $tv = $t.AltForOtherRoles }
        $tv = Resolve-HSFExpected -Value $tv -Mission $Mission
        $finding['HsfExpected'] = Format-HSFExpected $t.Op $tv
        if (Test-HSFObservation -Obs $obs -Op $t.Op -Expected $tv) { $finding.Status = 'Compliant' } else { $finding.Status = 'NonCompliant' }
    } else {
        $finding.Status = 'NotApplicable'
        $finding.Cause = 'Aucun référentiel retenu ne couvre ce point pour ce rôle ou ce niveau'
        return $finding
    }

    # Dérogations
    if ($finding.Status -eq 'NonCompliant') {
        $today = (Get-Date).Date
        foreach ($e in $Exceptions) {
            if ($e.RuleId -ne $Rule.Id) { continue }
            $inScope = $false
            foreach ($pat in @($e.Scope)) { if (($Ctx.Facts['ComputerName'] -like $pat) -or ([string]$Ctx.Facts['Fqdn'] -like $pat)) { $inScope = $true } }
            if (-not $inScope) { continue }
            $info = [ordered]@{ Owner = $e.Owner; ApprovedBy = $e.ApprovedBy; Justification = $e.Justification; Expires = $e.ExpiresDate.ToString('yyyy-MM-dd'); Ticket = $e['Ticket']; State = '' }
            if (-not $Rule.ExceptionsAllowed) { $info.State = 'Refusée : règle Critique, dérogation non admise' }
            elseif ($e.ExpiresDate -lt $today) { $info.State = 'Expirée' }
            else { $info.State = 'Active'; $finding.Status = 'Exception' }
            $finding.Exception = $info
            break
        }
    }
    if ($finding.Status -eq 'NonCompliant') { $finding.Points = $script:Points[$Rule.Severity] }
    return $finding
}

function Invoke-HSFHostEvaluation {
    param($Snap, $Mission, [string[]] $Selected, $Exceptions)
    $ctx = Get-HSFHostContext -Snap $Snap -Mission $Mission
    $findings = New-Object System.Collections.ArrayList
    foreach ($rule in $script:Catalog.Rules) {
        if ($null -ne $script:SelectedIds -and -not $script:SelectedIds.Contains([string]$rule.Id)) { continue }
        try {
            [void]$findings.Add((Invoke-HSFRuleEvaluation -Rule $rule -Ctx $ctx -Mission $Mission -Selected $Selected -Exceptions $Exceptions))
        } catch {
            [void]$findings.Add([ordered]@{ RuleId = $rule.Id; Title = $rule.Title; Category = $rule.Category; Severity = $rule.Severity; Points = 0; Status = 'NotEvaluated'; Basis = ''; Cause = ('Erreur d''évaluation : {0}' -f $_.Exception.Message); Observed = ''; Origin = ''; Referentials = @(); Exception = $null; Remediation = $rule.Remediation })
        }
    }
    $all = $findings.ToArray()
    # Scores (ADSF) : S_cat = min(100, somme des points en écart) ; S_hôte = max des catégories
    $cats = [ordered]@{}
    foreach ($cat in @($all | ForEach-Object { $_.Category } | Select-Object -Unique)) {
        $sum = (@($all | Where-Object { $_.Category -eq $cat } | ForEach-Object { $_.Points }) | Measure-Object -Sum).Sum
        if ($null -eq $sum) { $sum = 0 }
        $cats[$cat] = [int][Math]::Min(100, $sum)
    }
    $score = 0
    if ($cats.Count -gt 0) { $score = (@($cats.Values) | Measure-Object -Maximum).Maximum }
    $count = @{}
    foreach ($st in 'Compliant', 'NonCompliant', 'Exception', 'NotEvaluated', 'NotApplicable') { $count[$st] = @($all | Where-Object { $_.Status -eq $st }).Count }
    $applicable = $all.Count - $count.NotApplicable
    $evaluated = $applicable - $count.NotEvaluated
    $coverage = 0; if ($applicable -gt 0) { $coverage = [Math]::Round(100 * $evaluated / $applicable, 1) }
    $compliance = $null; if (($count.Compliant + $count.NonCompliant) -gt 0) { $compliance = [Math]::Round(100 * $count.Compliant / ($count.Compliant + $count.NonCompliant), 1) }
    # Indice de conformité par référentiel, jamais fusionné
    $byRef = [ordered]@{}
    foreach ($src in 'ANSSI', 'Microsoft', 'CIS') {
        $c = 0; $nc = 0
        foreach ($f in $all) {
            if ($f.Status -notin 'Compliant', 'NonCompliant', 'Exception') { continue }
            $verdicts = @($f.Referentials | Where-Object { $_.Source -eq $src -and $_.Verdict -in 'Compliant', 'NonCompliant' })
            if ($verdicts.Count -eq 0) { continue }
            if (@($verdicts | Where-Object { $_.Verdict -eq 'NonCompliant' }).Count -gt 0) { $nc++ } else { $c++ }
        }
        $idx = $null; if (($c + $nc) -gt 0) { $idx = [Math]::Round(100 * $c / ($c + $nc), 1) }
        $byRef[$src] = [ordered]@{ Selected = ($Selected -contains $src); Compliant = $c; NonCompliant = $nc; Index = $idx }
    }
    # Matrice de score : par famille, le score de risque, les écarts et l'indice de chaque référentiel.
    $matrix = New-Object System.Collections.ArrayList
    foreach ($cat in $script:Catalog.CategoryOrder) {
        if (-not $cats.Contains($cat)) { continue }
        $inCat = @($all | Where-Object { $_.Category -eq $cat })
        $mref = [ordered]@{}
        foreach ($src in 'ANSSI', 'Microsoft', 'CIS') {
            $c = 0; $nc = 0
            foreach ($f in $inCat) {
                if ($f.Status -notin 'Compliant', 'NonCompliant', 'Exception') { continue }
                $verdicts = @($f.Referentials | Where-Object { $_.Source -eq $src -and $_.Verdict -in 'Compliant', 'NonCompliant' })
                if ($verdicts.Count -eq 0) { continue }
                if (@($verdicts | Where-Object { $_.Verdict -eq 'NonCompliant' }).Count -gt 0) { $nc++ } else { $c++ }
            }
            $idx = $null; if (($c + $nc) -gt 0) { $idx = [Math]::Round(100 * $c / ($c + $nc), 1) }
            $mref[$src] = [ordered]@{ Compliant = $c; NonCompliant = $nc; Index = $idx }
        }
        [void]$matrix.Add([ordered]@{ Category = $cat; Label = [string]$script:Catalog.Categories[$cat]; Risk = $cats[$cat]; NonCompliant = @($inCat | Where-Object { $_.Status -eq 'NonCompliant' }).Count; Referentials = $mref })
    }
    $f = $ctx.Facts
    return [ordered]@{
        Host            = [ordered]@{
            Name = $f['ComputerName']; Fqdn = $f['Fqdn']; Role = $ctx.Role; Tier = $ctx.Tier; TierOrigin = $ctx.TierOrigin
            Os = $f['Caption']; Build = ('{0}.{1}' -f $f['Build'], $f['UBR']); DisplayVersion = $f['DisplayVersion']; Domain = $f['Domain']
            Joined = $ctx.Joined; IsVirtual = $f['IsVirtual']; CollectedAt = $Snap.CollectedAt; CollectedAs = $f['CollectedAs']; Elevated = $ctx.IsAdmin
            CollectionErrors = $Snap.Errors
        }
        Counts          = $count
        Coverage        = [ordered]@{ Applicable = $applicable; Evaluated = $evaluated; Percent = $coverage }
        ComplianceIndex = $compliance
        ByReferential   = $byRef
        Scores          = [ordered]@{ Host = [int]$score; Categories = $cats }
        Matrix          = @($matrix)
        Findings        = $all
    }
}

#endregion

#region Rapports --------------------------------------------------------------------------------

function ConvertTo-HSFHtml { param([AllowNull()] $Text) if ($null -eq $Text) { return '' } return [System.Net.WebUtility]::HtmlEncode([string]$Text) }

function Export-HSFCsv {
    param($Results, [string] $Path, [string[]] $Selected)
    $rows = New-Object System.Collections.ArrayList
    foreach ($h in $Results.Hosts) {
        foreach ($f in $h.Findings) {
            $row = [ordered]@{
                Hote = $h.Host.Name; Role = $h.Host.Role; Tier = $h.Host.Tier; Regle = $f.RuleId; Intitule = $f.Title
                Categorie = $f.Category; Severite = $f.Severity; Statut = $f.Status; Base = $f.Basis; Cause = $f.Cause
                Observe = $f.Observed; Origine = $f.Origin
            }
            foreach ($src in 'ANSSI', 'Microsoft', 'CIS') {
                $refs = @($f.Referentials | Where-Object { $_.Source -eq $src -and $_.Verdict -ne 'NotApplicable' })
                $row[$src + '_Reference'] = (@($refs | ForEach-Object { '{0} {1}' -f $_.Doc, $_.Id }) -join ' | ')
                $row[$src + '_Attendu'] = (@($refs | ForEach-Object { $_.Expected }) -join ' | ')
                $row[$src + '_Verdict'] = (@($refs | ForEach-Object { $_.Verdict }) -join ' | ')
            }
            $hsf = ''; if ($f.Contains('HsfExpected')) { $hsf = $f['HsfExpected'] }
            $row['HSF_Attendu'] = $hsf
            $exc = ''; if ($null -ne $f.Exception) { $exc = '{0} jusqu''au {1} ({2})' -f $f.Exception.State, $f.Exception.Expires, $f.Exception.ApprovedBy }
            $row['Derogation'] = $exc
            $row['Remediation'] = $f.Remediation.Gpo
            [void]$rows.Add([pscustomobject]$row)
        }
    }
    $enc = 'UTF8'
    if ($PSVersionTable.PSVersion.Major -ge 6) { $enc = 'utf8BOM' }
    $rows | Export-Csv -LiteralPath $Path -Delimiter ';' -NoTypeInformation -Encoding $enc
}

function New-HSFRemediationPlan {
    <# Plan de remédiation : proposé, jamais appliqué. Une opération par constat en écart. #>
    param($Results)
    $ops = New-Object System.Collections.ArrayList
    $n = 0
    foreach ($h in $Results.Hosts) {
        foreach ($f in @($h.Findings | Where-Object { $_.Status -eq 'NonCompliant' } | Sort-Object { $script:SeverityOrder[$_.Severity] })) {
            $n++
            $expected = @($f.Referentials | Where-Object { $_.Selected -and $_.Verdict -eq 'NonCompliant' } | ForEach-Object { '{0} ({1} {2}) : {3}' -f $_.Source, $_.Doc, $_.Id, $_.Expected })
            if ($expected.Count -eq 0 -and $f.Contains('HsfExpected')) { $expected = @('HSF : ' + $f['HsfExpected']) }
            [void]$ops.Add([ordered]@{
                    OpId = ('OP-{0:d5}' -f $n); Host = $h.Host.Name; RuleId = $f.RuleId; Title = $f.Title; Severity = $f.Severity
                    Observed = $f.Observed; ExpectedBy = $expected; Gpo = $f.Remediation.Gpo; Risks = $f.Remediation.Risks
                    Status = 'Proposée (non appliquée)'
                })
        }
    }
    return [ordered]@{
        SchemaVersion = $script:HSFSchemaVersion; RunId = $Results.Run.RunId; Kind = 'HostHardeningRemediation'; Platform = 'Windows'
        Warning = 'Plan généré en lecture seule : aucune opération n''a été appliquée. Dans un domaine, appliquer par GPO, sur un pilote d''abord.'
        Operations = $ops.ToArray()
    }
}

function Export-HSFHtml {
    param($Results, [string] $Path, [string[]] $Selected)
    $sb = New-Object System.Text.StringBuilder
    $e = { param($t) ConvertTo-HSFHtml $t }
    $statusFr = @{ Compliant = 'Conforme'; NonCompliant = 'Non conforme'; Exception = 'Dérogation'; NotEvaluated = 'Non évalué'; NotApplicable = 'Non applicable' }
    [void]$sb.Append(@'
<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ataraxie - rapport d'audit</title>
<style>
:root{--bg:#eef1f3;--surface:#fff;--ink:#17222b;--muted:#55636e;--line:#c9d1d7;--focus:#2f5da8;--ok:#1f6b45;--ko:#a3261e;--exc:#7a5200;--ne:#55636e;--na:#6d7882;--t-essentiel:#e3c56b;--t-standard:#b9824a;--t-renforce:#7a4a8c;--t-eleve:#2f5da8;--t-maximal:#22384f;--r-low:#1f6b45;--r-mid:#9a6200;--r-high:#a3261e;--font:"Segoe UI Variable Text","Segoe UI","SF Pro Text",-apple-system,Cantarell,"Noto Sans",Ubuntu,sans-serif;--font-display:"Segoe UI Variable Display","Segoe UI","SF Pro Display",-apple-system,Cantarell,"Noto Sans",sans-serif}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 var(--font);color:var(--ink);background:var(--bg)}a{color:var(--focus)}:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.temper{display:grid;grid-template-columns:repeat(5,1fr);height:8px}.temper span:nth-child(1){background:var(--t-essentiel)}.temper span:nth-child(2){background:var(--t-standard)}.temper span:nth-child(3){background:var(--t-renforce)}.temper span:nth-child(4){background:var(--t-eleve)}.temper span:nth-child(5){background:var(--t-maximal)}
header{background:var(--ink);color:#fff;padding:22px 32px 24px}header .product{margin:0 0 2px;color:#c3ccd3;font-weight:600}header h1{margin:0 0 6px;font:650 1.75rem/1.2 var(--font-display)}header .ctx{margin:0;color:#dfe6eb;max-width:80ch}
main{max-width:1280px;margin:0 auto;padding:8px 32px 48px}section{border-top:2px solid var(--ink);padding:18px 0 22px;margin-top:24px}
h2{font:650 1.25rem/1.3 var(--font-display);margin:0 0 12px}h3{font:650 1.0625rem/1.3 var(--font-display);margin:18px 0 8px}
.brief-grid{display:grid;grid-template-columns:2fr 1fr 1fr 1fr;background:var(--surface);border:1px solid var(--line)}.brief-grid>div{padding:16px 18px;border-left:1px solid var(--line)}.brief-grid>div:first-child{border-left:0}
.k{margin:0;color:var(--muted);font-size:.875rem}.v{margin:4px 0 0;font-size:1.0625rem}.v b{font:650 1.75rem/1.1 var(--font-display)}.note{margin:6px 0 0;color:var(--muted);font-size:.8125rem}
.gauge{height:10px;background:#dde3e7;margin-top:10px}.gauge span{display:block;height:100%;background:var(--rc)}.risk.low{--rc:var(--r-low)}.risk.mid{--rc:var(--r-mid)}.risk.high{--rc:var(--r-high)}.risk .v span{color:var(--rc);font-weight:650}
.chip{display:inline-block;width:14px;height:14px;background:var(--c,#c9d1d7);border:1px solid rgba(0,0,0,.25);vertical-align:-1px;margin-right:8px}
table{border-collapse:collapse;width:100%;background:var(--surface)}th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}th{background:#dde3e7;font-weight:650}
.kv td:first-child{color:var(--muted);width:260px}.num{text-align:right;font-variant-numeric:tabular-nums}
.st{font-weight:650;white-space:nowrap}.Compliant{color:var(--ok)}.NonCompliant{color:var(--ko)}.Exception{color:var(--exc)}.NotEvaluated{color:var(--ne)}.NotApplicable{color:var(--na)}
.mx td.idx-hi{background:#e3efe7}.mx td.idx-mid{background:#f7ecd2}.mx td.idx-lo{background:#f4dcd9}.mbar{display:inline-block;width:90px;height:8px;background:#dde3e7;vertical-align:1px;margin-right:6px}.mbar span{display:block;height:100%;background:var(--rc)}.mx .risk b{color:var(--rc)}
.ref{font-size:.8125rem;color:var(--muted)}.ref b{color:var(--ink)}.pill{display:inline-block;padding:1px 8px;border:1px solid var(--line);background:var(--surface);font-size:.8125rem;font-weight:500;vertical-align:3px}
section.warn{background:#fbf1dc;border-top-color:var(--r-mid);padding:16px 18px}details{margin:10px 0}details summary{cursor:pointer;font-weight:650;padding:6px 0}small{color:var(--muted)}
@media (max-width:820px){header{padding:18px 16px}main{padding:4px 16px 40px}.brief-grid{grid-template-columns:1fr 1fr}.brief-grid>div:first-child{grid-column:1/-1}.brief-grid>div{border-left:0;border-top:1px solid var(--line)}.brief-grid>div:first-child{border-top:0}.kv td:first-child{width:auto}table{display:block;overflow-x:auto}}
@media print{body{background:#fff}header{color:#000;background:#fff;border-bottom:2px solid #000}header .product,header .ctx{color:#333}}
</style></head><body>
'@)
    $run = $Results.Run; $mis = $Results.Mission
    $selText = 'Toutes les règles du catalogue ({0})' -f $Results.Tool.Rules
    if ($run.Selection -and $run.Selection.Partial) { $selText = 'Sélection partielle : {0} règles sur {1} ({2})' -f $run.Selection.SelectedRules, $run.Selection.CatalogRules, $run.Selection.Description }
    # En-tête et bandeau « En bref »
    $profileFr = @{ Standard = 'Standard'; Privileged = 'Privilégié' }[[string]$run.ExecutionProfile]
    if ($mis.MissionReference -eq 'SansMission') { $ctx = 'Audit libre, sans fiche de mission.' } else { $ctx = '{0}, mission {1}.' -f $mis.Client, $mis.MissionReference }
    $ctx += ' Réalisé le {0}, profil {1}.' -f $run.Started, $profileFr
    [void]$sb.AppendFormat('<div class="temper" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span></div><header><p class="product">Ataraxie</p><h1>Rapport d''audit Windows</h1><p class="ctx">{0}</p></header><main>', (& $e $ctx))
    $worst = [int]$Results.Summary.MaxScore
    if ($worst -eq 0) { $band = 'low'; $bandFr = 'aucun écart' } elseif ($worst -lt 15) { $band = 'low'; $bandFr = 'risque faible' } elseif ($worst -lt 40) { $band = 'mid'; $bandFr = 'risque modéré' } else { $band = 'high'; $bandFr = 'risque élevé' }
    $lvlKey = ([string]$mis.Level).ToLower()
    $lvlName = @{ essentiel = 'Essentiel'; standard = 'Standard'; renforce = 'Renforcé'; eleve = 'Élevé'; maximal = 'Maximal' }[$lvlKey]
    if (-not $lvlName) {
        if ($mis.MissionReference -eq 'SansMission') { $lvlKey = 'standard'; $lvlName = 'Standard (par défaut)' } else { $lvlKey = ''; $lvlName = 'Fixé par la fiche de mission' }
    }
    $chip = ''; if ($lvlKey) { $chip = ' style="--c:var(--t-{0})"' -f $lvlKey }
    [void]$sb.AppendFormat('<section aria-labelledby="brief-h"><h2 id="brief-h">En bref</h2><div class="brief-grid"><div class="risk {0}"><p class="k">Score de risque le plus élevé</p><p class="v"><b>{1}</b> sur 100, <span>{2}</span></p><div class="gauge" role="img" aria-label="{1} sur 100"><span style="width:{1}%"></span></div><p class="note">Plus le score est haut, plus il y a à faire. Il reflète la famille de contrôles la plus exposée.</p></div>', $band, $worst, $bandFr)
    [void]$sb.AppendFormat('<div><p class="k">Niveau d''audit</p><p class="v"><span class="chip"{0}></span>{1}</p><p class="note">Tout est vérifié ; chaque constat indique ce qu''exige chaque référentiel.</p></div>', $chip, (& $e $lvlName))
    [void]$sb.AppendFormat('<div><p class="k">Machines évaluées</p><p class="v"><b>{0}</b></p><p class="note">{1} non collectée(s)</p></div>', $Results.Summary.Hosts, $Results.Summary.Failed)
    [void]$sb.AppendFormat('<div><p class="k">Couverture moyenne</p><p class="v"><b>{0} %</b></p><p class="note">Part des contrôles applicables qui ont pu être évalués.</p></div></div></section>', $Results.Summary.AverageCoverage)
    # Détails de l'exécution
    [void]$sb.Append('<section><h2>Détails de l''exécution</h2><table class="kv">')
    $rows = @(
        @('Référentiels retenus pour le statut', ($Selected -join ', ')), @('Niveau ANSSI visé / niveaux CIS', ('{0} / {1}' -f $mis.AnssiLevel, (@($mis.CisLevels) -join ', '))),
        @('Contrôles évalués', $selText),
        @('Catalogue', ('{0} règles, version {1}, SHA-256 {2}' -f $Results.Tool.Rules, $Results.Tool.CatalogVersion, $Results.Tool.CatalogSha256)),
        @('Exécution', ('{0} sur {1}, RunId {2}' -f $run.Operator, $run.Machine, $run.RunId))
    )
    foreach ($r in $rows) { [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td></tr>', (& $e $r[0]), (& $e $r[1])) }
    [void]$sb.Append('</table><h3>Indice de conformité par référentiel</h3><p><small>Chaque référentiel est évalué séparément, avec ses propres valeurs attendues. Les indices ne sont jamais fusionnés ; ils portent sur les règles rattachées à ce référentiel et ne valent pas certification.</small></p><table><tr><th>Hôte</th><th>Rôle</th><th>Tier</th><th class="num">Score</th><th class="num">Couverture</th>')
    foreach ($src in 'ANSSI', 'Microsoft', 'CIS') { [void]$sb.AppendFormat('<th class="num">{0}</th>', $src) }
    [void]$sb.Append('<th class="num">Écarts</th><th class="num">Non évalués</th></tr>')
    foreach ($h in $Results.Hosts) {
        [void]$sb.AppendFormat('<tr><td><a href="#h-{0}">{0}</a></td><td>{1}</td><td>{2}</td><td class="num">{3}</td><td class="num">{4} %</td>', (& $e $h.Host.Name), $h.Host.Role, $h.Host.Tier, $h.Scores.Host, $h.Coverage.Percent)
        foreach ($src in 'ANSSI', 'Microsoft', 'CIS') {
            $br = $h.ByReferential[$src]
            $txt = '—'; if ($null -ne $br.Index) { $txt = '{0} % <small>({1}/{2})</small>' -f $br.Index, $br.Compliant, ($br.Compliant + $br.NonCompliant) }
            if (-not $br.Selected) { $txt += ' <small>(non retenu)</small>' }
            [void]$sb.AppendFormat('<td class="num">{0}</td>', $txt)
        }
        [void]$sb.AppendFormat('<td class="num">{0}</td><td class="num">{1}</td></tr>', $h.Counts.NonCompliant, $h.Counts.NotEvaluated)
    }
    [void]$sb.Append('</table>')
    if (@($Results.Failures).Count -gt 0) {
        [void]$sb.Append('<h3>Hôtes non collectés</h3><table><tr><th>Hôte</th><th>Cause</th></tr>')
        foreach ($fl in $Results.Failures) { [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td></tr>', (& $e $fl.Host), (& $e $fl.Error)) }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append('</section>')
    if ($Results.Warnings.Count -gt 0) {
        [void]$sb.Append('<section class="warn"><h2>Avertissements</h2><ul>')
        foreach ($w in $Results.Warnings) { [void]$sb.AppendFormat('<li>{0}</li>', (& $e $w)) }
        [void]$sb.Append('</ul></section>')
    }
    # Détail par hôte
    foreach ($h in $Results.Hosts) {
        [void]$sb.AppendFormat('<section id="h-{0}"><h2>{0} <span class="pill">{1}</span> <span class="pill">Tier {2}</span> <span class="pill">score {3}</span></h2>', (& $e $h.Host.Name), $h.Host.Role, $h.Host.Tier, $h.Scores.Host)
        [void]$sb.AppendFormat('<p><small>{0} · build {1} · domaine {2} · collecté le {3} par {4} (élevé : {5}) · tier : {6}</small></p>', (& $e $h.Host.Os), (& $e $h.Host.Build), (& $e $h.Host.Domain), (& $e $h.Host.CollectedAt), (& $e $h.Host.CollectedAs), $h.Host.Elevated, (& $e $h.Host.TierOrigin))
        [void]$sb.Append('<h3>Matrice de score</h3><p><small>Une ligne par famille. Le risque va de 0 (rien à faire) à 100 ; chaque référentiel donne sa part de règles conformes dans la famille, sans jamais être mélangé aux autres.</small></p><table class="mx"><tr><th>Famille</th><th>Risque (sur 100)</th><th class="num">Écarts</th><th class="num">ANSSI</th><th class="num">Microsoft</th><th class="num">CIS</th></tr>')
        foreach ($m in @($h.Matrix)) {
            $band = 'high'; if ($m.Risk -lt 15) { $band = 'low' } elseif ($m.Risk -lt 40) { $band = 'mid' }
            [void]$sb.AppendFormat('<tr><td>{0}</td><td class="risk {1}"><span class="mbar"><span style="width:{2}%"></span></span> <b>{2}</b></td><td class="num">{3}</td>', (& $e $m.Label), $band, $m.Risk, $m.NonCompliant)
            foreach ($src in 'ANSSI', 'Microsoft', 'CIS') {
                $r = $m.Referentials.$src
                if ($null -eq $r.Index) { [void]$sb.Append('<td class="num"><small>—</small></td>'); continue }
                $cls = 'lo'; if ($r.Index -ge 80) { $cls = 'hi' } elseif ($r.Index -ge 50) { $cls = 'mid' }
                [void]$sb.AppendFormat('<td class="num idx-{0}">{1} % <small>({2}/{3})</small></td>', $cls, $r.Index, $r.Compliant, ($r.Compliant + $r.NonCompliant))
            }
            [void]$sb.Append('</tr>')
        }
        [void]$sb.Append('</table>')
        # Une section par famille, ouverte si elle a des écarts ou des non-évalués ; les écarts d'abord.
        $rank = @{ NonCompliant = 1; Exception = 1; NotEvaluated = 2; Compliant = 3; NotApplicable = 4 }
        foreach ($catCode in $script:Catalog.CategoryOrder) {
            $list = @($h.Findings | Where-Object { $_.Category -eq $catCode } | Sort-Object { $rank[[string]$_.Status] }, { $script:SeverityOrder[$_.Severity] }, RuleId)
            if ($list.Count -eq 0) { continue }
            $n1 = @($list | Where-Object { $rank[[string]$_.Status] -eq 1 }).Count; $n2 = @($list | Where-Object { $_.Status -eq 'NotEvaluated' }).Count
            $n3 = @($list | Where-Object { $_.Status -eq 'Compliant' }).Count; $n4 = @($list | Where-Object { $_.Status -eq 'NotApplicable' }).Count
            $open = ''; if (($n1 + $n2) -gt 0) { $open = ' open' }
            $sum = '{0} écart(s) ou dérogation(s), {1} non évalué(s), {2} conforme(s)' -f $n1, $n2, $n3; if ($n4 -gt 0) { $sum += ', {0} non applicable(s)' -f $n4 }
            [void]$sb.AppendFormat('<details{0}><summary>{1} <small>({2} : {3})</small></summary><table><tr><th>Règle</th><th>Sévérité</th><th>Statut</th><th>Observé</th><th>Référentiels</th><th>Remédiation proposée</th></tr>', $open, (& $e $script:Catalog.Categories[$catCode]), $catCode, $sum)
            foreach ($f in $list) {
                $refHtml = New-Object System.Text.StringBuilder
                foreach ($r in $f.Referentials) {
                    if ($r.Verdict -eq 'NotApplicable') { continue }
                    $sel = ''; if (-not $r.Selected) { $sel = ' <small>(non retenu)</small>' }
                    [void]$refHtml.AppendFormat('<div class="ref"><b>{0}</b> {1} {2} · attendu {3} · <span class="{4}">{5}</span>{6}{7}</div>', $r.Source, (& $e $r.Doc), (& $e $r.Id), (& $e $r.Expected), $r.Verdict, $statusFr[$r.Verdict], (& $e (' · ' + $r.Precision)), $sel)
                }
                if ($f.Contains('HsfExpected')) { [void]$refHtml.AppendFormat('<div class="ref"><b>Ataraxie</b> cible propre · attendu {0}</div>', (& $e $f['HsfExpected'])) }
                $obs = & $e $f.Observed
                if ($f.Origin) { $obs += ' <small>(' + (& $e $f.Origin) + ')</small>' }
                if ($f.Cause) { $obs += '<br><small>' + (& $e $f.Cause) + '</small>' }
                if ($null -ne $f.Exception) { $obs += ('<br><small>Dérogation {0} jusqu''au {1}, approuvée par {2}</small>' -f (& $e $f.Exception.State), (& $e $f.Exception.Expires), (& $e $f.Exception.ApprovedBy)) }
                $rem = ''
                if ($f.Status -eq 'NonCompliant') { $rem = (& $e $f.Remediation.Gpo) + '<br><small>Risque : ' + (& $e $f.Remediation.Risks) + '</small>' }
                [void]$sb.AppendFormat('<tr><td><b>{0}</b><br>{1}</td><td>{2}</td><td class="st {3}">{4}</td><td>{5}</td><td>{6}</td><td>{7}</td></tr>', $f.RuleId, (& $e $f.Title), $f.Severity, $f.Status, $statusFr[$f.Status], $obs, $refHtml.ToString(), $rem)
            }
            [void]$sb.Append('</table></details>')
        }
        [void]$sb.Append('</section>')
    }
    # Méthode
    [void]$sb.Append('<section><h2>Méthode et sources</h2><ul>')
    [void]$sb.Append('<li>Statut d''une règle : non conforme si un des référentiels retenus applicable à l''hôte est en écart ; sinon, à défaut de référentiel, comparaison à la cible propre d''Ataraxie (bonne pratique, jamais présentée comme officielle).</li>')
    [void]$sb.Append('<li>Précision d''une référence : <i>Exacte</i> si le document nomme le paramètre et la valeur ; <i>Thematique</i> si le document traite le sujet et que la valeur est un choix d''Ataraxie.</li>')
    [void]$sb.Append('<li>Score de risque : par catégorie, somme des points des écarts (Critical 40, High 15, Medium 5, Low 1), plafonnée à 100 ; score de l''hôte = catégorie la plus exposée.</li>')
    [void]$sb.Append('<li>CIS : seuls le numéro, le niveau et l''intitulé court du paramètre sont repris ; le texte des benchmarks reste soumis à la licence CIS.</li></ul><table><tr><th>Document</th><th>Version</th><th>Source</th></tr>')
    foreach ($k in ($script:Catalog.Documents.Keys | Sort-Object)) {
        $d = $script:Catalog.Documents[$k]
        [void]$sb.AppendFormat('<tr><td>{0}<br><small>{1}</small></td><td>{2}</td><td><a href="{3}">{4}</a></td></tr>', (& $e $k), (& $e $d.Title), (& $e $d.Version), (& $e $d.Url), $d.Source)
    }
    [void]$sb.Append('</table></section></main></body></html>')
    $enc = New-Object System.Text.UTF8Encoding ($true)
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), $enc)
}

#endregion

#region Assistant interactif -----------------------------------------------------------------
# Listes à choix et à cocher dans la console. L'assistant ne fait que renseigner les paramètres :
# les contrôles avant opération s'appliquent ensuite exactement comme pour une ligne de commande.

function New-HSFUiItem {
    param([string] $Tag, [string] $Label, [bool] $On = $false)
    return [pscustomobject]@{ Tag = $Tag; Label = $Label; On = $On }
}

function Write-HSFUiTitle {
    param([string] $Title, [string] $Text)
    Write-Host ''
    Write-Host ('== {0} ==' -f $Title) -ForegroundColor Cyan
    if ($Text) { Write-Host $Text }
}

function Read-HSFUiChoice {
    <# Liste à choix unique : renvoie l'étiquette choisie, $null en cas d'abandon. #>
    param([string] $Title, [string] $Prompt, [string] $Default, [object[]] $Items)
    while ($true) {
        Write-HSFUiTitle -Title $Title -Text $Prompt
        $def = 0
        for ($i = 0; $i -lt $Items.Count; $i++) {
            if ($Items[$i].Tag -eq $Default) { $def = $i + 1 }
            Write-Host ('  {0,2}) {1}' -f ($i + 1), $Items[$i].Label)
        }
        $hint = 'Choix'
        if ($def -gt 0) { $hint += " [$def]" }
        $ans = ([string](Read-Host -Prompt ($hint + ' (q = abandonner)'))).Trim()
        if ($ans -eq 'q') { return $null }
        if ($ans -eq '' -and $def -gt 0) { return $Items[$def - 1].Tag }
        $n = 0
        if ([int]::TryParse($ans, [ref]$n) -and $n -ge 1 -and $n -le $Items.Count) { return $Items[$n - 1].Tag }
        Write-Host 'Réponse invalide.' -ForegroundColor Yellow
    }
}

function Read-HSFUiChecklist {
    <# Liste à cocher : renvoie les étiquettes cochées (tableau, éventuellement vide), $null en cas d'abandon. #>
    param([string] $Title, [string] $Prompt, [object[]] $Items)
    $state = New-Object 'bool[]' $Items.Count
    for ($i = 0; $i -lt $Items.Count; $i++) { $state[$i] = [bool]$Items[$i].On }
    while ($true) {
        Write-HSFUiTitle -Title $Title -Text $Prompt
        for ($i = 0; $i -lt $Items.Count; $i++) {
            $mark = ' '
            if ($state[$i]) { $mark = 'x' }
            Write-Host ('  [{0}] {1,2}) {2,-9} {3}' -f $mark, ($i + 1), $Items[$i].Tag, $Items[$i].Label)
        }
        $ans = ([string](Read-Host -Prompt 'Numéros à cocher ou décocher (ex. 1,3-5), t = tout, a = aucun, Entrée = valider, q = abandonner')).Trim()
        if ($ans -eq 'q') { return $null }
        if ($ans -eq '') {
            $sel = New-Object System.Collections.Generic.List[string]
            for ($i = 0; $i -lt $Items.Count; $i++) { if ($state[$i]) { $sel.Add([string]$Items[$i].Tag) } }
            return , $sel.ToArray()
        }
        if ($ans -eq 't') { for ($i = 0; $i -lt $state.Count; $i++) { $state[$i] = $true }; continue }
        if ($ans -eq 'a') { for ($i = 0; $i -lt $state.Count; $i++) { $state[$i] = $false }; continue }
        $bad = $false
        foreach ($tok in ($ans -split '[,;\s]+')) {
            if (-not $tok) { continue }
            $a = 0; $b = 0
            if ($tok -match '^(\d+)-(\d+)$') { $a = [int]$Matches[1]; $b = [int]$Matches[2] }
            elseif ([int]::TryParse($tok, [ref]$a)) { $b = $a }
            else { $bad = $true; continue }
            for ($k = $a; $k -le $b; $k++) {
                if ($k -ge 1 -and $k -le $Items.Count) { $state[$k - 1] = -not $state[$k - 1] } else { $bad = $true }
            }
        }
        if ($bad) { Write-Host 'Certains numéros ont été ignorés (hors liste ou invalides).' -ForegroundColor Yellow }
    }
}

function Read-HSFUiText {
    <# Saisie libre : Entrée = valeur proposée, « - » = vide ; $null en cas d'abandon. #>
    param([string] $Title, [string] $Prompt, [string] $Default)
    Write-HSFUiTitle -Title $Title -Text $Prompt
    $p = '(Entrée = valeur proposée, - = vide, q = abandonner)'
    if ($Default) { $p = "[$Default] $p" }
    $v = [string](Read-Host -Prompt $p)
    if ($v -eq 'q') { return $null }
    if ($v -eq '') { $v = [string]$Default }
    if ($v -eq '-') { $v = '' }
    return $v.Trim()
}

function Read-HSFUiYesNo {
    <# Question fermée : $true pour oui, $false pour non, $null en cas d'abandon. #>
    param([string] $Title, [string] $Prompt, [bool] $Default)
    Write-HSFUiTitle -Title $Title -Text $Prompt
    $hint = '(o/N)'
    if ($Default) { $hint = '(O/n)' }
    while ($true) {
        $v = ([string](Read-Host -Prompt "$hint (q = abandonner)")).Trim().ToLowerInvariant()
        if ($v -eq '') { return $Default }
        if ($v -in 'o', 'oui', 'y', 'yes') { return $true }
        if ($v -in 'n', 'non', 'no') { return $false }
        if ($v -eq 'q') { return $null }
        Write-Host 'Répondre o ou n.' -ForegroundColor Yellow
    }
}

function Select-HSFUiRulesToExclude {
    <# Fenêtre de sélection (Out-GridView, ou Out-ConsoleGridView sous PowerShell 7) : identifiants à exclure ; $null si indisponible. #>
    param([object[]] $Rows)
    $title = 'Ataraxie - règles à EXCLURE (Ctrl+clic pour plusieurs ; aucune sélection = toutes conservées)'
    try {
        if (Get-Command -Name Out-GridView -ErrorAction SilentlyContinue) { $picked = @($Rows | Out-GridView -Title $title -PassThru) }
        elseif (Get-Command -Name Out-ConsoleGridView -ErrorAction SilentlyContinue) { $picked = @($Rows | Out-ConsoleGridView -Title $title -OutputMode Multiple) }
        else { return $null }
    } catch { return $null }
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($p in $picked) { if ($null -ne $p) { $ids.Add([string]$p.Id) } }
    return , $ids.ToArray()
}

function Format-HSFArg {
    <# Valeur de paramètre lisible et sûre à recopier : mot nu ou chaîne entre apostrophes. #>
    param($Value)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($v in @($Value)) {
        if ($null -eq $v) { continue }
        $s = [string]$v
        if ($s -match '^[\w\.\-:\\/]+$') { $out.Add($s) } else { $out.Add("'" + ($s -replace "'", "''") + "'") }
    }
    return ($out -join ',')
}

function Invoke-HSFWizard {
    <# Pose les questions et renvoie une table des paramètres choisis, ou $null si l'opérateur abandonne. #>
    param($Catalog, [hashtable] $Current)
    $t = 'Ataraxie {0} - audit Windows' -f $script:HSFVersion
    $r = @{} + $Current
    $r['SaveOnly'] = $false
    if (-not $r['AcknowledgeVia']) { $r['AcknowledgeVia'] = 'Paramètre' }

    $action = Read-HSFUiChoice -Title $t -Prompt 'Que voulez-vous faire ?' -Default 'local' -Items @(
        (New-HSFUiItem 'local' 'Auditer cette machine (locale)'),
        (New-HSFUiItem 'winrm' 'Auditer des hôtes distants par WinRM (profil Privilégié)'),
        (New-HSFUiItem 'offline' 'Réévaluer des instantanés déjà collectés (hors ligne)'),
        (New-HSFUiItem 'collect' 'Collecter seulement, sans évaluer'))
    if ($null -eq $action) { return $null }
    $r['CollectOnly'] = $false
    if ($action -eq 'collect') {
        $r['CollectOnly'] = $true
        $action = Read-HSFUiChoice -Title $t -Prompt 'Collecte sur :' -Default 'local' -Items @(
            (New-HSFUiItem 'local' 'Cette machine'),
            (New-HSFUiItem 'winrm' 'Des hôtes distants par WinRM'))
        if ($null -eq $action) { return $null }
    }
    $r['Action'] = $action

    # Profil
    if ($action -eq 'winrm') { $r['ExecutionProfile'] = 'Privileged' }
    elseif ($action -eq 'local') {
        $v = Read-HSFUiChoice -Title $t -Prompt 'Profil d''exécution' -Default $r['ExecutionProfile'] -Items @(
            (New-HSFUiItem 'Standard' 'Standard : sans droits d''administration ; les contrôles qui en exigent seront « Non évalué »'),
            (New-HSFUiItem 'Privileged' 'Privilégié : session administrateur, fiche de mission et autorisation écrite obligatoires'))
        if ($null -eq $v) { return $null }
        $r['ExecutionProfile'] = $v
    }

    # Fiche de mission
    $mission = $null
    while ($true) {
        $need = ($r['ExecutionProfile'] -eq 'Privileged')
        $p = 'Fiche de mission (.psd1) : facultative'
        if ($need) { $p = 'Fiche de mission (.psd1) : obligatoire en profil Privilégié' }
        $v = Read-HSFUiText -Title $t -Prompt $p -Default $r['MissionPath']
        if ($null -eq $v) { return $null }
        if ($v -eq '') {
            if ($need) { Write-Host 'Le profil Privilégié exige une fiche de mission.' -ForegroundColor Yellow; continue }
            $r['MissionPath'] = ''
            $mission = Import-HSFMission -Path ''
            break
        }
        try { $mission = Import-HSFMission -Path $v; $r['MissionPath'] = $v; break }
        catch { Write-Host ('Fiche de mission refusée : {0}' -f $_.Exception.Message) -ForegroundColor Yellow }
    }

    # Cibles
    $r['ComputerName'] = @(); $r['ComputerListPath'] = ''
    if ($action -ne 'offline') { $r['FromSnapshot'] = '' }
    if ($action -eq 'winrm') {
        while ($true) {
            $p = "Hôtes à auditer : noms séparés par des virgules, ou chemin d'un fichier (un hôte par ligne).`nPérimètre de la mission : {0}" -f (@($mission.Scope['Hosts']) -join ', ')
            $v = Read-HSFUiText -Title $t -Prompt $p -Default (@($Current['ComputerName']) -join ',')
            if ($null -eq $v) { return $null }
            if ($v -eq '') { Write-Host 'Indiquer au moins un hôte.' -ForegroundColor Yellow; continue }
            if (Test-Path -LiteralPath $v -PathType Leaf) { $r['ComputerListPath'] = $v }
            else { $r['ComputerName'] = @($v -split '[,;\s]+' | Where-Object { $_ }) }
            break
        }
        $v = Read-HSFUiYesNo -Title $t -Prompt 'Utiliser pour WinRM un autre compte que celui de la session ?' -Default $false
        if ($null -eq $v) { return $null }
        if ($v) { $r['Credential'] = Get-Credential -Message 'Compte d''audit (administrateur local des cibles)' }
    }
    elseif ($action -eq 'offline') {
        while ($true) {
            $v = Read-HSFUiText -Title $t -Prompt 'Dossier des instantanés (dossier « snapshot » d''une exécution précédente)' -Default $r['FromSnapshot']
            if ($null -eq $v) { return $null }
            if ($v -and (Test-Path -LiteralPath (Join-Path -Path $v -ChildPath 'manifest.json') -PathType Leaf)) { $r['FromSnapshot'] = $v; break }
            Write-Host "Aucun manifeste d'instantané (manifest.json) dans : $v" -ForegroundColor Yellow
        }
    }

    # Poste d'exécution hors des postes approuvés : acquittement explicite, journalisé.
    $r['Acknowledge'] = [bool]$r['Acknowledge']
    if ($r['ExecutionProfile'] -eq 'Privileged' -and $action -ne 'offline' -and -not $r['Acknowledge']) {
        $me = $env:COMPUTERNAME
        if (@($mission.Execution['TrustedHosts']) -notcontains $me -and [string]$mission.Execution['PawEnforcement'] -ne 'Block') {
            $p = "{0} ne figure pas parmi les postes d'administration approuvés de la mission (Execution.TrustedHosts).`nContinuer suppose l'accord écrit du client. L'acquittement sera journalisé ; réinitialiser le mot de passe du compte utilisé en fin de mission.`n`nAcquitter et continuer ?" -f $me
            $v = Read-HSFUiYesNo -Title $t -Prompt $p -Default $false
            if (-not $v) { return $null }
            $r['Acknowledge'] = $true
            $r['AcknowledgeVia'] = 'Assistant'
        }
    }

    if (-not $r['CollectOnly']) {
        # Référentiels
        $cur = ConvertTo-HSFList -Value $r['Referentials']
        if ($cur.Count -eq 0) { $cur = ConvertTo-HSFList -Value $mission.Referentials }
        while ($true) {
            $p = "Référentiels retenus pour le statut des règles.`nLes verdicts des référentiels non retenus restent visibles dans les résultats."
            $v = Read-HSFUiChecklist -Title $t -Prompt $p -Items @(
                (New-HSFUiItem 'ANSSI' ('ANSSI (niveau visé par la mission : {0})' -f $mission.AnssiLevel) ($cur -contains 'ANSSI')),
                (New-HSFUiItem 'Microsoft' 'Microsoft Security Baseline (Windows Server 2025, Windows 11 25H2)' ($cur -contains 'MICROSOFT')),
                (New-HSFUiItem 'CIS' ('CIS Benchmarks (niveaux {0})' -f (@($mission.CisLevels) -join ', ')) ($cur -contains 'CIS')))
            if ($null -eq $v) { return $null }
            if ($v.Count -gt 0) { $r['Referentials'] = $v; break }
            Write-Host 'Cocher au moins un référentiel.' -ForegroundColor Yellow
        }

        # Catégories
        $curCats = ConvertTo-HSFList -Value $r['Categories']
        $curRules = ConvertTo-HSFList -Value $r['Rules']
        $order = @($Catalog['CategoryOrder'])
        while ($true) {
            $items = New-Object System.Collections.Generic.List[object]
            foreach ($c in $order) {
                $n = @($Catalog.Rules | Where-Object { $_.Category -eq $c }).Count
                $on = (($curCats.Count -eq 0 -and $curRules.Count -eq 0) -or ($curCats -contains $c))
                $items.Add((New-HSFUiItem $c ('{0} ({1})' -f $Catalog['Categories'][$c], $n) $on))
            }
            $v = Read-HSFUiChecklist -Title $t -Prompt 'Catégories de contrôles à évaluer (nombre de règles entre parenthèses)' -Items $items.ToArray()
            if ($null -eq $v) { return $null }
            if ($v.Count -gt 0) { break }
            Write-Host 'Cocher au moins une catégorie.' -ForegroundColor Yellow
        }
        # Toutes cochées : pas de filtre, la commande équivalente reste simple.
        if ($v.Count -eq $order.Count) { $r['Categories'] = @() } else { $r['Categories'] = $v }

        # Sévérité minimale
        $v = Read-HSFUiChoice -Title $t -Prompt 'Sévérité minimale des règles à évaluer' -Default (ConvertTo-HSFSeverity -Value $r['MinimumSeverity']) -Items @(
            (New-HSFUiItem 'Info' 'Toutes les règles'),
            (New-HSFUiItem 'Low' 'Low et au-dessus'),
            (New-HSFUiItem 'Medium' 'Medium et au-dessus'),
            (New-HSFUiItem 'High' 'High et Critical'),
            (New-HSFUiItem 'Critical' 'Critical seulement'))
        if ($null -eq $v) { return $null }
        $r['MinimumSeverity'] = $v

        # Ajustement règle par règle
        $tuneItems = @(
            (New-HSFUiItem 'none' 'Non : garder toutes les règles retenues'),
            (New-HSFUiItem 'console' 'Oui : liste à cocher dans la console'))
        if (Get-Command -Name Out-GridView, Out-ConsoleGridView -ErrorAction SilentlyContinue) {
            $tuneItems += (New-HSFUiItem 'grid' 'Oui : fenêtre de sélection, en y choisissant les règles à exclure')
        }
        $tune = Read-HSFUiChoice -Title $t -Prompt 'Ajuster la liste règle par règle ?' -Default 'none' -Items $tuneItems
        if ($null -eq $tune) { return $null }
        if ($tune -ne 'none') {
            $sel = Resolve-HSFSelection -Catalog $Catalog -Categories $r['Categories'] -Rules $r['Rules'] -Exclude $r['Exclude'] -MinimumSeverity $r['MinimumSeverity'] -Origin ''
            $byId = @{}
            foreach ($ru in $Catalog.Rules) { $byId[[string]$ru.Id] = $ru }
            $rows = New-Object System.Collections.Generic.List[object]
            foreach ($id in $sel.Ids) { $rows.Add([pscustomobject]@{ Id = $id; Categorie = $byId[$id].Category; Severite = $byId[$id].Severity; Intitule = $byId[$id].Title }) }
            $drop = $null
            if ($tune -eq 'grid') {
                $drop = Select-HSFUiRulesToExclude -Rows $rows.ToArray()
                if ($null -eq $drop) { Write-Host 'Fenêtre de sélection indisponible : liste dans la console.' -ForegroundColor Yellow }
                elseif ($drop.Count -ge $rows.Count) { Write-Host 'Toutes les règles ont été exclues : exclusions ignorées.' -ForegroundColor Yellow; $drop = @() }
            }
            if ($null -eq $drop) {
                while ($true) {
                    $items = New-Object System.Collections.Generic.List[object]
                    foreach ($row in $rows) { $items.Add((New-HSFUiItem ($row.Id -replace '^HSF-W-', '') ('[{0}] {1}' -f $row.Severite, $row.Intitule) $true)) }
                    $keep = Read-HSFUiChecklist -Title $t -Prompt 'Règles retenues : décocher celles à ne pas évaluer' -Items $items.ToArray()
                    if ($null -eq $keep) { return $null }
                    if ($keep.Count -gt 0) { break }
                    Write-Host 'Garder au moins une règle.' -ForegroundColor Yellow
                }
                $dropList = New-Object System.Collections.Generic.List[string]
                foreach ($row in $rows) { if ($keep -notcontains ($row.Id -replace '^HSF-W-', '')) { $dropList.Add([string]$row.Id) } }
                $drop = $dropList.ToArray()
            }
            $r['Exclude'] = @(@($r['Exclude']) + @($drop) | Where-Object { $_ })
        }

        # Dérogations
        while ($true) {
            $p = 'Fichier de dérogations (.psd1) (vide = aucun)'
            if ($mission.ExceptionsPath) { $p = 'Fichier de dérogations (.psd1) (vide = celui de la fiche de mission : {0})' -f $mission.ExceptionsPath }
            $v = Read-HSFUiText -Title $t -Prompt $p -Default $r['ExceptionsPath']
            if ($null -eq $v) { return $null }
            if ($v -eq '' -or (Test-Path -LiteralPath $v -PathType Leaf)) { $r['ExceptionsPath'] = $v; break }
            Write-Host "Fichier illisible : $v" -ForegroundColor Yellow
        }
    }
    $v = Read-HSFUiText -Title $t -Prompt 'Dossier de sortie (vide = emplacement par défaut)' -Default $r['OutputPath']
    if ($null -eq $v) { return $null }
    $r['OutputPath'] = $v

    # Récapitulatif et commande équivalente
    $sel = $null
    if (-not $r['CollectOnly']) {
        $sel = Resolve-HSFSelection -Catalog $Catalog -Categories $r['Categories'] -Rules $r['Rules'] -Exclude $r['Exclude'] -MinimumSeverity $r['MinimumSeverity'] -Origin 'Assistant interactif'
    }
    $cmd = New-Object System.Collections.Generic.List[string]
    $cmd.Add('.\Invoke-HSFWindowsAudit.ps1')
    if ($r['ExecutionProfile'] -ne 'Standard') { $cmd.Add('-ExecutionProfile ' + $r['ExecutionProfile']) }
    if ($r['MissionPath']) { $cmd.Add('-MissionPath ' + (Format-HSFArg $r['MissionPath'])) }
    if ($r['ExceptionsPath']) { $cmd.Add('-ExceptionsPath ' + (Format-HSFArg $r['ExceptionsPath'])) }
    if (@($r['ComputerName']).Count -gt 0) { $cmd.Add('-ComputerName ' + (Format-HSFArg $r['ComputerName'])) }
    if ($r['ComputerListPath']) { $cmd.Add('-ComputerListPath ' + (Format-HSFArg $r['ComputerListPath'])) }
    if ($null -ne $r['Credential']) { $cmd.Add('-Credential (Get-Credential)') }
    if ($r['FromSnapshot']) { $cmd.Add('-FromSnapshot ' + (Format-HSFArg $r['FromSnapshot'])) }
    if ($r['CollectOnly']) { $cmd.Add('-CollectOnly') }
    if ($null -ne $sel) {
        $cmd.Add('-Referential ' + (Format-HSFArg $r['Referentials']))
        if ($sel.Categories.Count -gt 0) { $cmd.Add('-Category ' + (Format-HSFArg $sel.Categories)) }
        if ($sel.IncludeRules.Count -gt 0) { $cmd.Add('-RuleId ' + (Format-HSFArg $sel.IncludeRules)) }
        if ($sel.ExcludeRules.Count -gt 0) { $cmd.Add('-ExcludeRuleId ' + (Format-HSFArg $sel.ExcludeRules)) }
        if ($sel.MinimumSeverity -ne 'Info') { $cmd.Add('-MinimumSeverity ' + $sel.MinimumSeverity) }
    }
    if ($r['Acknowledge']) { $cmd.Add('-AcknowledgeUntrustedHost') }
    if ($r['OutputPath']) { $cmd.Add('-OutputPath ' + (Format-HSFArg $r['OutputPath'])) }
    $r['Command'] = ($cmd -join ' ')

    $what = 'Réévaluation hors ligne : ' + $r['FromSnapshot']
    if ($action -eq 'local') { $what = 'Audit de cette machine' }
    elseif ($action -eq 'winrm') {
        $what = 'Audit WinRM : ' + (@($r['ComputerName']) -join ', ')
        if ($r['ComputerListPath']) { $what = 'Audit WinRM : fichier ' + $r['ComputerListPath'] }
    }
    if ($r['CollectOnly']) { $what = 'Collecte seule. ' + $what }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add($what)
    $ackText = ''
    if ($r['Acknowledge']) { $ackText = ' (poste non approuvé, acquitté)' }
    $lines.Add('Profil : ' + $r['ExecutionProfile'] + $ackText)
    $lines.Add(('Mission : {0} ({1})' -f $mission.MissionReference, $mission.Client))
    if ($null -ne $sel) {
        $lines.Add('Référentiels : ' + (@($r['Referentials']) -join ', '))
        $lines.Add(('Contrôles : {0} règles sur {1} ({2})' -f $sel.SelectedRules, $sel.CatalogRules, $sel.Description))
        $exText = [string]$r['ExceptionsPath']
        if (-not $exText) { $exText = [string]$mission.ExceptionsPath }
        if (-not $exText) { $exText = 'aucune' }
        $lines.Add('Dérogations : ' + $exText)
    }
    $outText = [string]$r['OutputPath']
    if (-not $outText) { $outText = 'emplacement par défaut' }
    $lines.Add('Sortie : ' + $outText)
    $lines.Add('')
    $lines.Add('Commande équivalente :')
    $lines.Add($r['Command'])
    $choices = @((New-HSFUiItem 'run' 'Lancer'))
    if ($null -ne $sel) {
        $choices += (New-HSFUiItem 'save' 'Enregistrer la sélection, puis lancer')
        $choices += (New-HSFUiItem 'saveonly' 'Enregistrer la sélection sans lancer')
    }
    $choices += (New-HSFUiItem 'quit' 'Abandonner')
    $v = Read-HSFUiChoice -Title $t -Prompt ($lines -join "`n") -Default 'run' -Items $choices
    if ($null -eq $v -or $v -eq 'quit') { return $null }
    if ($v -eq 'save' -or $v -eq 'saveonly') {
        $def = [string]$r['SaveSelectionPath']
        if (-not $def) { $def = '.\hsf-selection.psd1' }
        $p = Read-HSFUiText -Title $t -Prompt 'Fichier de sélection à enregistrer (.psd1)' -Default $def
        if (-not $p) { return $null }
        $r['SaveSelectionPath'] = $p
        $r['SaveOnly'] = ($v -eq 'saveonly')
    }
    return $r
}

function ConvertTo-HSFReferential {
    <# Référentiels sous leur forme canonique (ANSSI, Microsoft, CIS) ; un nom inconnu est refusé. #>
    param($Value)
    $canon = @{ ANSSI = 'ANSSI'; MICROSOFT = 'Microsoft'; CIS = 'CIS' }
    $list = ConvertTo-HSFList -Value $Value
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($x in $list) {
        if (-not $canon.ContainsKey($x)) { throw (New-HSFError 'HSF.CONF.035' "Référentiel inconnu : $x (ANSSI, Microsoft ou CIS)" $null) }
        $out.Add($canon[$x])
    }
    if ($out.Count -eq 0) { throw (New-HSFError 'HSF.CONF.035' 'Aucun référentiel retenu' $null) }
    return , $out.ToArray()
}

#endregion

#region Programme principal -------------------------------------------------------------------

if ($PSCmdlet.ParameterSetName -eq 'VerifyLog') {
    $r = Test-HSFJournal -Path $VerifyLog
    if ($r.Valid) { Write-Host ('Journal intègre : {0} lignes.' -f $r.Lines) -ForegroundColor Green }
    else { Write-Host ('Journal altéré à la ligne {0} : {1}' -f $r.FirstBrokenLine, $r.Reason) -ForegroundColor Red }
    return $r
}

$packageRoot = Split-Path -Path $PSScriptRoot -Parent
if ([string]::IsNullOrWhiteSpace($CatalogPath)) { $CatalogPath = Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Rules') -ChildPath 'HSF.Windows.Rules.psd1' }
$script:Catalog = Import-HSFCatalog -Path $CatalogPath
$runMode = $PSCmdlet.ParameterSetName

# --- Sélection des contrôles : fichier, puis paramètres explicites, puis assistant
$refSel = $Referential; $selCats = $Category; $selRules = $RuleId; $selExcl = $ExcludeRuleId; $selSev = $MinimumSeverity
$cliSel = $PSBoundParameters.ContainsKey('Category') -or $PSBoundParameters.ContainsKey('RuleId') -or $PSBoundParameters.ContainsKey('ExcludeRuleId') -or $PSBoundParameters.ContainsKey('MinimumSeverity')
$selOrigin = 'Catalogue complet'
if ($SelectionPath) {
    $sf = Import-HSFSelection -Path $SelectionPath
    if (-not $PSBoundParameters.ContainsKey('Referential') -and $sf.ContainsKey('Referentials')) { $refSel = $sf['Referentials'] }
    if (-not $PSBoundParameters.ContainsKey('Category') -and $sf.ContainsKey('Categories')) { $selCats = $sf['Categories'] }
    if (-not $PSBoundParameters.ContainsKey('RuleId') -and $sf.ContainsKey('Rules')) { $selRules = $sf['Rules'] }
    if (-not $PSBoundParameters.ContainsKey('ExcludeRuleId') -and $sf.ContainsKey('ExcludeRules')) { $selExcl = $sf['ExcludeRules'] }
    if (-not $PSBoundParameters.ContainsKey('MinimumSeverity') -and $sf.ContainsKey('MinimumSeverity')) { $selSev = $sf['MinimumSeverity'] }
    $selOrigin = 'Fichier de sélection ' + (Split-Path -Path $SelectionPath -Leaf)
    if ($cliSel) { $selOrigin += ' et paramètres' }
} elseif ($cliSel) {
    $selOrigin = 'Paramètres de la ligne de commande'
}
$wizardCommand = ''
$ackVia = 'Paramètre'
$saveOnly = $false
if ($Interactive) {
    $wz = Invoke-HSFWizard -Catalog $script:Catalog -Current @{
        ExecutionProfile = $ExecutionProfile; MissionPath = $MissionPath; ComputerName = @($ComputerName | Where-Object { $_ })
        ComputerListPath = $ComputerListPath; Credential = $Credential; FromSnapshot = $FromSnapshot; CollectOnly = [bool]$CollectOnly
        Referentials = $refSel; Categories = $selCats; Rules = $selRules; Exclude = $selExcl; MinimumSeverity = $selSev; Level = $Level
        ExceptionsPath = $ExceptionsPath; OutputPath = $OutputPath; Acknowledge = [bool]$AcknowledgeUntrustedHost; SaveSelectionPath = $SaveSelectionPath
    }
    if ($null -eq $wz) { Write-Host 'Assistant abandonné : aucune collecte ni évaluation.'; return }
    $ExecutionProfile = $wz['ExecutionProfile']
    $MissionPath = $wz['MissionPath']
    $ComputerName = @($wz['ComputerName'])
    $ComputerListPath = $wz['ComputerListPath']
    $Credential = $wz['Credential']
    $FromSnapshot = $wz['FromSnapshot']
    $CollectOnly = [bool]$wz['CollectOnly']
    $ExceptionsPath = $wz['ExceptionsPath']
    $OutputPath = $wz['OutputPath']
    $AcknowledgeUntrustedHost = [bool]$wz['Acknowledge']
    $SaveSelectionPath = $wz['SaveSelectionPath']
    $refSel = $wz['Referentials']; $selCats = $wz['Categories']; $selRules = $wz['Rules']; $selExcl = $wz['Exclude']; $selSev = $wz['MinimumSeverity']
    $ackVia = $wz['AcknowledgeVia']
    $saveOnly = [bool]$wz['SaveOnly']
    $wizardCommand = $wz['Command']
    $runMode = 'Audit'
    if ($wz['Action'] -eq 'offline') { $runMode = 'Offline' }
    $selOrigin = 'Assistant interactif'
}
$mission = Import-HSFMission -Path $MissionPath
# L'audit vérifie toujours tout, au niveau le plus exigeant ; chaque verdict garde son référentiel et son niveau.
if ($PSBoundParameters.ContainsKey('Level')) { throw (New-HSFError 'HSF.CONF.038' "L'audit vérifie toujours tout, au niveau Maximal : le niveau sert au durcissement." $null) }
$null = Set-HSFLevel -Mission $mission -Level 'Maximal' -Severity $selSev -SeverityExplicit $true

# --- Référentiels retenus et règles sélectionnées (erreurs signalées avant toute sortie)
$selected = @($mission.Referentials)
if (@($refSel | Where-Object { $_ }).Count -gt 0) { $selected = $refSel }
$selected = ConvertTo-HSFReferential -Value $selected
$selection = Resolve-HSFSelection -Catalog $script:Catalog -Categories $selCats -Rules $selRules -Exclude $selExcl -MinimumSeverity $selSev -Origin $selOrigin
$script:SelectedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($id in $selection.Ids) { [void]$script:SelectedIds.Add($id) }
$selInfo = [ordered]@{}
foreach ($k in @($selection.Keys)) { if ($k -ne 'Ids') { $selInfo[$k] = $selection[$k] } }
if ($SaveSelectionPath) {
    Export-HSFSelection -Path $SaveSelectionPath -Selection $selection -Referentials $selected
    Write-Host ('Sélection enregistrée : {0} ({1} règles)' -f $SaveSelectionPath, $selection.SelectedRules)
}
if ($saveOnly) {
    Write-Host ('Réutilisation : .\Invoke-HSFWindowsAudit.ps1 -SelectionPath {0} [autres paramètres]' -f $SaveSelectionPath)
    return
}
$startTime = Get-Date
$warnings = New-Object System.Collections.ArrayList
$controls = New-Object System.Collections.ArrayList
function Add-HSFControl { param([string] $Name, [string] $Result, [string] $Detail) [void]$controls.Add([ordered]@{ Control = $Name; Result = $Result; Detail = $Detail }) }

# --- Contrôles avant opération (modèle Enter-ADSFMission)
$remote = ($runMode -eq 'Audit') -and ((@($ComputerName | Where-Object { $_ }).Count -gt 0) -or -not [string]::IsNullOrWhiteSpace($ComputerListPath))
$today = (Get-Date).Date
$isAdminHere = $false
if ($script:OnWindows) {
    $isAdminHere = (New-Object System.Security.Principal.WindowsPrincipal ([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}
if ($ExecutionProfile -eq 'Privileged' -and -not $mission.Loaded) { throw (New-HSFError 'HSF.CORE.001' 'Le profil Privilégié exige une fiche de mission (-MissionPath).' $null) }
if ($remote -and $ExecutionProfile -ne 'Privileged') { throw (New-HSFError 'HSF.CORE.002' 'La collecte WinRM relève du profil Privilégié (-ExecutionProfile Privileged).' $null) }
if ($mission.Loaded) {
    if ($today -lt $mission.StartDate -or $today -gt $mission.EndDate) { throw (New-HSFError 'HSF.CORE.003' ('Date du jour hors de la période de mission ({0:yyyy-MM-dd} au {1:yyyy-MM-dd}).' -f $mission.StartDate, $mission.EndDate) $null) }
    Add-HSFControl 'Période de mission' 'Pass' ('{0:yyyy-MM-dd} au {1:yyyy-MM-dd}' -f $mission.StartDate, $mission.EndDate)
    if ($ExecutionProfile -eq 'Privileged' -and $mission.AuthorizedProfile -ne 'Privileged') { throw (New-HSFError 'HSF.CORE.004' 'Profil Privilégié demandé, mais la fiche de mission n''autorise que le profil Standard.' $null) }
    if ($ExecutionProfile -eq 'Privileged' -and [string]::IsNullOrWhiteSpace([string]$mission.Authorizations['Privileged'])) { throw (New-HSFError 'HSF.CORE.005' 'Profil Privilégié sans référence d''autorisation écrite (Authorizations.Privileged).' $null) }
} else {
    [void]$warnings.Add('Aucune fiche de mission : exécution locale en profil Standard, rapport non rattaché à une mission.')
    Add-HSFControl 'Fiche de mission' 'Warn' 'Absente'
}
if ($ExecutionProfile -eq 'Standard' -and $isAdminHere -and -not $remote) {
    [void]$warnings.Add('Moindre privilège : profil Standard exécuté avec des droits d''administration ; un audit Standard n''en a pas besoin.')
    Add-HSFControl 'Moindre privilège' 'Warn' 'Session élevée en profil Standard'
}
if ($ExecutionProfile -eq 'Privileged' -and -not $remote -and -not $isAdminHere -and $runMode -eq 'Audit') {
    [void]$warnings.Add('Profil Privilégié sans session élevée : les contrôles qui exigent des droits d''administration seront NotEvaluated.')
}
if ($ExecutionProfile -eq 'Privileged' -and $runMode -eq 'Audit') {
    $trusted = @($mission.Execution['TrustedHosts'])
    if ($trusted -notcontains $env:COMPUTERNAME) {
        $enforce = [string]$mission.Execution['PawEnforcement']
        if ($enforce -eq 'Block') { throw (New-HSFError 'HSF.CORE.006' ('Profil Privilégié refusé : {0} n''est pas un poste d''administration approuvé (Execution.TrustedHosts).' -f $env:COMPUTERNAME) $null) }
        if (-not $AcknowledgeUntrustedHost) { throw (New-HSFError 'HSF.CORE.007' ('{0} n''est pas un poste d''administration approuvé : relancer avec -AcknowledgeUntrustedHost après accord écrit du client.' -f $env:COMPUTERNAME) $null) }
        $ackText = '-AcknowledgeUntrustedHost'
        if ($ackVia -eq 'Assistant') { $ackText = 'assistant interactif' }
        [void]$warnings.Add(('Profil Privilégié exécuté depuis {0}, hors postes approuvés, avec acquittement ({1}). Réinitialiser le mot de passe du compte utilisé en fin de mission.' -f $env:COMPUTERNAME, $ackText))
        Add-HSFControl 'Poste d''exécution' 'Warn' ('Acquitté ({0})' -f $ackText)
    } else { Add-HSFControl 'Poste d''exécution' 'Pass' 'Poste approuvé' }
}
$integrity = @(Test-HSFIntegrity -Root $packageRoot)
if ($integrity.Count -gt 0) { foreach ($i in $integrity) { [void]$warnings.Add("Intégrité du paquet : $i") }; Add-HSFControl 'Intégrité' 'Warn' ($integrity -join ' ; ') }
else { Add-HSFControl 'Intégrité' 'Pass' 'Fichiers conformes au manifeste' }
if (-not $CollectOnly -and $selection.Partial) {
    [void]$warnings.Add(('Sélection partielle : {0} règles sur {1} évaluées ({2}). Score, couverture et indices ne portent que sur cette sélection ; l''instantané reste complet et peut être réévalué avec une autre sélection.' -f $selection.SelectedRules, $selection.CatalogRules, $selection.Description))
}

# --- Identifiant d'exécution et dossier de sortie
$runId = 'HSF-{0:yyyyMMdd-HHmmss}-{1}' -f (Get-Date), ([guid]::NewGuid().ToString('N').Substring(0, 4))
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $base = $env:LOCALAPPDATA
    if ($ExecutionProfile -eq 'Privileged') { $base = $env:ProgramData }
    if ([string]::IsNullOrWhiteSpace($base)) { $base = [System.IO.Path]::GetTempPath() }
    $safe = { param($s) ([string]$s) -replace '[^\w\.-]', '_' }
    $OutputPath = Join-Path -Path $base -ChildPath ('Ataraxie\{0}\{1}\{2}' -f (& $safe $mission.Client), (& $safe $mission.MissionReference), $runId)
}
$null = New-Item -ItemType Directory -Path $OutputPath -Force
if ($script:OnWindows -and $ExecutionProfile -eq 'Privileged') {
    # Dossier réservé à SYSTEM, aux Administrateurs et à l'opérateur : les rapports décrivent des faiblesses.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544', $me)) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule ((New-Object System.Security.Principal.SecurityIdentifier ($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $OutputPath -AclObject $acl
}
Start-HSFJournal -Path (Join-Path -Path $OutputPath -ChildPath 'journal.jsonl') -RunId $runId
$operator = [Environment]::UserName
if ($script:OnWindows) { $operator = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name }
Write-HSFJournal -Level Audit -EventName 'Run.Start' -Message ('Exécution {0} : profil {1}, {2}' -f $runId, $ExecutionProfile, $(if ($mission.Loaded) { 'mission ' + $mission.MissionReference } else { 'sans fiche de mission' })) -Data ([ordered]@{
        Version = $script:HSFVersion; CatalogSha256 = $script:Catalog.Sha256; Operator = $operator; Machine = [Environment]::MachineName
        Mode = $runMode; Referentials = $selected; Authorization = [string]$mission.Authorizations['Privileged']; Controls = $controls.ToArray()
        Selection = $selInfo; WizardCommand = $wizardCommand
    })
foreach ($w in $warnings) { Write-HSFJournal -Level Warning -EventName 'Run.Warning' -Message $w }

# --- Instantanés : collecte ou chargement
$snapshots = New-Object System.Collections.ArrayList
$failures = New-Object System.Collections.ArrayList
$snapDir = Join-Path -Path $OutputPath -ChildPath 'snapshot'
if ($runMode -eq 'Offline') {
    $manifestPath = Join-Path -Path $FromSnapshot -ChildPath 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath)) { throw (New-HSFError 'HSF.SNAP.001' "Manifeste introuvable : $manifestPath" $FromSnapshot) }
    $manifest = ConvertTo-HSFHashtable -InputObject (Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json)
    foreach ($entry in @($manifest['Files'] | Where-Object { $null -ne $_ })) {
        $file = Join-Path -Path $FromSnapshot -ChildPath $entry['File']
        if (-not (Test-Path -LiteralPath $file)) { [void]$failures.Add(@{ Host = $entry['Host']; Error = 'Fichier d''instantané absent' }); continue }
        $hash = Get-HSFSha256File -Path $file
        if ($hash -ne $entry['Sha256']) {
            Write-HSFJournal -Level Error -EventName 'Snapshot.Integrity' -TargetHost $entry['Host'] -Message ('Instantané modifié depuis la collecte : {0}' -f $entry['File'])
            [void]$failures.Add(@{ Host = $entry['Host']; Error = 'Empreinte de l''instantané incorrecte (HSF.SNAP.002)' })
            continue
        }
        $snap = ConvertTo-HSFHashtable -InputObject (Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json)
        [void]$snapshots.Add($snap)
    }
    Write-HSFJournal -EventName 'Snapshot.Loaded' -Message ('{0} instantanés chargés depuis {1}' -f $snapshots.Count, $FromSnapshot)
} else {
    $targets = @()
    $targets += @($ComputerName | Where-Object { $_ })
    if ($ComputerListPath) { $targets += @(Get-Content -LiteralPath $ComputerListPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') }) }
    $targets = @($targets | Select-Object -Unique)
    if ($remote) {
        $inScope = @()
        foreach ($t in $targets) {
            $ok = $false
            foreach ($p in @($mission.Scope['Hosts'])) { if ($t -like $p) { $ok = $true } }
            foreach ($d in @($mission.Scope['Domains'])) { if ($d -and $t -like ('*.' + $d)) { $ok = $true } }
            if ($ok) { $inScope += $t }
            else {
                Write-HSFJournal -Level Warning -EventName 'Scope.Refused' -TargetHost $t -Message ("Hôte hors du périmètre de la mission, ignoré (HSF.CORE.008) : $t")
                [void]$failures.Add(@{ Host = $t; Error = 'Hors périmètre de la mission (HSF.CORE.008)' })
            }
        }
        $targets = $inScope
    }
    $regItems = Get-HSFRegistryItemList -Catalog $script:Catalog
    Write-HSFJournal -EventName 'Collect.Start' -Message ('Collecte {0} : {1} valeurs de registre par hôte' -f (@{ $true = ('WinRM sur {0} hôtes' -f $targets.Count); $false = 'locale' }[$remote]), $regItems.Count)
    $collected = @(Invoke-HSFCollection -Targets $targets -RegistryItems $regItems -Credential $Credential -ThrottleLimit $ThrottleLimit -Local (-not $remote))
    $null = New-Item -ItemType Directory -Path $snapDir -Force
    $files = New-Object System.Collections.ArrayList
    foreach ($c in $collected) {
        if ($c.Error) {
            Write-HSFJournal -Level Error -EventName 'Collect.Failed' -TargetHost $c.Target -Message ('Collecte impossible sur {0} : {1}' -f $c.Target, $c.Error)
            [void]$failures.Add(@{ Host = $c.Target; Error = $c.Error })
            continue
        }
        $snap = ConvertTo-HSFHashtable -InputObject ($c.Json | ConvertFrom-Json)
        $name = ([string]$snap.Facts['ComputerName']); if (-not $name) { $name = $c.Target }
        $fileName = ('{0}.json' -f ($name -replace '[^\w\.-]', '_'))
        $path = Join-Path -Path $snapDir -ChildPath $fileName
        Write-HSFTextFile -Path $path -Text $c.Json
        [void]$files.Add([ordered]@{ Host = $name; File = $fileName; Sha256 = (Get-HSFSha256File -Path $path); CollectedAt = $snap.CollectedAt })
        [void]$snapshots.Add($snap)
        $errs = @($snap.Errors.Keys)
        Write-HSFJournal -EventName 'Collect.Done' -TargetHost $name -Message ('Instantané collecté : {0} ({1} erreurs de collecte)' -f $name, $errs.Count) -Data ([ordered]@{ Errors = $errs; Elevated = $snap.Facts['IsAdmin'] })
    }
    $manifestObj = [ordered]@{ SchemaVersion = $script:HSFSchemaVersion; RunId = $runId; Platform = 'Windows'; CollectorVersion = $script:HSFVersion; Files = $files.ToArray() }
    Write-HSFTextFile -Path (Join-Path -Path $snapDir -ChildPath 'manifest.json') -Text (ConvertTo-HSFJson -InputObject $manifestObj)
    if ($CollectOnly) {
        Write-HSFJournal -Level Audit -EventName 'Run.End' -Message ('Collecte seule terminée : {0} instantanés dans {1}' -f $files.Count, $snapDir)
        return
    }
}

# --- Évaluation
$exc = Import-HSFExceptions -Path $(if ($ExceptionsPath) { $ExceptionsPath } else { [string]$mission.ExceptionsPath })
foreach ($rej in $exc.Rejected) {
    $msg = 'Dérogation rejetée ({0}) : {1}' -f $rej['RuleId'], (@($rej['Problems']) -join ', ')
    [void]$warnings.Add($msg); Write-HSFJournal -Level Warning -EventName 'Exception.Rejected' -RuleId ([string]$rej['RuleId']) -Message $msg
}
$hostResults = New-Object System.Collections.ArrayList
foreach ($snap in $snapshots) {
    $hr = Invoke-HSFHostEvaluation -Snap $snap -Mission $mission -Selected $selected -Exceptions $exc.Valid
    [void]$hostResults.Add($hr)
    Write-HSFJournal -EventName 'Evaluate.Host' -TargetHost $hr.Host.Name -Message ('{0} : score {1}, {2} écarts, {3} non évalués, couverture {4} %' -f $hr.Host.Name, $hr.Scores.Host, $hr.Counts.NonCompliant, $hr.Counts.NotEvaluated, $hr.Coverage.Percent)
    foreach ($f in @($hr.Findings | Where-Object { $_.Status -eq 'Exception' -or ($null -ne $_.Exception -and $_.Exception.State -ne 'Active') })) {
        Write-HSFJournal -Level Audit -EventName 'Exception.Applied' -TargetHost $hr.Host.Name -RuleId $f.RuleId -Message ('Dérogation {0} : {1}' -f $f.Exception.State, $f.RuleId)
    }
}

$hostsArr = $hostResults.ToArray()
$avgCov = 0; if ($hostsArr.Count -gt 0) { $avgCov = [Math]::Round((@($hostsArr | ForEach-Object { $_.Coverage.Percent }) | Measure-Object -Average).Average, 1) }
$maxScore = 0; if ($hostsArr.Count -gt 0) { $maxScore = (@($hostsArr | ForEach-Object { $_.Scores.Host }) | Measure-Object -Maximum).Maximum }
$results = [ordered]@{
    SchemaVersion = $script:HSFSchemaVersion
    Tool          = [ordered]@{ Name = 'Ataraxie'; Platform = 'Windows'; Version = $script:HSFVersion; CatalogVersion = $script:Catalog.CatalogVersion; CatalogSha256 = $script:Catalog.Sha256; Rules = @($script:Catalog.Rules).Count }
    Run           = [ordered]@{ RunId = $runId; Started = $startTime.ToString('yyyy-MM-dd HH:mm'); Ended = (Get-Date).ToString('yyyy-MM-dd HH:mm'); ExecutionProfile = $ExecutionProfile; Mode = $runMode; Operator = $operator; Machine = [Environment]::MachineName; Controls = $controls.ToArray(); Selection = $selInfo }
    Mission       = [ordered]@{ Client = $mission.Client; MissionReference = $mission.MissionReference; Mandate = $mission.Mandate; AuthorizedProfile = $mission.AuthorizedProfile; Authorization = [string]$mission.Authorizations['Privileged']; Referentials = $selected; Level = $mission.Level; AnssiLevel = $mission.AnssiLevel; CisLevels = @($mission.CisLevels); Thresholds = $mission.Thresholds }
    Summary       = [ordered]@{ Hosts = $hostsArr.Count; Failed = $failures.Count; MaxScore = $maxScore; AverageCoverage = $avgCov }
    Warnings      = $warnings.ToArray()
    Failures      = $failures.ToArray()
    Exceptions    = [ordered]@{ Valid = @($exc.Valid | ForEach-Object { $_.RuleId }); Rejected = $exc.Rejected }
    Hosts         = $hostsArr
}

Write-HSFTextFile -Path (Join-Path -Path $OutputPath -ChildPath 'results.json') -Text (ConvertTo-HSFJson -InputObject $results)
Export-HSFCsv -Results $results -Path (Join-Path -Path $OutputPath -ChildPath 'findings.csv') -Selected $selected
$plan = New-HSFRemediationPlan -Results $results
Write-HSFTextFile -Path (Join-Path -Path $OutputPath -ChildPath 'remediation-plan.json') -Text (ConvertTo-HSFJson -InputObject $plan)
if (-not $NoHtml) { Export-HSFHtml -Results $results -Path (Join-Path -Path $OutputPath -ChildPath 'report.html') -Selected $selected }
Write-HSFJournal -Level Audit -EventName 'Run.End' -Message ('Exécution terminée : {0} hôtes évalués, {1} en échec, score max {2}. Sorties : {3}' -f $hostsArr.Count, $failures.Count, $maxScore, $OutputPath)

[pscustomobject]@{
    RunId           = $runId
    Output          = $OutputPath
    Hosts           = $hostsArr.Count
    Failed          = $failures.Count
    MaxScore        = $maxScore
    AverageCoverage = $avgCov
}

#endregion
