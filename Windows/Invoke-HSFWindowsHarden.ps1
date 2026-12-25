<#
.SYNOPSIS
    Ataraxie - durcissement Windows : corrige les écarts relevés par un audit, avec retour arrière.

.DESCRIPTION
    Part du results.json d'un audit (Invoke-HSFWindowsAudit.ps1) et corrige, sur cette machine, les règles
    en écart qui entrent dans le niveau ou la sélection choisis. Sans -Apply, rien n'est modifié : le plan est
    affiché et enregistré. Avec -Apply, chaque valeur d'origine est sauvegardée avant d'être changée ;
    -Restore remet ces valeurs.

    Corrigé automatiquement : valeurs de registre numériques, stratégie d'audit avancée et, au niveau Maximal,
    l'installation de Sysmon. Le reste (droits utilisateur, LAPS, administrateurs locaux, BitLocker,
    pare-feu…) figure au plan comme correction manuelle, avec la marche à suivre.

.PARAMETER ResultsPath
    results.json produit par l'audit de cette machine.

.PARAMETER Level
    Niveau de durcissement : Essentiel (écarts High et Critical), Standard, Renforce, Eleve ou Maximal
    (Élevé + ajouts de durcissement).

.PARAMETER All
    Corrige tout ce qui peut l'être (niveau Maximal, toutes les familles).

.PARAMETER SelectionPath
    Fichier de sélection (.psd1) produit par l'interface ui/ : Level, Categories, Rules, ExcludeRules.

.PARAMETER Apply
    Applique le plan après confirmation. Exige les droits d'administration.

.PARAMETER Force
    Avec -Apply ou -Restore : pas de demande de confirmation.

.PARAMETER Restore
    Fichier de sauvegarde (harden-backup-*.json) à restaurer.

.PARAMETER OutputPath
    Dossier du plan, de la sauvegarde et du journal. Par défaut : à côté de results.json.

.PARAMETER HostName
    Hôte à prendre dans results.json (par défaut : cette machine). Un autre hôte ne permet que l'aperçu.

.PARAMETER SysmonPath
    Sysmon déjà téléchargé (Sysmon.zip, son dossier extrait ou Sysmon64.exe), pour une machine sans accès à
    download.sysinternals.com. Sans lui, Sysmon est téléchargé chez Microsoft. Sa signature Microsoft est
    vérifiée avant l'installation.

.EXAMPLE
    .\Windows\Invoke-HSFWindowsHarden.ps1 -ResultsPath C:\Ataraxie-test\results.json -Level Standard

.EXAMPLE
    .\Windows\Invoke-HSFWindowsHarden.ps1 -ResultsPath C:\Ataraxie-test\results.json -All -Apply

.EXAMPLE
    .\Windows\Invoke-HSFWindowsHarden.ps1 -Restore C:\Ataraxie-test\harden-backup-20261226-101500.json
#>
[CmdletBinding(DefaultParameterSetName = 'Help')]
param(
    [Parameter(ParameterSetName = 'Level', Mandatory = $true)]
    [Parameter(ParameterSetName = 'All', Mandatory = $true)]
    [Parameter(ParameterSetName = 'Selection', Mandatory = $true)]
    [string] $ResultsPath,

    [Parameter(ParameterSetName = 'Level', Mandatory = $true)]
    [ValidateSet('Essentiel', 'Standard', 'Renforce', 'Eleve', 'Maximal')]
    [string] $Level,

    [Parameter(ParameterSetName = 'All', Mandatory = $true)]
    [switch] $All,

    [Parameter(ParameterSetName = 'Selection', Mandatory = $true)]
    [string] $SelectionPath,

    [Parameter(ParameterSetName = 'Level')]
    [Parameter(ParameterSetName = 'All')]
    [Parameter(ParameterSetName = 'Selection')]
    [switch] $Apply,

    [Parameter(ParameterSetName = 'Restore', Mandatory = $true)]
    [string] $Restore,

    [switch] $Force,
    [string] $OutputPath,
    [string] $HostName,
    [string] $SysmonPath,
    [string] $CatalogPath
)

$script:HSFVersion = '1.0.0'
$script:LevelRank = @{ Essentiel = 1; Standard = 2; Renforce = 3; Eleve = 4; Maximal = 5 }

#region Accès au système (remplaçables par les tests) -----------------------------------------

# Registre : état d'une valeur { Exists ; Value ; Kind }.
$script:RegGet = {
    param([string] $Path, [string] $Name)
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $k -or $null -eq $k.GetValue($Name, $null)) { return @{ Exists = $false; Value = $null; Kind = '' } }
    return @{ Exists = $true; Value = $k.GetValue($Name, $null); Kind = [string]$k.GetValueKind($Name) }
}
$script:RegSet = {
    param([string] $Path, [string] $Name, $Value, [string] $Kind)
    if (-not (Test-Path -LiteralPath $Path)) { $null = New-Item -Path $Path -Force }
    $null = New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Kind -Force
}
$script:RegRemove = {
    param([string] $Path, [string] $Name)
    Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
}
# Stratégie d'audit : réglage 0 (aucun), 1 (succès), 2 (échec), 3 (les deux), indépendant de la langue.
$script:AuditGet = {
    param([string] $Guid)
    $tmp = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), ('hsf-audit-{0}.csv' -f [guid]::NewGuid()))
    try {
        $null = & auditpol.exe /backup /file:$tmp
        foreach ($row in (Import-Csv -LiteralPath $tmp)) {
            $vals = @($row.PSObject.Properties | ForEach-Object { [string]$_.Value })
            if ($vals -contains $Guid) { return [int]$vals[-1] }
        }
        return 0
    } finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
}
$script:AuditSet = {
    param([string] $Guid, [int] $Setting)
    $s = 'disable'; if ($Setting -band 1) { $s = 'enable' }
    $f = 'disable'; if ($Setting -band 2) { $f = 'enable' }
    $null = & auditpol.exe /set /subcategory:$Guid /success:$s /failure:$f
    if ($LASTEXITCODE -ne 0) { throw ('auditpol a échoué pour {0}' -f $Guid) }
}

# Sysmon : présence, installation (configuration par défaut de Sysmon) et désinstallation.
$script:SysmonInstalled = { [bool](Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue) }
$script:SysmonInstall = {
    param([string] $Source)
    $exe = Resolve-HSFSysmonExe -Source $Source
    Assert-HSFMicrosoftSignature -Path $exe
    $null = & $exe -accepteula -i
    if ($LASTEXITCODE -ne 0) { throw ('Installation de Sysmon refusée (code {0})' -f $LASTEXITCODE) }
}
$script:SysmonUninstall = {
    foreach ($n in 'Sysmon64.exe', 'Sysmon.exe') {
        $exe = Join-Path -Path $env:SystemRoot -ChildPath $n
        if (Test-Path -LiteralPath $exe) { $null = & $exe -u force; return }
    }
    throw 'Sysmon introuvable dans le dossier Windows'
}
$script:SigGet = { param([string] $Path) Get-AuthenticodeSignature -LiteralPath $Path }

#endregion

#region Logiciels ----------------------------------------------------------------------------

# Règles corrigées par l'installation d'un logiciel plutôt que par une valeur de registre.
$script:Installers = @{ 'HSF-W-LOG-007' = 'Sysmon' }

function Assert-HSFMicrosoftSignature {
    <# Refuse un exécutable sans signature Authenticode valide de Microsoft. #>
    param([string] $Path)
    $sig = & $script:SigGet $Path
    if ([string]$sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate -or [string]$sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw ('Signature Microsoft absente ou invalide : {0} ({1})' -f $Path, $sig.Status)
    }
}

function Resolve-HSFSysmonExe {
    <# Exécutable Sysmon à lancer : fourni (zip, dossier, exe) ou téléchargé chez Microsoft. #>
    param([string] $Source)
    $name = 'Sysmon.exe'; if ([Environment]::Is64BitOperatingSystem) { $name = 'Sysmon64.exe' }
    if (-not $Source) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $Source = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('hsf-sysmon-{0}.zip' -f [guid]::NewGuid())
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $Source -UseBasicParsing
    }
    if ($Source -match '\.zip$') {
        $dir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('hsf-sysmon-{0}' -f [guid]::NewGuid())
        Expand-Archive -LiteralPath $Source -DestinationPath $dir -Force
        $Source = $dir
    }
    if (Test-Path -LiteralPath $Source -PathType Container) { $Source = Join-Path -Path $Source -ChildPath $name }
    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { throw ('Sysmon introuvable : {0}' -f $Source) }
    return $Source
}

#endregion

#region Plan ---------------------------------------------------------------------------------

function Import-HSFHardenData {
    <# Lit un .psd1 en langage restreint (le catalogue dépasse la limite d'Import-PowerShellDataFile en 5.1). #>
    param([string] $Path)
    $sb = [scriptblock]::Create([System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath, [System.Text.Encoding]::UTF8))
    $sb.CheckRestrictedLanguage([string[]]@(), [string[]]@('true', 'false', 'null'), $false)
    return (& $sb)
}

function Copy-HSFDict {
    param($Source)
    $d = [ordered]@{}; foreach ($k in $Source.Keys) { $d[$k] = $Source[$k] }; return $d
}

function Test-HSFRefAtLevel {
    <# Une référence compte-t-elle au niveau demandé ? Mêmes règles que l'audit. #>
    param($Ref, [string] $Level)
    $rank = $script:LevelRank[$Level]
    $lv = ''; if ($Ref.ContainsKey('Level')) { $lv = [string]$Ref.Level }
    switch ($Ref.Source) {
        'ANSSI' { return ($lv -ne 'Renforce' -or $rank -ge 3) }
        'CIS' { if ($lv -eq 'L2') { return $rank -ge 3 }; if ($lv -eq 'NG') { return $rank -ge 4 }; return $true }
        default { return $true }
    }
}

function Get-HSFHardenTarget {
    <#
        Valeur à poser : celle qui satisfait toutes les contraintes (Op, Value) retenues. Renvoie $null en cas de
        contrainte non numérique ou contradictoire (correction manuelle).
    #>
    param([object[]] $Constraints)
    $cons = @($Constraints | Where-Object { $_.Op -in 'eq', 'ge', 'le' })
    if ($cons.Count -eq 0 -or $cons.Count -ne @($Constraints).Count) { return $null }
    foreach ($c in $cons) { if (-not ([string]$c.Value -match '^-?\d+$')) { return $null } }
    $ok = @()
    foreach ($cand in ($cons | ForEach-Object { [int]$_.Value } | Sort-Object -Unique)) {
        $good = $true
        foreach ($c in $cons) {
            $v = [int]$c.Value
            if (($c.Op -eq 'eq' -and $cand -ne $v) -or ($c.Op -eq 'ge' -and $cand -lt $v) -or ($c.Op -eq 'le' -and $cand -gt $v)) { $good = $false }
        }
        if ($good) { $ok += $cand }
    }
    if ($ok.Count -eq 0) { return $null }
    if (@($cons | Where-Object { $_.Op -eq 'ge' }).Count -gt 0) { return ($ok | Measure-Object -Maximum).Maximum }
    return ($ok | Measure-Object -Minimum).Minimum
}

function New-HSFHardenPlan {
    <#
        Construit le plan pour un hôte : actions automatiques (registre, stratégie d'audit) et corrections
        manuelles. Seules les règles en écart dans results.json, dans le niveau et la sélection, sont retenues.
    #>
    param($Catalog, $HostResult, [string] $Level, [string[]] $Categories, [string[]] $IncludeRules, [string[]] $ExcludeRules)
    $role = [string]$HostResult.Host.Role
    $actions = New-Object System.Collections.ArrayList
    $manual = New-Object System.Collections.ArrayList
    $byId = @{}; foreach ($r in $Catalog.Rules) { $byId[$r.Id] = $r }
    $norm = { param($l) @($l | Where-Object { $_ } | ForEach-Object { $x = [string]$_; if ($x -notmatch '^HSF-') { $x = 'HSF-W-' + $x }; $x }) }
    $inc = & $norm $IncludeRules; $exc = & $norm $ExcludeRules
    foreach ($f in $HostResult.Findings) {
        if ($f.Status -ne 'NonCompliant') { continue }
        $rule = $byId[[string]$f.RuleId]
        if ($null -eq $rule) { continue }
        if ($exc -contains $rule.Id) { continue }
        $named = $inc -contains $rule.Id
        if (-not $named) {
            if (@($Categories).Count -gt 0 -and $Categories -notcontains $rule.Category) { continue }
            if ($Level -eq 'Essentiel' -and $rule.Severity -notin 'Critical', 'High') { continue }
            if ($rule.ContainsKey('Extra') -and $rule.Extra -and $Level -ne 'Maximal') { continue }
        }
        # Contraintes des références retenues à ce niveau, pour le rôle de la machine ; à défaut, la cible Ataraxie.
        $refs = @($rule.References | Where-Object { (-not $_.ContainsKey('Roles') -or $_.Roles -contains $role) -and (Test-HSFRefAtLevel $_ $Level) })
        if (@($rule.References).Count -gt 0 -and $refs.Count -eq 0 -and -not $named) { continue }
        $cons = @($refs | ForEach-Object { @{ Op = [string]$_.Op; Value = $_.Value } })
        if ($cons.Count -eq 0 -and $rule.ContainsKey('Target') -and $null -ne $rule.Target) { $cons = @(@{ Op = [string]$rule.Target.Op; Value = $rule.Target.Value }) }
        $base = [ordered]@{ RuleId = $rule.Id; Title = $rule.Title; Category = $rule.Category; Severity = $rule.Severity }
        $why = $null
        if ($script:Installers.ContainsKey($rule.Id)) {
            $a = Copy-HSFDict $base
            $a.Type = 'Install'; $a.Software = $script:Installers[$rule.Id]
            [void]$actions.Add($a)
        } elseif ($rule.Check.Type -eq 'Registry') {
            $target = Get-HSFHardenTarget $cons
            if ($null -eq $target) { $why = 'Valeur attendue non numérique ou contradictoire entre référentiels' }
            else {
                foreach ($it in $rule.Check.Items) {
                    $a = Copy-HSFDict $base
                    $a.Type = 'Registry'; $a.Path = [string]$it.Path; $a.Name = [string]$it.Name; $a.Value = [int]$target
                    [void]$actions.Add($a)
                }
            }
        } elseif ($rule.Check.Type -eq 'AuditPolicy') {
            $setting = 0
            foreach ($c in $cons) {
                switch ([string]$c.Value) { 'Success' { $setting = $setting -bor 1 } 'Failure' { $setting = $setting -bor 2 } 'SuccessAndFailure' { $setting = 3 } }
            }
            if ($setting -eq 0) { $why = 'Aucune valeur attendue pour ce rôle' }
            else {
                $a = Copy-HSFDict $base
                $a.Type = 'AuditPolicy'; $a.Guid = [string]$rule.Check.Guid; $a.Subcategory = [string]$rule.Check.Subcategory; $a.Setting = $setting
                [void]$actions.Add($a)
            }
        } else {
            $why = 'Correction non automatisée pour ce type de contrôle'
        }
        if ($why) {
            $m = Copy-HSFDict $base
            $m.Reason = $why; $m.Remediation = [string]$rule.Remediation.Gpo; $m.Risks = [string]$rule.Remediation.Risks
            [void]$manual.Add($m)
        }
    }
    return [ordered]@{ Host = [string]$HostResult.Host.Name; Role = $role; Level = $Level; Actions = @($actions); Manual = @($manual) }
}

#endregion

#region Application, sauvegarde et restauration --------------------------------------------

function Write-HSFHardenJournal {
    <# Journal JSONL chaîné : chaque ligne porte l'empreinte SHA-256 de la précédente. #>
    param([string] $Path, [string] $Event, [string] $Message, $Data)
    $prev = ''
    if (Test-Path -LiteralPath $Path) { $last = @(Get-Content -LiteralPath $Path -Encoding UTF8 | Where-Object { $_ })[-1]; if ($last) { $prev = ($last | ConvertFrom-Json).Hash } }
    $entry = [ordered]@{ Time = (Get-Date).ToString('o'); Event = $Event; Message = $Message; Data = $Data; Previous = $prev }
    $json = $entry | ConvertTo-Json -Depth 6 -Compress
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($json)) | ForEach-Object { $_.ToString('x2') })
    $entry.Hash = $hash
    Add-Content -LiteralPath $Path -Value ($entry | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8
}

function Invoke-HSFHardenApply {
    <# Sauvegarde l'état actuel de chaque cible, puis applique. Renvoie la sauvegarde. #>
    param($Plan, [string] $BackupPath, [string] $JournalPath, [string] $SysmonSource)
    $saved = New-Object System.Collections.ArrayList
    foreach ($a in $Plan.Actions) {
        if ($a.Type -eq 'Registry') {
            $cur = & $script:RegGet $a.Path $a.Name
            [void]$saved.Add([ordered]@{ Type = 'Registry'; RuleId = $a.RuleId; Path = $a.Path; Name = $a.Name; Exists = $cur.Exists; Value = $cur.Value; Kind = $cur.Kind })
        } elseif ($a.Type -eq 'Install') {
            [void]$saved.Add([ordered]@{ Type = 'Install'; RuleId = $a.RuleId; Software = $a.Software; WasInstalled = [bool](& $script:SysmonInstalled) })
        } else {
            [void]$saved.Add([ordered]@{ Type = 'AuditPolicy'; RuleId = $a.RuleId; Guid = $a.Guid; Setting = (& $script:AuditGet $a.Guid) })
        }
    }
    $backup = [ordered]@{ Tool = 'Ataraxie'; Version = $script:HSFVersion; Host = $Plan.Host; Created = (Get-Date).ToString('o'); Entries = @($saved) }
    # La sauvegarde est écrite avant toute modification : sans elle, rien n'est appliqué.
    [System.IO.File]::WriteAllText($BackupPath, ($backup | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding $true))
    Write-HSFHardenJournal $JournalPath 'Harden.Backup' ('Sauvegarde : {0}' -f $BackupPath) @{ Entries = $saved.Count }
    $done = 0; $failed = 0
    foreach ($a in $Plan.Actions) {
        try {
            if ($a.Type -eq 'Registry') {
                $kind = 'DWord'
                & $script:RegSet $a.Path $a.Name $a.Value $kind
                Write-HSFHardenJournal $JournalPath 'Harden.Set' ('{0} : {1}\{2} = {3}' -f $a.RuleId, $a.Path, $a.Name, $a.Value) $null
            } elseif ($a.Type -eq 'Install') {
                # Sysmon présent mais désactivé : le réactiver relève de son administrateur, pas d'une réinstallation.
                if (& $script:SysmonInstalled) { throw 'Sysmon est déjà installé mais désactivé : à réactiver à la main' }
                & $script:SysmonInstall $SysmonSource
                Write-HSFHardenJournal $JournalPath 'Harden.Install' ('{0} : {1} installé' -f $a.RuleId, $a.Software) $null
            } else {
                & $script:AuditSet $a.Guid $a.Setting
                Write-HSFHardenJournal $JournalPath 'Harden.Set' ('{0} : audit {1} = {2}' -f $a.RuleId, $a.Subcategory, $a.Setting) $null
            }
            $done++
        } catch {
            $failed++
            Write-HSFHardenJournal $JournalPath 'Harden.Error' ('{0} : {1}' -f $a.RuleId, $_.Exception.Message) $null
            Write-Warning ('{0} non appliquée : {1}' -f $a.RuleId, $_.Exception.Message)
        }
    }
    return [ordered]@{ Applied = $done; Failed = $failed; Backup = $BackupPath }
}

function Invoke-HSFHardenRestore {
    <# Remet chaque valeur sauvegardée ; une valeur absente avant le durcissement est supprimée. #>
    param($Backup, [string] $JournalPath)
    $done = 0; $failed = 0
    foreach ($e in $Backup.Entries) {
        try {
            if ($e.Type -eq 'Registry') {
                if ($e.Exists) {
                    $kind = [string]$e.Kind; if (-not $kind) { $kind = 'DWord' }
                    & $script:RegSet $e.Path $e.Name $e.Value $kind
                } else { & $script:RegRemove $e.Path $e.Name }
                Write-HSFHardenJournal $JournalPath 'Harden.Restore' ('{0} : {1}\{2} restaurée' -f $e.RuleId, $e.Path, $e.Name) $null
            } elseif ($e.Type -eq 'Install') {
                # Un logiciel déjà présent avant le durcissement n'est jamais retiré.
                if (-not $e.WasInstalled) { & $script:SysmonUninstall; Write-HSFHardenJournal $JournalPath 'Harden.Restore' ('{0} : {1} désinstallé' -f $e.RuleId, $e.Software) $null }
            } else {
                & $script:AuditSet $e.Guid ([int]$e.Setting)
                Write-HSFHardenJournal $JournalPath 'Harden.Restore' ('{0} : audit {1} restauré ({2})' -f $e.RuleId, $e.Guid, $e.Setting) $null
            }
            $done++
        } catch {
            $failed++
            Write-HSFHardenJournal $JournalPath 'Harden.Error' ('{0} : {1}' -f $e.RuleId, $_.Exception.Message) $null
            Write-Warning ('{0} non restaurée : {1}' -f $e.RuleId, $_.Exception.Message)
        }
    }
    return [ordered]@{ Restored = $done; Failed = $failed }
}

#endregion

# Chargé par les tests (dot-sourcing) : fonctions seulement. Sans paramètre : l'aide.
if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if ($PSCmdlet.ParameterSetName -eq 'Help') { Get-Help $PSCommandPath; return }

function Test-HSFAdmin {
    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { return $false }
    return (New-Object System.Security.Principal.WindowsPrincipal ([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Confirm-HSF {
    param([string] $Question)
    if ($Force) { return $true }
    return ((Read-Host ('{0} Tapez OUI pour continuer' -f $Question)) -ceq 'OUI')
}

# --- Restauration
if ($PSCmdlet.ParameterSetName -eq 'Restore') {
    if (-not (Test-HSFAdmin)) { throw '[HSF.HARD.001] La restauration exige une session PowerShell en administrateur.' }
    $backup = Get-Content -LiteralPath $Restore -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($backup.Host -ne $env:COMPUTERNAME) { throw ('[HSF.HARD.002] Sauvegarde de {0}, machine actuelle {1} : restauration refusée.' -f $backup.Host, $env:COMPUTERNAME) }
    if (-not (Confirm-HSF ('Restaurer {0} réglages de {1} ?' -f @($backup.Entries).Count, $Restore))) { Write-Host 'Restauration abandonnée : rien n''a été modifié.'; return }
    $journal = Join-Path -Path (Split-Path -Path $Restore -Parent) -ChildPath 'harden-journal.jsonl'
    $r = Invoke-HSFHardenRestore -Backup $backup -JournalPath $journal
    Write-Host ('{0} réglages restaurés, {1} en échec. Relancez l''audit pour vérifier.' -f $r.Restored, $r.Failed)
    return
}

# --- Plan
if ([string]::IsNullOrWhiteSpace($CatalogPath)) { $CatalogPath = Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Rules') -ChildPath 'HSF.Windows.Rules.psd1' }
$catalog = Import-HSFHardenData -Path $CatalogPath
$results = Get-Content -LiteralPath $ResultsPath -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $HostName) { $HostName = $env:COMPUTERNAME }
$hostResult = @($results.Hosts | Where-Object { $_.Host.Name -eq $HostName })[0]
if ($null -eq $hostResult) { throw ('[HSF.HARD.003] {0} absent de {1} (hôtes : {2}).' -f $HostName, $ResultsPath, (@($results.Hosts | ForEach-Object { $_.Host.Name }) -join ', ')) }

$cats = @(); $incl = @(); $excl = @()
if ($PSCmdlet.ParameterSetName -eq 'All') { $Level = 'Maximal' }
if ($PSCmdlet.ParameterSetName -eq 'Selection') {
    $sel = Import-HSFHardenData -Path $SelectionPath
    $Level = 'Standard'; if ($sel.ContainsKey('Level') -and $sel.Level) { $Level = [string]$sel.Level }
    if (-not $script:LevelRank.ContainsKey($Level)) { throw ('[HSF.HARD.004] Niveau inconnu dans {0} : {1}' -f $SelectionPath, $Level) }
    if ($sel.ContainsKey('Categories')) { $cats = @($sel.Categories) }
    if ($sel.ContainsKey('Rules')) { $incl = @($sel.Rules) }
    if ($sel.ContainsKey('ExcludeRules')) { $excl = @($sel.ExcludeRules) }
}
$plan = New-HSFHardenPlan -Catalog $catalog -HostResult $hostResult -Level $Level -Categories $cats -IncludeRules $incl -ExcludeRules $excl

if (-not $OutputPath) { $OutputPath = Split-Path -Path (Resolve-Path -LiteralPath $ResultsPath).ProviderPath -Parent }
if (-not (Test-Path -LiteralPath $OutputPath)) { $null = New-Item -ItemType Directory -Path $OutputPath -Force }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$planPath = Join-Path -Path $OutputPath -ChildPath ('harden-plan-{0}.json' -f $stamp)
[System.IO.File]::WriteAllText($planPath, ($plan | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding $true))

Write-Host ('Durcissement de {0} ({1}), niveau {2} : {3} correction(s) automatique(s), {4} manuelle(s).' -f $plan.Host, $plan.Role, $plan.Level, @($plan.Actions).Count, @($plan.Manual).Count)
foreach ($a in $plan.Actions) {
    if ($a.Type -eq 'Registry') { Write-Host ('  {0}  {1}\{2} = {3}' -f $a.RuleId, $a.Path, $a.Name, $a.Value) }
    elseif ($a.Type -eq 'Install') { Write-Host ('  {0}  installation : {1}' -f $a.RuleId, $a.Software) }
    else { Write-Host ('  {0}  audit « {1} » : {2}' -f $a.RuleId, $a.Subcategory, @{ 1 = 'succès'; 2 = 'échec'; 3 = 'succès et échec' }[[int]$a.Setting]) }
}
if (@($plan.Manual).Count -gt 0) { Write-Host 'À corriger à la main (détail dans le plan) :'; foreach ($m in $plan.Manual) { Write-Host ('  {0}  {1}' -f $m.RuleId, $m.Title) } }
Write-Host ('Plan enregistré : {0}' -f $planPath)

if (-not $Apply) { Write-Host 'Aperçu seulement : rien n''a été modifié. Ajoutez -Apply pour appliquer.'; return }
if (@($plan.Actions).Count -eq 0) { Write-Host 'Aucune correction automatique à appliquer.'; return }
if ($plan.Host -ne $env:COMPUTERNAME) { throw ('[HSF.HARD.002] Le plan concerne {0}, la machine actuelle est {1} : application refusée.' -f $plan.Host, $env:COMPUTERNAME) }
if (-not (Test-HSFAdmin)) { throw '[HSF.HARD.001] L''application exige une session PowerShell en administrateur.' }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw '[HSF.HARD.005] Lancez PowerShell 64 bits : une session 32 bits écrirait dans la mauvaise vue du registre.' }
Write-Warning 'Certains réglages peuvent couper un accès (NTLM, Bureau à distance…). Testez d''abord sur une machine de test ; la sauvegarde permet de revenir en arrière.'
if (-not (Confirm-HSF ('Appliquer {0} correction(s) sur {1} ?' -f @($plan.Actions).Count, $plan.Host))) { Write-Host 'Abandon : rien n''a été modifié.'; return }
$journal = Join-Path -Path $OutputPath -ChildPath 'harden-journal.jsonl'
$backupPath = Join-Path -Path $OutputPath -ChildPath ('harden-backup-{0}.json' -f $stamp)
$res = Invoke-HSFHardenApply -Plan $plan -BackupPath $backupPath -JournalPath $journal -SysmonSource $SysmonPath
Write-Host ('{0} correction(s) appliquée(s), {1} en échec. Sauvegarde : {2}' -f $res.Applied, $res.Failed, $res.Backup)
Write-Host ('Pour revenir en arrière : .\Windows\Invoke-HSFWindowsHarden.ps1 -Restore "{0}"' -f $res.Backup)
Write-Host 'Relancez l''audit pour vérifier le résultat. Certains réglages demandent un redémarrage.'
