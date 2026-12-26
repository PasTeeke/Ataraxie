<#
.SYNOPSIS
    Ataraxie - durcissement Windows : corrige les écarts relevés par un audit, avec retour arrière.

.DESCRIPTION
    Part du results.json d'un audit (Invoke-HSFWindowsAudit.ps1) et corrige, sur cette machine, les règles
    en écart qui entrent dans le niveau ou la sélection choisis. Sans -Apply, rien n'est modifié : le plan est
    affiché et enregistré. Avec -Apply, chaque valeur d'origine est sauvegardée avant d'être changée ;
    -Restore remet ces valeurs.

    Corrigé automatiquement : valeurs de registre numériques, stratégie d'audit avancée, droits utilisateur
    (secedit), compte Invité, taille des journaux, Microsoft Defender (temps réel, règle ASR LSASS), pare-feu,
    spouleur sur les contrôleurs de domaine, exécution automatique et, au niveau Maximal, l'installation de
    Sysmon. Le reste (LAPS, administrateurs locaux, BitLocker, VBS…) figure au plan comme correction manuelle,
    avec la marche à suivre.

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

$script:HSFVersion = '1.2.0'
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

# Droits utilisateur : liste des SID d'un droit (stratégie effective, secedit) et écriture d'une liste.
$script:RightGet = {
    param([string] $Right)
    $cfg = Join-Path -Path $env:TEMP -ChildPath ('hsf-{0}.inf' -f [guid]::NewGuid())
    try {
        $null = & secedit.exe /export /cfg $cfg /areas USER_RIGHTS /quiet
        if ($LASTEXITCODE -ne 0) { throw ('Export secedit refusé (code {0})' -f $LASTEXITCODE) }
        foreach ($line in Get-Content -LiteralPath $cfg) {
            if ($line -notmatch ('^\s*{0}\s*=\s*(.*)$' -f [regex]::Escape($Right))) { continue }
            return @($Matches[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object {
                if ($_.StartsWith('*')) { $_.Substring(1) }
                else { try { (New-Object System.Security.Principal.NTAccount ($_)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $_ } }
            })
        }
        return @()
    } finally { Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue }
}
$script:RightSet = {
    param([string] $Right, [string[]] $Sids)
    $tmp = Join-Path -Path $env:TEMP -ChildPath ('hsf-{0}' -f [guid]::NewGuid())
    $inf = $tmp + '.inf'; $db = $tmp + '.sdb'; $log = $tmp + '.log'
    # Une liste vide (« Droit = ») retire le droit à tout le monde, comme la stratégie locale le permet.
    $value = (@($Sids) | Where-Object { $_ } | ForEach-Object { '*' + $_ }) -join ','
    $text = "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`n$Right = $value`r`n"
    try {
        [System.IO.File]::WriteAllText($inf, $text, [System.Text.Encoding]::Unicode)
        $null = & secedit.exe /configure /db $db /cfg $inf /areas USER_RIGHTS /log $log /quiet
        if ($LASTEXITCODE -ne 0) { throw ('secedit a refusé le droit {0} (code {1})' -f $Right, $LASTEXITCODE) }
    } finally { Remove-Item -LiteralPath $inf, $db, $log, ($tmp + '.jfm') -Force -ErrorAction SilentlyContinue }
}
# Corrections propres à un contrôle « Custom » : Get lit l'état (sauvegardé tel quel), Put le pose (valeur
# voulue, ou état sauvegardé au retour arrière), Want donne l'état voulu à partir de l'état lu. Les états
# multiples sont des listes de paires N (nom) / V (valeur), qui survivent au passage par JSON.
$script:AsrLsassId = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
$script:Fixers = @{
    GuestEnabled = @{
        Text = 'Compte Invité désactivé'
        Get  = { param($A) [bool](@(Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' })[0].Enabled) }
        Want = { param($A, $Cur) $false }
        Put  = { param($A, $State) $u = @(Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' })[0]; if ($State) { Enable-LocalUser -SID $u.SID } else { Disable-LocalUser -SID $u.SID } }
    }
    EventLogSizeKB = @{
        Text = 'Taille maximale des journaux'
        Get  = { param($A) @($A.Logs | ForEach-Object { [ordered]@{ N = $_; V = [int64](& $script:RegGet ('HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\{0}' -f $_) 'MaxSize').Value } }) }
        # On n'agrandit que les journaux trop petits.
        Want = { param($A, $Cur) @($Cur | ForEach-Object { [ordered]@{ N = $_.N; V = [Math]::Max([int64]$_.V, [int64]$A.MinKB * 1024) } }) }
        Put  = { param($A, $State) foreach ($p in @($State)) { $null = & wevtutil.exe sl $p.N ('/ms:{0}' -f $p.V); if ($LASTEXITCODE -ne 0) { throw ('wevtutil a refusé {0}' -f $p.N) } } }
    }
    DefenderRealtime = @{
        Text = 'Protection en temps réel de Microsoft Defender activée'
        Get  = { param($A) [bool](Get-MpPreference).DisableRealtimeMonitoring }
        Want = { param($A, $Cur) $false }
        Put  = { param($A, $State) Set-MpPreference -DisableRealtimeMonitoring ([bool]$State) }
    }
    AsrLsass = @{
        Text = 'Règle ASR « vol d''identifiants depuis LSASS » en mode blocage'
        Get  = { param($A) $p = Get-MpPreference; $i = [array]::IndexOf(@($p.AttackSurfaceReductionRules_Ids), $script:AsrLsassId); if ($i -ge 0) { [int]@($p.AttackSurfaceReductionRules_Actions)[$i] } else { $null } }
        Want = { param($A, $Cur) 1 }
        Put  = { param($A, $State) if ($null -eq $State) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $script:AsrLsassId } else { Add-MpPreference -AttackSurfaceReductionRules_Ids $script:AsrLsassId -AttackSurfaceReductionRules_Actions ([int]$State) } }
    }
    SpoolerDisabled = @{
        Text = 'Spouleur d''impression arrêté et désactivé'
        Get  = { param($A) $sv = Get-Service -Name Spooler; @([ordered]@{ N = 'StartType'; V = [string]$sv.StartType }, [ordered]@{ N = 'Status'; V = [string]$sv.Status }) }
        Want = { param($A, $Cur) @([ordered]@{ N = 'StartType'; V = 'Disabled' }, [ordered]@{ N = 'Status'; V = 'Stopped' }) }
        Put  = { param($A, $State)
            $st = @{}; foreach ($p in @($State)) { $st[$p.N] = $p.V }
            if ($st.Status -eq 'Stopped') { Stop-Service -Name Spooler -Force }
            Set-Service -Name Spooler -StartupType $st.StartType
            if ($st.Status -eq 'Running') { Start-Service -Name Spooler } }
    }
    FirewallEnabled = @{
        Text = 'Pare-feu actif sur les profils domaine, privé et public'
        Get  = { param($A) @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ N = [string]$_.Name; V = [string]$_.Enabled } }) }
        Want = { param($A, $Cur) @($Cur | ForEach-Object { [ordered]@{ N = $_.N; V = 'True' } }) }
        Put  = { param($A, $State) foreach ($p in @($State)) { Set-NetFirewallProfile -Name $p.N -Enabled $p.V } }
    }
    FirewallInboundBlock = @{
        Text = 'Pare-feu : connexions entrantes bloquées par défaut'
        Get  = { param($A) @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ N = [string]$_.Name; V = [string]$_.DefaultInboundAction } }) }
        Want = { param($A, $Cur) @($Cur | ForEach-Object { [ordered]@{ N = $_.N; V = 'Block' } }) }
        Put  = { param($A, $State) foreach ($p in @($State)) { Set-NetFirewallProfile -Name $p.N -DefaultInboundAction $p.V } }
    }
}

# Noms lisibles des SID les plus courants dans les droits utilisateur.
$script:SidNames = @{ 'S-1-5-113' = 'Compte local'; 'S-1-5-114' = 'Compte local administrateur'; 'S-1-5-32-544' = 'Administrateurs'; 'S-1-5-32-546' = 'Invités'; 'S-1-5-32-545' = 'Utilisateurs'; 'S-1-1-0' = 'Tout le monde'; 'S-1-5-11' = 'Utilisateurs authentifiés' }
function Get-HSFSidList { param([string[]] $Sids) (@($Sids) | ForEach-Object { $n = $script:SidNames[$_]; if ($n) { $n } else { $_ } }) -join ', ' }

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

# Valeurs de registre où Windows note un état (micrologiciel…) : les écrire ne changerait rien et fausserait
# l'audit. Ces règles restent des corrections manuelles.
$script:StateOnlyRules = @{ 'HSF-W-VBS-004' = 'Valeur d''état écrite par Windows : le Secure Boot s''active dans le micrologiciel (UEFI)' }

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

function Get-HSFRightTarget {
    <#
        Droit utilisateur à poser : « contains » ajoute l'union des SID exigés, « subsetof » réserve le droit à
        l'intersection des SID admis. Les deux mêlés : $null (correction manuelle).
    #>
    param([object[]] $Constraints)
    $ops = @($Constraints | ForEach-Object { [string]$_.Op } | Select-Object -Unique)
    if ($ops.Count -ne 1) { return $null }
    if ($ops[0] -eq 'contains') {
        return @{ Mode = 'Add'; Sids = @($Constraints | ForEach-Object { @($_.Value) } | Select-Object -Unique) }
    }
    if ($ops[0] -eq 'subsetof') {
        $allowed = @($Constraints[0].Value)
        foreach ($c in $Constraints) { $allowed = @($allowed | Where-Object { @($c.Value) -contains $_ }) }
        return @{ Mode = 'Restrict'; Sids = $allowed }
    }
    return $null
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
        if ($script:StateOnlyRules.ContainsKey($rule.Id)) {
            $why = $script:StateOnlyRules[$rule.Id]
        } elseif ($script:Installers.ContainsKey($rule.Id)) {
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
        } elseif ($rule.Check.Type -eq 'Custom' -and $rule.Check.Function -eq 'AutorunDisabled') {
            # Deux valeurs de registre, voulues ensemble.
            foreach ($nv in @(@('NoAutorun', 1), @('NoDriveTypeAutoRun', 255))) {
                $a = Copy-HSFDict $base
                $a.Type = 'Registry'; $a.Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; $a.Name = $nv[0]; $a.Value = $nv[1]
                [void]$actions.Add($a)
            }
        } elseif ($rule.Check.Type -eq 'Custom' -and $script:Fixers.ContainsKey([string]$rule.Check.Function)) {
            $a = Copy-HSFDict $base
            # Clés toujours présentes : le script tourne en mode strict, qui refuse une clé absente.
            $a.Type = 'Fix'; $a.Function = [string]$rule.Check.Function; $a.Text = $script:Fixers[$a.Function].Text; $a.Logs = $null; $a.MinKB = $null
            if ($a.Function -eq 'EventLogSizeKB') {
                $a.Logs = @('Security'); if ($rule.Check['Log'] -eq 'ApplicationSystem') { $a.Logs = @('Application', 'System') }
                $a.MinKB = Get-HSFHardenTarget $cons
                $a.Text = '{0} ({1}) : {2} Ko au moins' -f $a.Text, ($a.Logs -join ', '), $a.MinKB
                if ($null -eq $a.MinKB) { $why = 'Taille attendue contradictoire entre référentiels' }
            }
            if (-not $why) { [void]$actions.Add($a) }
        } elseif ($rule.Check.Type -eq 'UserRight') {
            $t = Get-HSFRightTarget $cons
            if ($null -eq $t) { $why = 'Exigences contradictoires entre référentiels pour ce droit' }
            else {
                $a = Copy-HSFDict $base
                $a.Type = 'UserRight'; $a.Right = [string]$rule.Check.Right; $a.Mode = $t.Mode; $a.Sids = @($t.Sids)
                [void]$actions.Add($a)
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
        } elseif ($a.Type -eq 'Fix') {
            [void]$saved.Add([ordered]@{ Type = 'Fix'; RuleId = $a.RuleId; Function = $a.Function; Logs = $a.Logs; State = (& $script:Fixers[$a.Function].Get $a) })
        } elseif ($a.Type -eq 'UserRight') {
            [void]$saved.Add([ordered]@{ Type = 'UserRight'; RuleId = $a.RuleId; Right = $a.Right; Sids = @(& $script:RightGet $a.Right) })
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
            } elseif ($a.Type -eq 'Fix') {
                $fx = $script:Fixers[$a.Function]
                & $fx.Put $a (& $fx.Want $a (& $fx.Get $a))
                Write-HSFHardenJournal $JournalPath 'Harden.Set' ('{0} : {1}' -f $a.RuleId, $a.Text) $null
            } elseif ($a.Type -eq 'UserRight') {
                $cur = @(& $script:RightGet $a.Right)
                if ($a.Mode -eq 'Add') { $new = @(@($cur) + @($a.Sids) | Where-Object { $_ } | Select-Object -Unique) }
                else { $new = @($cur | Where-Object { @($a.Sids) -contains $_ }) }
                & $script:RightSet $a.Right $new
                Write-HSFHardenJournal $JournalPath 'Harden.Set' ('{0} : droit {1} = {2}' -f $a.RuleId, $a.Right, (@($new) -join ',')) $null
            } elseif ($a.Type -eq 'Install') {
                # Sysmon présent mais désactivé : le réactiver relève de son administrateur, pas d'une réinstallation.
                if (& $script:SysmonInstalled) { throw 'Sysmon est déjà installé mais désactivé : à réactiver à la main' }
                & $script:SysmonInstall $SysmonSource
                Write-HSFHardenJournal $JournalPath 'Harden.Install' ('{0} : {1} installé' -f $a.RuleId, $a.Software) $null
            } else {
                & $script:AuditSet $a.Guid $a.Setting
                Write-HSFHardenJournal $JournalPath 'Harden.Set' ('{0} : audit {1} = {2}' -f $a.RuleId, $a.Subcategory, $a.Setting) $null
            }
            $a.Status = 'Applied'
            $done++
        } catch {
            $failed++
            $a.Status = 'Failed'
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
            } elseif ($e.Type -eq 'Fix') {
                & $script:Fixers[[string]$e.Function].Put $e $e.State
                Write-HSFHardenJournal $JournalPath 'Harden.Restore' ('{0} : état d''origine remis ({1})' -f $e.RuleId, $e.Function) $null
            } elseif ($e.Type -eq 'UserRight') {
                & $script:RightSet $e.Right @($e.Sids)
                Write-HSFHardenJournal $JournalPath 'Harden.Restore' ('{0} : droit {1} restauré' -f $e.RuleId, $e.Right) $null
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

# Réponse de confirmation acceptée : o, oui, y ou yes, quelle que soit la casse.
function Test-HSFYes { param([AllowNull()] [string] $Answer) return ([string]$Answer).Trim() -match '^(o|oui|y|yes)$' }

#region Rapport HTML --------------------------------------------------------------------------

function Write-HSFHardenReport {
    <#
        Rapport du durcissement : corrections automatiques par famille (prévues ou appliquées), commande de
        retour arrière, puis liste à cocher des corrections manuelles, des plus graves aux moins graves.
    #>
    param($Plan, $Catalog, [string] $Path, [string] $BackupPath)
    $e = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $applied = -not [string]::IsNullOrEmpty($BackupPath)
    $names = @{ Essentiel = 'Essentiel'; Standard = 'Standard'; Renforce = 'Renforcé'; Eleve = 'Élevé'; Maximal = 'Maximal' }
    $roles = @{ Workstation = 'Poste'; MemberServer = 'Serveur membre'; DomainController = 'Contrôleur de domaine' }
    $acts = @($Plan.Actions); $man = @($Plan.Manual)
    $ok = @($acts | Where-Object { $_.Contains('Status') -and $_.Status -eq 'Applied' }).Count
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">')
    [void]$sb.AppendFormat('<title>Ataraxie - durcissement de {0}</title>', (& $e $Plan.Host)).Append($script:HardenCss)
    [void]$sb.Append('</head><body><div class="temper" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span></div>')
    $role = $roles[[string]$Plan.Role]; if (-not $role) { $role = [string]$Plan.Role }
    $when = 'Aperçu préparé'; if ($applied) { $when = 'Durcissement appliqué' }
    [void]$sb.AppendFormat('<header><p class="product">Ataraxie</p><h1>Durcissement de {0}</h1><p class="ctx">{1}. {2} le {3}.</p></header><main>', (& $e $Plan.Host), (& $e $role), $when, (Get-Date -Format 'dd/MM/yyyy à HH:mm'))
    [void]$sb.AppendFormat('<section aria-labelledby="b"><h2 id="b">En bref</h2><div class="brief-grid"><div><p class="k">Niveau</p><p class="v"><span class="chip" style="--c:var(--t-{0})"></span>{1}</p></div>', ([string]$Plan.Level).ToLower(), $names[[string]$Plan.Level])
    if ($applied) { [void]$sb.AppendFormat('<div><p class="k">Corrections appliquées</p><p class="v"><b>{0}</b> sur {1}</p><p class="note">{2} non appliquée(s), détail au journal.</p></div>', $ok, $acts.Count, ($acts.Count - $ok)) }
    else { [void]$sb.AppendFormat('<div><p class="k">Corrections automatiques prévues</p><p class="v"><b>{0}</b></p><p class="note">Rien n''a été modifié : relancez avec -Apply.</p></div>', $acts.Count) }
    [void]$sb.AppendFormat('<div><p class="k">À faire à la main</p><p class="v"><b>{0}</b></p><p class="note">Liste à cocher en fin de rapport.</p></div></div></section>', $man.Count)
    if ($applied) { [void]$sb.AppendFormat('<section class="undo"><h2>Revenir en arrière</h2><p>Chaque valeur modifiée a été sauvegardée. Pour tout remettre comme avant, dans PowerShell en administrateur :</p><pre>.\Windows\Invoke-HSFWindowsHarden.ps1 -Restore "{0}"</pre></section>', (& $e $BackupPath)) }
    [void]$sb.Append('<section><h2>Ce que l''outil corrige</h2>')
    if ($acts.Count -eq 0) { [void]$sb.Append('<p>Aucune correction automatique pour ce niveau et cette sélection.</p>') }
    $audit = @{ 1 = 'succès'; 2 = 'échec'; 3 = 'succès et échec' }
    foreach ($cat in $Catalog.CategoryOrder) {
        $rows = @($acts | Where-Object { $_.Category -eq $cat })
        if ($rows.Count -eq 0) { continue }
        [void]$sb.AppendFormat('<h3>{0} <small>({1})</small></h3><table class="acts"><colgroup><col class="c1"><col class="c2"><col class="c3"><col class="c4"></colgroup><tr><th>Règle</th><th>Gravité</th><th>Changement</th><th>Statut</th></tr>', (& $e $Catalog.Categories[$cat]), $rows.Count)
        foreach ($a in $rows) {
            switch ([string]$a.Type) {
                'Registry' { $chg = 'Registre <code>{0}\{1}</code> = {2}' -f (& $e $a.Path), (& $e $a.Name), $a.Value }
                'AuditPolicy' { $chg = 'Audit « {0} » : {1}' -f (& $e $a.Subcategory), $audit[[int]$a.Setting] }
                'Fix' { $chg = & $e $a.Text }
                'UserRight' { if ($a.Mode -eq 'Add') { $chg = 'Droit <code>{0}</code> : ajouter {1}' -f $a.Right, (& $e (Get-HSFSidList $a.Sids)) } else { $chg = 'Droit <code>{0}</code> réservé à : {1}' -f $a.Right, (& $e (Get-HSFSidList $a.Sids)) } }
                default { $chg = 'Installation de {0}' -f (& $e $a.Software) }
            }
            $st = 'Prévue'; $cls = 'plan'
            if ($applied) { if ($a.Contains('Status') -and $a.Status -eq 'Applied') { $st = 'Appliquée'; $cls = 'ok' } else { $st = 'Non appliquée'; $cls = 'ko' } }
            [void]$sb.AppendFormat('<tr><td>{0}<br><small>{1}</small></td><td>{2}</td><td>{3}</td><td class="st {4}">{5}</td></tr>', (& $e $a.Title), ($a.RuleId -replace '^HSF-W-', ''), $a.Severity, $chg, $cls, $st)
        }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append('</section><section><h2>À faire à la main</h2><p class="lead">L''outil ne touche pas à ces points : ils dépendent trop de chaque machine ou risquent de couper un accès. Cochez-les au fur et à mesure, puis relancez l''audit.</p>')
    if ($man.Count -eq 0) { [void]$sb.Append('<p>Rien à faire à la main.</p>') } else { [void]$sb.Append('<ol class="todo">') }
    foreach ($sev in 'Critical', 'High', 'Medium', 'Low', 'Info') {
        foreach ($m in @($man | Where-Object { $_.Severity -eq $sev })) {
            $risk = ''; if ($m.Risks -and [string]$m.Risks -notmatch '^Aucun') { $risk = '<p><b>Attention :</b> {0}</p>' -f (& $e $m.Risks) }
            $why = ''; if ([string]$m.Reason -notmatch '^Correction non automatisée') { $why = '<p class="why">Non automatisé : {0}.</p>' -f (& $e $m.Reason) }
            [void]$sb.AppendFormat('<li><span class="box" aria-hidden="true"></span><div><p class="t">{0} <small>{1}, gravité {2}</small></p><p><b>Comment :</b> {3}</p>{4}{5}</div></li>', (& $e $m.Title), ($m.RuleId -replace '^HSF-W-', ''), $sev, (& $e $m.Remediation), $risk, $why)
        }
    }
    if ($man.Count -gt 0) { [void]$sb.Append('</ol>') }
    [void]$sb.Append('</section></main></body></html>')
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding $true))
}

$script:HardenCss = @'
<style>
:root{--bg:#eef1f3;--surface:#fff;--ink:#17222b;--muted:#55636e;--line:#c9d1d7;--focus:#2f5da8;--ok:#1f6b45;--ko:#a3261e;--t-essentiel:#e3c56b;--t-standard:#b9824a;--t-renforce:#7a4a8c;--t-eleve:#2f5da8;--t-maximal:#22384f;--font:"Segoe UI Variable Text","Segoe UI","SF Pro Text",-apple-system,Cantarell,"Noto Sans",Ubuntu,sans-serif;--font-display:"Segoe UI Variable Display","Segoe UI","SF Pro Display",-apple-system,Cantarell,"Noto Sans",sans-serif;--mono:ui-monospace,"Cascadia Mono",Consolas,"DejaVu Sans Mono",monospace}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 var(--font);color:var(--ink);background:var(--bg)}:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.temper{display:grid;grid-template-columns:repeat(5,1fr);height:8px}.temper span:nth-child(1){background:var(--t-essentiel)}.temper span:nth-child(2){background:var(--t-standard)}.temper span:nth-child(3){background:var(--t-renforce)}.temper span:nth-child(4){background:var(--t-eleve)}.temper span:nth-child(5){background:var(--t-maximal)}
header{background:var(--ink);color:#fff;padding:22px 32px 24px}header .product{margin:0 0 2px;color:#c3ccd3;font-weight:600}header h1{margin:0 0 6px;font:650 1.75rem/1.2 var(--font-display)}header .ctx{margin:0;color:#dfe6eb;max-width:80ch}
main{max-width:1180px;margin:0 auto;padding:8px 32px 48px}section{border-top:2px solid var(--ink);padding:18px 0 22px;margin-top:24px}
h2{font:650 1.25rem/1.3 var(--font-display);margin:0 0 12px}h3{font:650 1.0625rem/1.3 var(--font-display);margin:18px 0 8px}small{color:var(--muted);font-weight:400}code,pre{font-family:var(--mono);font-size:.875em}
.brief-grid{display:grid;grid-template-columns:repeat(3,1fr);background:var(--surface);border:1px solid var(--line)}.brief-grid>div{padding:16px 18px;border-left:1px solid var(--line)}.brief-grid>div:first-child{border-left:0}
.k{margin:0;color:var(--muted);font-size:.875rem}.v{margin:4px 0 0;font-size:1.0625rem}.v b{font:650 1.75rem/1.1 var(--font-display)}.note{margin:6px 0 0;color:var(--muted);font-size:.8125rem}
.chip{display:inline-block;width:14px;height:14px;background:var(--c);border:1px solid rgba(0,0,0,.25);vertical-align:-1px;margin-right:8px}
table{border-collapse:collapse;width:100%;background:var(--surface)}th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}th{background:#dde3e7;font-weight:650}
.acts{table-layout:fixed}.acts .c1{width:36%}.acts .c2{width:11%}.acts .c3{width:38%}.acts .c4{width:15%}td code{overflow-wrap:anywhere}
.st{font-weight:650;white-space:nowrap}.st.ok{color:var(--ok)}.st.ko{color:var(--ko)}.st.plan{color:var(--muted)}
section.undo{background:#e6edf6;border-top-color:var(--focus);padding:16px 18px}pre{background:var(--ink);color:#e9eef2;padding:12px 14px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}
.lead{max-width:80ch}.todo{list-style:none;margin:0;padding:0;counter-reset:t}.todo li{display:flex;gap:14px;background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--ink);padding:14px 16px;margin-bottom:10px;break-inside:avoid}
.todo li>div{min-width:0;overflow-wrap:anywhere}.todo .box{flex:0 0 20px;height:20px;border:2px solid var(--ink);margin-top:2px}.todo p{margin:0 0 6px;max-width:80ch}.todo .t{font-weight:650}.todo .why{color:var(--muted);font-size:.8125rem;margin:0}
@media (max-width:820px){header{padding:18px 16px}main{padding:4px 16px 40px}.brief-grid{grid-template-columns:1fr}.brief-grid>div{border-left:0;border-top:1px solid var(--line)}.brief-grid>div:first-child{border-top:0}table{display:block;overflow-x:auto}}
@media print{body{background:#fff}header{color:#000;background:#fff;border-bottom:2px solid #000}header .product,header .ctx{color:#333}pre{background:#fff;color:#000;border:1px solid #000}}
</style>
'@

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
    return (Test-HSFYes (Read-Host ('{0} Répondez oui pour continuer (o, oui, y, yes)' -f $Question)))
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
    elseif ($a.Type -eq 'Fix') { Write-Host ('  {0}  {1}' -f $a.RuleId, $a.Text) }
    elseif ($a.Type -eq 'UserRight') { $verb = 'ajouter'; if ($a.Mode -ne 'Add') { $verb = 'réservé à' }; Write-Host ('  {0}  droit {1} : {2} {3}' -f $a.RuleId, $a.Right, $verb, (Get-HSFSidList $a.Sids)) }
    else { Write-Host ('  {0}  audit « {1} » : {2}' -f $a.RuleId, $a.Subcategory, @{ 1 = 'succès'; 2 = 'échec'; 3 = 'succès et échec' }[[int]$a.Setting]) }
}
if (@($plan.Manual).Count -gt 0) { Write-Host 'À corriger à la main (détail dans le plan) :'; foreach ($m in $plan.Manual) { Write-Host ('  {0}  {1}' -f $m.RuleId, $m.Title) } }
$reportPath = Join-Path -Path $OutputPath -ChildPath ('harden-report-{0}.html' -f $stamp)
Write-HSFHardenReport -Plan $plan -Catalog $catalog -Path $reportPath
Write-Host ('Plan enregistré : {0} (rapport : {1})' -f $planPath, $reportPath)

if (-not $Apply) { Write-Host 'Aperçu seulement : rien n''a été modifié. Ajoutez -Apply pour appliquer.'; return }
if (@($plan.Actions).Count -eq 0) { Write-Host 'Aucune correction automatique à appliquer.'; return }
if ($plan.Host -ne $env:COMPUTERNAME) { throw ('[HSF.HARD.002] Le plan concerne {0}, la machine actuelle est {1} : application refusée.' -f $plan.Host, $env:COMPUTERNAME) }
if (-not (Test-HSFAdmin)) { throw '[HSF.HARD.001] L''application exige une session PowerShell en administrateur.' }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw '[HSF.HARD.005] Lancez PowerShell 64 bits : une session 32 bits écrirait dans la mauvaise vue du registre.' }
Write-Warning 'Certains réglages peuvent couper un accès (NTLM, Bureau à distance, pare-feu…). Testez d''abord sur une machine de test ; la sauvegarde permet de revenir en arrière.'
if (-not (Confirm-HSF ('Appliquer {0} correction(s) sur {1} ?' -f @($plan.Actions).Count, $plan.Host))) { Write-Host 'Abandon : rien n''a été modifié.'; return }
$journal = Join-Path -Path $OutputPath -ChildPath 'harden-journal.jsonl'
$backupPath = Join-Path -Path $OutputPath -ChildPath ('harden-backup-{0}.json' -f $stamp)
$res = Invoke-HSFHardenApply -Plan $plan -BackupPath $backupPath -JournalPath $journal -SysmonSource $SysmonPath
Write-HSFHardenReport -Plan $plan -Catalog $catalog -Path $reportPath -BackupPath $res.Backup
Write-Host ('{0} correction(s) appliquée(s), {1} en échec. Sauvegarde : {2}' -f $res.Applied, $res.Failed, $res.Backup)
Write-Host ('Rapport : {0}' -f $reportPath)
Write-Host ('Pour revenir en arrière : .\Windows\Invoke-HSFWindowsHarden.ps1 -Restore "{0}"' -f $res.Backup)
Write-Host 'Relancez l''audit pour vérifier le résultat. Certains réglages demandent un redémarrage.'
