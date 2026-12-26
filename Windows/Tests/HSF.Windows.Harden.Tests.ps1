#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.3.0' }
<#
    Tests Pester du durcissement Windows (Invoke-HSFWindowsHarden.ps1). Le plan est calculé à partir de
    l'audit des instantanés de test ; l'application et la restauration passent par un registre et une
    stratégie d'audit simulés en mémoire : rien n'est modifié sur la machine qui lance les tests.
#>

BeforeAll {
    # Chargé d'abord : le script définit ses paramètres dans cette portée.
    $hardenScript = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'Invoke-HSFWindowsHarden.ps1'
    . $hardenScript
    # Même mode strict que le script lancé pour de vrai : une clé absente lue par erreur fait échouer le test.
    Set-StrictMode -Version 2.0
    $script:WinRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:Audit = Join-Path -Path $WinRoot -ChildPath 'Invoke-HSFWindowsAudit.ps1'
    $script:Harden = Join-Path -Path $WinRoot -ChildPath 'Invoke-HSFWindowsHarden.ps1'
    $script:Catalog = Join-Path -Path (Join-Path -Path $WinRoot -ChildPath 'Rules') -ChildPath 'HSF.Windows.Rules.psd1'
    $script:Fixtures = Join-Path -Path $PSScriptRoot -ChildPath 'Fixtures'
    $script:AuditOut = Join-Path -Path $TestDrive -ChildPath 'audit'
    $null = & $Audit -FromSnapshot $Fixtures -OutputPath $AuditOut 6>$null
    $script:ResPath = Join-Path -Path $AuditOut -ChildPath 'results.json'
    $script:Results = Get-Content -LiteralPath $ResPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:Cat = Import-HSFHardenData -Path $Catalog
    function Get-Host { param([string] $Name) return @($script:Results.Hosts | Where-Object { $_.Host.Name -eq $Name })[0] }
    function New-Plan { param([string] $HostN, [string] $Lvl, [string[]] $Cats = @(), [string[]] $Inc = @(), [string[]] $Exc = @())
        return New-HSFHardenPlan -Catalog $script:Cat -HostResult (Get-Host $HostN) -Level $Lvl -Categories $Cats -IncludeRules $Inc -ExcludeRules $Exc }
}

Describe 'Valeur à poser' {
    It 'retient la valeur commune des référentiels' { Get-HSFHardenTarget @(@{ Op = 'eq'; Value = 1 }, @{ Op = 'eq'; Value = 1 }) | Should -Be 1 }
    It 'prend la plus exigeante pour un minimum' { Get-HSFHardenTarget @(@{ Op = 'ge'; Value = 14 }, @{ Op = 'ge'; Value = 15 }) | Should -Be 15 }
    It 'prend la plus exigeante pour un maximum' { Get-HSFHardenTarget @(@{ Op = 'le'; Value = 30 }, @{ Op = 'le'; Value = 15 }) | Should -Be 15 }
    It 'concilie égalité et minimum' { Get-HSFHardenTarget @(@{ Op = 'eq'; Value = 20 }, @{ Op = 'ge'; Value = 15 }) | Should -Be 20 }
    It 'renonce si les référentiels se contredisent' { Get-HSFHardenTarget @(@{ Op = 'eq'; Value = 1 }, @{ Op = 'eq'; Value = 2 }) | Should -BeNullOrEmpty }
    It 'renonce si la valeur n''est pas numérique' { Get-HSFHardenTarget @(@{ Op = 'eq'; Value = 'O:BAG' }) | Should -BeNullOrEmpty }
    It 'droit : ajoute l''union des SID exigés' {
        $t = Get-HSFRightTarget @(@{ Op = 'contains'; Value = @('S-1-5-114') }, @{ Op = 'contains'; Value = @('S-1-5-32-546', 'S-1-5-113') })
        $t.Mode | Should -Be 'Add'
        @($t.Sids | Sort-Object) | Should -Be @('S-1-5-113', 'S-1-5-114', 'S-1-5-32-546')
    }
    It 'droit : réserve à l''intersection des SID admis' {
        $t = Get-HSFRightTarget @(@{ Op = 'subsetof'; Value = @('S-1-5-32-544', 'S-1-5-19') }, @{ Op = 'subsetof'; Value = @('S-1-5-32-544') })
        $t.Mode | Should -Be 'Restrict'
        @($t.Sids) | Should -Be @('S-1-5-32-544')
    }
    It 'droit : renonce si les exigences sont de nature différente' {
        Get-HSFRightTarget @(@{ Op = 'contains'; Value = @('S-1-5-114') }, @{ Op = 'subsetof'; Value = @('S-1-5-32-544') }) | Should -BeNullOrEmpty
    }
}

Describe 'Plan de durcissement' {
    BeforeAll {
        $script:Std = New-Plan 'PC-0042' 'Standard'
        $script:Max = New-Plan 'PC-0042' 'Maximal'
        $script:Ess = New-Plan 'PC-0042' 'Essentiel'
    }
    It 'propose des corrections automatiques et manuelles' {
        @($Std.Actions).Count | Should -BeGreaterThan 0
        @($Std.Manual).Count | Should -BeGreaterThan 0
    }
    It 'ne corrige automatiquement que les types connus' {
        @($Max.Actions | Where-Object { $_.Type -notin 'Registry', 'AuditPolicy', 'UserRight', 'Fix', 'Install' }).Count | Should -Be 0
    }
    It 'corrige les contrôles « Custom » pris en charge' {
        $fix = @($Std.Actions | Where-Object { $_.Type -eq 'Fix' } | ForEach-Object { $_.RuleId -replace '^HSF-W-', '' } | Sort-Object)
        $fix | Should -Be @('ADM-008', 'DEF-001', 'DEF-002', 'LOG-003', 'LOG-004', 'SYS-005', 'SYS-006')
        $sec = @($Std.Actions | Where-Object { $_.RuleId -eq 'HSF-W-LOG-003' })[0]
        @($sec.Logs) | Should -Be @('Security')
        $sec.MinKB | Should -BeGreaterOrEqual 196608
        @($Std.Actions | Where-Object { $_.RuleId -eq 'HSF-W-SYS-007' -and $_.Type -eq 'Registry' }).Count | Should -Be 2
        @((New-Plan 'DC01' 'Standard').Actions | Where-Object { $_.RuleId -eq 'HSF-W-SYS-003' -and $_.Function -eq 'SpoolerDisabled' }).Count | Should -Be 1
        @($Std.Manual | Where-Object { $_.RuleId -in 'HSF-W-LAPS-001', 'HSF-W-SYS-004', 'HSF-W-VBS-001' }).Count | Should -BeGreaterThan 0
    }
    It 'n''écrit jamais une valeur d''état (Secure Boot) : correction manuelle' {
        $p = New-HSFHardenPlan -Catalog $script:Cat -HostResult ([pscustomobject]@{ Host = [pscustomobject]@{ Name = 'X'; Role = 'Workstation' }; Findings = @([pscustomobject]@{ RuleId = 'HSF-W-VBS-004'; Status = 'NonCompliant' }) }) -Level Standard -Categories @() -IncludeRules @() -ExcludeRules @()
        @($p.Actions).Count | Should -Be 0
        @($p.Manual)[0].Reason | Should -Match 'UEFI'
    }
    It 'corrige les droits utilisateur selon le rôle de la machine' {
        $deny = @($Std.Actions | Where-Object { $_.RuleId -eq 'HSF-W-ADM-006' })[0]
        $deny.Type | Should -Be 'UserRight'
        $deny.Right | Should -Be 'SeDenyNetworkLogonRight'
        $deny.Mode | Should -Be 'Add'
        $deny.Sids | Should -Contain 'S-1-5-113'
        $deny.Sids | Should -Contain 'S-1-5-32-546'
        $dbg = @($Std.Actions | Where-Object { $_.RuleId -eq 'HSF-W-ADM-010' })[0]
        $dbg.Mode | Should -Be 'Restrict'
        @($dbg.Sids) | Should -Be @('S-1-5-32-544')
    }
    It 'installe Sysmon au niveau Maximal, sans toucher au registre du service' {
        @($Max.Actions | Where-Object { $_.RuleId -eq 'HSF-W-LOG-007' -and $_.Type -eq 'Install' -and $_.Software -eq 'Sysmon' }).Count | Should -Be 1
        @($Max.Actions | Where-Object { $_.Type -eq 'Registry' -and $_.Path -like '*SysmonDrv*' }).Count | Should -Be 0
        @($Std.Actions + $Std.Manual | Where-Object { $_.RuleId -eq 'HSF-W-LOG-007' }).Count | Should -Be 0
    }
    It 'ne retient que des règles en écart à l''audit' {
        $nc = @((Get-Host 'PC-0042').Findings | Where-Object { $_.Status -eq 'NonCompliant' } | ForEach-Object { $_.RuleId })
        @($Max.Actions + $Max.Manual | Where-Object { $nc -notcontains $_.RuleId }).Count | Should -Be 0
    }
    It 'réserve les ajouts de durcissement au niveau Maximal' {
        @($Std.Actions + $Std.Manual | Where-Object { $_.RuleId -eq 'HSF-W-NTLM-005' }).Count | Should -Be 0
        @($Max.Actions | Where-Object { $_.RuleId -eq 'HSF-W-NTLM-005' -and $_.Value -eq 2 }).Count | Should -Be 1
    }
    It 'Essentiel ne garde que les écarts High et Critical' {
        @($Ess.Actions + $Ess.Manual | Where-Object { $_.Severity -notin 'High', 'Critical' }).Count | Should -Be 0
        @($Ess.Actions).Count | Should -BeLessThan @($Std.Actions).Count
    }
    It 'un niveau plus haut ne corrige jamais moins' {
        @($Max.Actions).Count | Should -BeGreaterOrEqual @($Std.Actions).Count
    }
    It 'respecte les familles, les règles nommées et les exclusions' {
        $p = New-Plan 'PC-0042' 'Maximal' -Cats @('SMB')
        @($p.Actions + $p.Manual | Where-Object { $_.Category -ne 'SMB' }).Count | Should -Be 0
        $first = @($Max.Actions)[0].RuleId
        $q = New-Plan 'PC-0042' 'Maximal' -Exc @($first)
        @($q.Actions | Where-Object { $_.RuleId -eq $first }).Count | Should -Be 0
    }
    It 'règle la stratégie d''audit selon les référentiels' {
        @($Max.Actions | Where-Object { $_.Type -eq 'AuditPolicy' -and ($_.Setting -lt 1 -or $_.Setting -gt 3) }).Count | Should -Be 0
    }
}

Describe 'Application et retour arrière (registre simulé)' {
    BeforeAll {
        $script:Store = @{}
        $script:Audits = @{}
        $script:RegGet = { param($Path, $Name) $k = "$Path|$Name"; if ($script:Store.ContainsKey($k)) { @{ Exists = $true; Value = $script:Store[$k].Value; Kind = $script:Store[$k].Kind } } else { @{ Exists = $false; Value = $null; Kind = '' } } }
        $script:RegSet = { param($Path, $Name, $Value, $Kind) $script:Store["$Path|$Name"] = @{ Value = $Value; Kind = $Kind } }
        $script:RegRemove = { param($Path, $Name) $script:Store.Remove("$Path|$Name") }
        $script:AuditGet = { param($Guid) if ($script:Audits.ContainsKey($Guid)) { $script:Audits[$Guid] } else { 0 } }
        $script:AuditSet = { param($Guid, $Setting) $script:Audits[$Guid] = $Setting }
        $script:Sysmon = @{ Installed = $false; Source = $null; Uninstalled = 0 }
        $script:SysmonInstalled = { $script:Sysmon.Installed }
        $script:SysmonInstall = { param($Source) $script:Sysmon.Source = $Source; $script:Sysmon.Installed = $true }
        $script:SysmonUninstall = { $script:Sysmon.Uninstalled++; $script:Sysmon.Installed = $false }
        # Droits d'avant : déboguer accordé aussi à un compte local, refus réseau vide.
        $script:Rights = @{ SeDebugPrivilege = @('S-1-5-32-544', 'S-1-5-21-4000-5000-6000-1001') }
        $script:RightGet = { param($Right) if ($script:Rights.ContainsKey($Right)) { @($script:Rights[$Right]) } else { @() } }
        $script:RightSet = { param($Right, $Sids) $script:Rights[$Right] = @($Sids) }
        # État simulé de chaque correction « Custom », par contrôle et journaux visés.
        $script:FixCur = @{
            'GuestEnabled|' = $true; 'DefenderRealtime|' = $true; 'AsrLsass|' = $null
            'EventLogSizeKB|Security' = @(@{ N = 'Security'; V = 20971520 })
            'EventLogSizeKB|Application,System' = @(@{ N = 'Application'; V = 20971520 }, @{ N = 'System'; V = 67108864 })
            'FirewallEnabled|' = @(@{ N = 'Domain'; V = 'True' }, @{ N = 'Private'; V = 'False' }, @{ N = 'Public'; V = 'False' })
            'FirewallInboundBlock|' = @(@{ N = 'Domain'; V = 'Block' }, @{ N = 'Private'; V = 'Allow' }, @{ N = 'Public'; V = 'Allow' })
        }
        foreach ($fn in @($script:Fixers.Keys)) {
            $script:Fixers[$fn].Get = { param($A) $script:FixCur['{0}|{1}' -f $A.Function, (@($A.Logs) -join ',')] }
            $script:Fixers[$fn].Put = { param($A, $State) $script:FixCur['{0}|{1}' -f $A.Function, (@($A.Logs) -join ',')] = $State }
        }
        $script:Plan = New-Plan 'PC-0042' 'Maximal'
        $reg = @($Plan.Actions | Where-Object { $_.Type -eq 'Registry' })
        # Une valeur existait déjà (type chaîne), les autres étaient absentes.
        $script:Pre = $reg[0]
        $Store["$($Pre.Path)|$($Pre.Name)"] = @{ Value = '7'; Kind = 'String' }
        $script:Backup = Join-Path -Path $TestDrive -ChildPath 'backup.json'
        $script:Journal = Join-Path -Path $TestDrive -ChildPath 'journal.jsonl'
        $script:Res = Invoke-HSFHardenApply -Plan $Plan -BackupPath $Backup -JournalPath $Journal -SysmonSource 'C:\dl\Sysmon.zip'
    }
    It 'pose l''état voulu des contrôles « Custom »' {
        $FixCur['GuestEnabled|'] | Should -BeFalse
        $FixCur['DefenderRealtime|'] | Should -BeFalse
        $FixCur['AsrLsass|'] | Should -Be 1
        @($FixCur['FirewallEnabled|'] | Where-Object { $_.V -ne 'True' }).Count | Should -Be 0
        @($FixCur['FirewallInboundBlock|'] | Where-Object { $_.V -ne 'Block' }).Count | Should -Be 0
        @($FixCur['EventLogSizeKB|Security'])[0].V | Should -BeGreaterOrEqual (196608 * 1024)
        # Un journal déjà plus grand que le minimum n'est pas réduit.
        @($FixCur['EventLogSizeKB|Application,System'] | Where-Object { $_.N -eq 'System' })[0].V | Should -Be 67108864
    }
    It 'ajoute les SID exigés et retire les comptes non admis' {
        $Rights.SeDenyNetworkLogonRight | Should -Contain 'S-1-5-113'
        @($Rights.SeDebugPrivilege) | Should -Be @('S-1-5-32-544')
    }
    It 'installe Sysmon depuis la source fournie et note qu''il était absent' {
        $Sysmon.Installed | Should -BeTrue
        $Sysmon.Source | Should -Be 'C:\dl\Sysmon.zip'
        $b = Get-Content -LiteralPath $Backup -Raw -Encoding UTF8 | ConvertFrom-Json
        @($b.Entries | Where-Object { $_.Type -eq 'Install' -and $_.WasInstalled -eq $false }).Count | Should -Be 1
    }
    It 'applique toutes les corrections' {
        $Res.Failed | Should -Be 0
        $Res.Applied | Should -Be @($Plan.Actions).Count
        foreach ($a in @($Plan.Actions | Where-Object { $_.Type -eq 'Registry' })) { $Store["$($a.Path)|$($a.Name)"].Value | Should -Be $a.Value }
    }
    It 'écrit la sauvegarde avec l''état d''avant' {
        $b = Get-Content -LiteralPath $Backup -Raw -Encoding UTF8 | ConvertFrom-Json
        @($b.Entries).Count | Should -Be @($Plan.Actions).Count
        $e = @($b.Entries | Where-Object { $_.Type -eq 'Registry' } | Where-Object { $_.Path -eq $Pre.Path -and $_.Name -eq $Pre.Name })[0]
        $e.Exists | Should -BeTrue
        $e.Value | Should -Be '7'
    }
    It 'rapport : statut de chaque correction et commande de retour arrière' {
        $html = Join-Path -Path $TestDrive -ChildPath 'report.html'
        Write-HSFHardenReport -Plan $Plan -Catalog $script:Cat -Path $html -BackupPath $Backup
        $t = [System.Net.WebUtility]::HtmlDecode((Get-Content -LiteralPath $html -Raw -Encoding UTF8))
        $t | Should -Match 'Corrections appliquées'
        $t | Should -Not -Match 'Prévue'
        ([regex]::Matches($t, '>Appliquée<')).Count | Should -Be @($Plan.Actions).Count
        $t | Should -Match ([regex]::Escape('-Restore "' + $Backup + '"'))
        $t | Should -Match 'class="todo"'
    }
    It 'journalise chaque action dans un journal chaîné' {
        $lines = @(Get-Content -LiteralPath $Journal -Encoding UTF8 | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
        $lines.Count | Should -Be (@($Plan.Actions).Count + 1)
        for ($i = 1; $i -lt $lines.Count; $i++) { $lines[$i].Previous | Should -Be $lines[$i - 1].Hash }
    }
    It 'restaure l''état d''avant : valeur remise, valeurs ajoutées supprimées' {
        $b = Get-Content -LiteralPath $Backup -Raw -Encoding UTF8 | ConvertFrom-Json
        $r = Invoke-HSFHardenRestore -Backup $b -JournalPath $Journal
        $r.Failed | Should -Be 0
        $Store.Count | Should -Be 1
        $Store["$($Pre.Path)|$($Pre.Name)"].Value | Should -Be '7'
        $Store["$($Pre.Path)|$($Pre.Name)"].Kind | Should -Be 'String'
        @($Audits.Values | Where-Object { $_ -ne 0 }).Count | Should -Be 0
        $Sysmon.Uninstalled | Should -Be 1
        @($Rights.SeDebugPrivilege) | Should -Be @('S-1-5-32-544', 'S-1-5-21-4000-5000-6000-1001')
        @($Rights.SeDenyNetworkLogonRight).Count | Should -Be 0
        $FixCur['GuestEnabled|'] | Should -BeTrue
        $FixCur['DefenderRealtime|'] | Should -BeTrue
        $FixCur['AsrLsass|'] | Should -BeNullOrEmpty
        (@($FixCur['FirewallEnabled|']) | ForEach-Object { $_.V }) -join ',' | Should -Be 'True,False,False'
        (@($FixCur['FirewallInboundBlock|']) | ForEach-Object { $_.V }) -join ',' | Should -Be 'Block,Allow,Allow'
        @($FixCur['EventLogSizeKB|Security'])[0].V | Should -Be 20971520
    }
    It 'ne réinstalle ni ne retire un Sysmon déjà présent' {
        $script:Sysmon = @{ Installed = $true; Source = $null; Uninstalled = 0 }
        $p = [ordered]@{ Host = 'PC-0042'; Actions = @([ordered]@{ RuleId = 'HSF-W-LOG-007'; Type = 'Install'; Software = 'Sysmon' }) }
        $bk = Join-Path -Path $TestDrive -ChildPath 'bk-sysmon.json'
        $r = Invoke-HSFHardenApply -Plan $p -BackupPath $bk -JournalPath $Journal -SysmonSource '' 3>$null
        $r.Failed | Should -Be 1
        $Sysmon.Source | Should -BeNullOrEmpty
        $null = Invoke-HSFHardenRestore -Backup (Get-Content -LiteralPath $bk -Raw -Encoding UTF8 | ConvertFrom-Json) -JournalPath $Journal
        $Sysmon.Uninstalled | Should -Be 0
    }
}

Describe 'Confirmation' {
    It 'accepte o, oui, y et yes, quelle que soit la casse' { foreach ($r in 'o', 'O', 'oui', 'Oui', 'OUI', ' oui ', 'y', 'Y', 'yes', 'YES') { Test-HSFYes $r | Should -BeTrue } }
    It 'refuse le reste' { foreach ($r in '', 'non', 'n', 'ouii', 'yess', 'ok') { Test-HSFYes $r | Should -BeFalse } }
}

Describe 'Sysmon : source et signature' {
    It 'accepte une signature Microsoft valide' {
        $script:SigGet = { param($Path) [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond' } } }
        { Assert-HSFMicrosoftSignature -Path 'x.exe' } | Should -Not -Throw
    }
    It 'refuse un exécutable non signé' {
        $script:SigGet = { param($Path) [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null } }
        { Assert-HSFMicrosoftSignature -Path 'x.exe' } | Should -Throw '*Signature Microsoft*'
    }
    It 'refuse une signature valide d''un autre éditeur' {
        $script:SigGet = { param($Path) [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Contoso, O=Contoso Ltd' } } }
        { Assert-HSFMicrosoftSignature -Path 'x.exe' } | Should -Throw '*Signature Microsoft*'
    }
    It 'trouve l''exécutable dans un dossier ou une archive Sysmon' {
        $name = 'Sysmon.exe'; if ([Environment]::Is64BitOperatingSystem) { $name = 'Sysmon64.exe' }
        $dir = Join-Path -Path $TestDrive -ChildPath 'Sysmon'
        $null = New-Item -ItemType Directory -Path $dir -Force
        Set-Content -LiteralPath (Join-Path -Path $dir -ChildPath $name) -Value 'x'
        Resolve-HSFSysmonExe -Source $dir | Should -Be (Join-Path -Path $dir -ChildPath $name)
        $zip = Join-Path -Path $TestDrive -ChildPath 'Sysmon.zip'
        Compress-Archive -Path (Join-Path -Path $dir -ChildPath $name) -DestinationPath $zip -Force
        Split-Path -Path (Resolve-HSFSysmonExe -Source $zip) -Leaf | Should -Be $name
        { Resolve-HSFSysmonExe -Source (Join-Path -Path $TestDrive -ChildPath 'absent') } | Should -Throw '*introuvable*'
    }
}

Describe 'Script de durcissement' {
    It 'affiche et enregistre le plan sans rien modifier (aperçu par défaut)' {
        $o = Join-Path -Path $TestDrive -ChildPath 'preview'
        $null = & $Harden -ResultsPath $ResPath -Level Standard -HostName 'PC-0042' -OutputPath $o 6>$null
        @(Get-ChildItem -LiteralPath $o -Filter 'harden-plan-*.json').Count | Should -Be 1
        @(Get-ChildItem -LiteralPath $o -Filter 'harden-backup-*.json').Count | Should -Be 0
        $html = (Get-ChildItem -LiteralPath $o -Filter 'harden-report-*.html')[0].FullName
        $t = [System.Net.WebUtility]::HtmlDecode((Get-Content -LiteralPath $html -Raw -Encoding UTF8))
        $t | Should -Match 'Prévue'
        $t | Should -Match 'À faire à la main'
        $t | Should -Not -Match 'Revenir en arrière'
    }
    It 'lit le niveau et les familles d''un fichier de l''interface' {
        $o = Join-Path -Path $TestDrive -ChildPath 'sel'
        $sel = Join-Path -Path $TestDrive -ChildPath 'sel.psd1'
        Set-Content -LiteralPath $sel -Value "@{ Level = 'Renforce'; Categories = @('SMB') }" -Encoding UTF8
        $null = & $Harden -ResultsPath $ResPath -SelectionPath $sel -HostName 'PC-0042' -OutputPath $o 6>$null
        $p = Get-Content -LiteralPath (Get-ChildItem -LiteralPath $o -Filter 'harden-plan-*.json')[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $p.Level | Should -Be 'Renforce'
        @($p.Actions | Where-Object { $_.Category -ne 'SMB' }).Count | Should -Be 0
    }
    It '-All corrige au niveau Maximal' {
        $o = Join-Path -Path $TestDrive -ChildPath 'all'
        $null = & $Harden -ResultsPath $ResPath -All -HostName 'PC-0042' -OutputPath $o 6>$null
        $p = Get-Content -LiteralPath (Get-ChildItem -LiteralPath $o -Filter 'harden-plan-*.json')[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $p.Level | Should -Be 'Maximal'
    }
    It 'refuse d''appliquer le plan d''une autre machine' {
        { & $Harden -ResultsPath $ResPath -Level Standard -HostName 'PC-0042' -OutputPath (Join-Path -Path $TestDrive -ChildPath 'x') -Apply -Force 6>$null } | Should -Throw '*HSF.HARD.002*'
    }
}
