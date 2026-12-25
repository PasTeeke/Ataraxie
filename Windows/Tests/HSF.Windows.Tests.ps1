#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.3.0' }
<#
    Tests Pester 5 de Ataraxie (Windows).
    Ils évaluent hors ligne trois instantanés de test (Fixtures) : aucun accès à Windows, à WinRM ou
    à Active Directory n'est nécessaire. Ils tournent sous Windows PowerShell 5.1 et PowerShell 7
    (y compris sous Linux ou macOS).

    Lancement : Invoke-Pester -Path .\Windows\Tests -Output Detailed
#>

BeforeAll {
    $script:WinRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:Audit = Join-Path -Path $WinRoot -ChildPath 'Invoke-HSFWindowsAudit.ps1'
    $script:Catalog = Join-Path -Path (Join-Path -Path $WinRoot -ChildPath 'Rules') -ChildPath 'HSF.Windows.Rules.psd1'
    $script:Fixtures = Join-Path -Path $PSScriptRoot -ChildPath 'Fixtures'
    $script:Mission = Join-Path -Path $PSScriptRoot -ChildPath 'Mission.Test.psd1'
    # Dérogations datées par rapport au jour du test ('@J-30@' = il y a 30 jours), pour qu'elles ne périment pas.
    $excText = [System.IO.File]::ReadAllText((Join-Path -Path $PSScriptRoot -ChildPath 'Exceptions.Test.psd1'), [System.Text.Encoding]::UTF8)
    $excText = [regex]::Replace($excText, '@J([+-]\d+)@', { param($m) (Get-Date).AddDays([int]$m.Groups[1].Value).ToString('yyyy-MM-dd') })
    $script:Exceptions = Join-Path -Path $TestDrive -ChildPath 'Exceptions.Test.psd1'
    [System.IO.File]::WriteAllText($Exceptions, $excText, (New-Object System.Text.UTF8Encoding $true))
    $script:Out = Join-Path -Path $TestDrive -ChildPath 'run'
    $script:Summary = & $Audit -FromSnapshot $Fixtures -MissionPath $Mission -ExceptionsPath $Exceptions -OutputPath $Out 6>$null
    $script:Results = Get-Content -LiteralPath (Join-Path -Path $Out -ChildPath 'results.json') -Raw -Encoding UTF8 | ConvertFrom-Json

    function Import-HSFTestCatalog {
        param([string] $Path)
        $sb = [scriptblock]::Create([System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8))
        $sb.CheckRestrictedLanguage([string[]]@(), [string[]]@('true', 'false', 'null'), $false)
        return (& $sb)
    }
    function Get-Finding {
        param([string] $HostName, [string] $RuleId)
        $h = @($script:Results.Hosts | Where-Object { $_.Host.Name -eq $HostName })[0]
        return @($h.Findings | Where-Object { $_.RuleId -eq $RuleId })[0]
    }
    function Get-RefVerdict {
        param($Finding, [string] $Source)
        return @($Finding.Referentials | Where-Object { $_.Source -eq $Source -and $_.Verdict -ne 'NotApplicable' } | ForEach-Object { $_.Verdict })
    }
}

Describe 'Catalogue de règles' {
    BeforeAll { $script:Cat = Import-HSFTestCatalog -Path $Catalog }

    It 'se charge et contient des règles' {
        @($Cat.Rules).Count | Should -BeGreaterThan 80
    }
    It 'a des identifiants uniques au format HSF-W-<CAT>-<NNN>' {
        $ids = @($Cat.Rules | ForEach-Object { $_.Id })
        ($ids | Select-Object -Unique).Count | Should -Be $ids.Count
        $ids | ForEach-Object { $_ | Should -Match '^HSF-W-[A-Z]+-\d{3}$' }
    }
    It 'rattache chaque référence à un document déclaré, avec nature et précision' {
        foreach ($r in $Cat.Rules) {
            foreach ($ref in $r.References) {
                $Cat.Documents.ContainsKey($ref.Doc) | Should -BeTrue -Because "$($r.Id) cite $($ref.Doc)"
                $ref.Source | Should -BeIn @('ANSSI', 'Microsoft', 'CIS')
                $ref.Nature | Should -BeIn @('Recommandation', 'AvisEditeur', 'BonnePratique', 'ExigenceReglementaire')
                $ref.Precision | Should -BeIn @('Exacte', 'Thematique')
            }
        }
    }
    It 'donne un niveau à chaque référence CIS' {
        foreach ($r in $Cat.Rules) {
            foreach ($ref in @($r.References | Where-Object { $_.Source -eq 'CIS' })) { $ref.Level | Should -BeIn @('L1', 'L2', 'NG') }
        }
    }
    It 'n''admet pas de dérogation pour les règles Critical' {
        foreach ($r in @($Cat.Rules | Where-Object { $_.Severity -eq 'Critical' })) { $r.ExceptionsAllowed | Should -BeFalse }
    }
}

Describe 'Code' {
    BeforeAll {
        $tokens = $null; $errors = $null
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$tokens, [ref]$errors)
        $script:ParseErrors = $errors
    }
    It 'est analysable sans erreur par cette version de PowerShell' {
        @($ParseErrors).Count | Should -Be 0
    }
    It 'ne contient dans le collecteur aucune commande qui modifie la cible' {
        $assign = $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:HSFCollector' }, $true)
        @($assign).Count | Should -Be 1
        $cmds = @($assign[0].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Select-Object -Unique)
        $allowed = @('Get-CimInstance', 'Get-ItemProperty', 'Get-LocalUser', 'Get-Content', 'ConvertFrom-Csv', 'Where-Object', 'ForEach-Object', 'Sort-Object',
            'Get-Command', 'Get-WinEvent', 'Get-SmbServerConfiguration', 'Get-SmbClientConfiguration', 'Get-MpComputerStatus', 'Get-MpPreference',
            'Get-NetFirewallProfile', 'Get-HotFix', 'Get-WindowsOptionalFeature', 'Import-Module', 'Get-WindowsFeature', 'Join-Path', 'Get-Date',
            'New-Object', 'ConvertTo-Json', 'Remove-Item', 'secedit.exe', 'auditpol.exe')
        foreach ($c in $cmds) { $c | Should -BeIn $allowed -Because 'le collecteur est en lecture seule' }
    }
    It 'ne supprime dans le collecteur que ses propres fichiers temporaires' {
        $assign = $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:HSFCollector' }, $true)
        $removes = @($assign[0].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Remove-Item' }, $true))
        foreach ($r in $removes) { $r.Extent.Text | Should -Match '-LiteralPath \$(cfg|log|csv) ' }
    }
    It 'n''utilise que secedit /export et auditpol /backup' {
        $text = Get-Content -LiteralPath $Audit -Raw
        ([regex]::Matches($text, 'secedit\.exe\s+/(\w+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique) | Should -Be 'export'
        ([regex]::Matches($text, 'auditpol\.exe\s+/(\w+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique) | Should -Be 'backup'
    }
}

Describe 'Évaluation hors ligne des instantanés de test' {
    It 'évalue les trois hôtes' {
        $Results.Summary.Hosts | Should -Be 3
        $Results.Summary.Failed | Should -Be 0
    }
    It 'déduit le rôle de chaque hôte' {
        (@($Results.Hosts | Where-Object { $_.Host.Name -eq 'DC01' })[0]).Host.Role | Should -Be 'DomainController'
        (@($Results.Hosts | Where-Object { $_.Host.Name -eq 'PC-0042' })[0]).Host.Role | Should -Be 'Workstation'
        (@($Results.Hosts | Where-Object { $_.Host.Name -eq 'SRV-APP01' })[0]).Host.Tier | Should -Be 1
    }
    It 'juge conforme la signature SMB du serveur durci (état effectif)' {
        $f = Get-Finding 'SRV-APP01' 'HSF-W-SMB-001'
        $f.Status | Should -Be 'Compliant'
        $f.Origin | Should -Be 'État effectif'
    }
    It 'distingue les référentiels sur la taille du journal Sécurité' {
        $f = Get-Finding 'SRV-APP01' 'HSF-W-LOG-003'
        Get-RefVerdict $f 'Microsoft' | Should -Be 'Compliant'
        Get-RefVerdict $f 'CIS' | Should -Be 'Compliant'
        Get-RefVerdict $f 'ANSSI' | Should -Be 'NonCompliant'
        $f.Status | Should -Be 'NonCompliant'
    }
    It 'attend Credential Guard inactif sur un DC et le juge conforme' {
        $f = Get-Finding 'DC01' 'HSF-W-VBS-003'
        $f.Status | Should -Be 'Compliant'
        $f.Observed | Should -Match 'inactif'
    }
    It 'signale un groupe large dans les administrateurs locaux (Critical, 40 points)' {
        $f = Get-Finding 'PC-0042' 'HSF-W-ADM-001'
        $f.Status | Should -Be 'NonCompliant'
        $f.Points | Should -Be 40
        $f.Observed | Should -Match '513'
    }
    It 'refuse la dérogation sur une règle Critical' {
        (Get-Finding 'PC-0042' 'HSF-W-ADM-001').Exception.State | Should -Match 'Refusée'
    }
    It 'applique une dérogation valide' {
        $f = Get-Finding 'DC01' 'HSF-W-RDP-004'
        $f.Status | Should -Be 'Exception'
        $f.Points | Should -Be 0
    }
    It 'ignore une dérogation expirée' {
        $f = Get-Finding 'DC01' 'HSF-W-SYS-003'
        $f.Status | Should -Be 'NonCompliant'
        $f.Exception.State | Should -Be 'Expirée'
    }
    It 'rejette une dérogation de plus de 12 mois' {
        @($Results.Exceptions.Rejected | Where-Object { $_.RuleId -eq 'HSF-W-LSA-003' }).Count | Should -Be 1
        (Get-Finding 'PC-0042' 'HSF-W-LSA-003').Status | Should -Be 'NonCompliant'
    }
    It 'marque NotEvaluated, avec sa cause, une donnée non collectée' {
        $f = Get-Finding 'DC01' 'HSF-W-SYS-008'
        $f.Status | Should -Be 'NotEvaluated'
        $f.Cause | Should -Not -BeNullOrEmpty
    }
    It 'repère Admins du domaine dans les administrateurs d''un poste (tiering)' {
        (Get-Finding 'PC-0042' 'HSF-W-ADM-002').Status | Should -Be 'NonCompliant'
    }
    It 'accepte la liste d''administrateurs autorisée de la fiche de mission' {
        (Get-Finding 'SRV-APP01' 'HSF-W-ADM-004').Status | Should -Be 'Compliant'
        (Get-Finding 'PC-0042' 'HSF-W-ADM-004').Status | Should -Be 'NotEvaluated'
    }
    It 'applique les seuils de la fiche de mission (correctifs)' {
        (Get-Finding 'SRV-APP01' 'HSF-W-SYS-002').Status | Should -Be 'Compliant'
        (Get-Finding 'PC-0042' 'HSF-W-SYS-002').Status | Should -Be 'NonCompliant'
    }
    It 'ne retient pas les références CIS de niveau 2 en mission L1' {
        $f = Get-Finding 'SRV-APP01' 'HSF-W-LOG-001'
        @($f.Referentials | Where-Object { $_.Source -eq 'CIS' })[0].Verdict | Should -Be 'NotApplicable'
    }
    It 'calcule un score plafonné à 100 et un indice par référentiel' {
        foreach ($h in $Results.Hosts) {
            $h.Scores.Host | Should -BeLessOrEqual 100
            $h.ByReferential.ANSSI.PSObject.Properties.Name | Should -Contain 'Index'
        }
    }
    It 'produit les rapports' {
        foreach ($f in 'results.json', 'findings.csv', 'remediation-plan.json', 'report.html', 'journal.jsonl') {
            Join-Path -Path $Out -ChildPath $f | Should -Exist
        }
    }
    It 'génère un plan de remédiation sans appliquer quoi que ce soit' {
        $plan = Get-Content -LiteralPath (Join-Path -Path $Out -ChildPath 'remediation-plan.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        @($plan.Operations).Count | Should -BeGreaterThan 0
        @($plan.Operations | Where-Object { $_.Status -ne 'Proposée (non appliquée)' }).Count | Should -Be 0
    }
    # Test-Json ne gère le brouillon 2020-12 qu'à partir de PowerShell 7.4.
    It 'produit un results.json conforme au schéma commun Windows/Linux' -Skip:($PSVersionTable.PSVersion -lt [version]'7.4') {
        $schema = Join-Path -Path (Split-Path -Path $WinRoot -Parent) -ChildPath 'Schemas/hsf-results.schema.json'
        $json = Get-Content -LiteralPath (Join-Path -Path $Out -ChildPath 'results.json') -Raw -Encoding UTF8
        Test-Json -Json $json -SchemaFile $schema | Should -BeTrue
    }
}

Describe 'Journal chaîné' {
    It 'vérifie un journal intact' {
        $r = & $Audit -VerifyLog (Join-Path -Path $Out -ChildPath 'journal.jsonl') 6>$null
        $r.Valid | Should -BeTrue
    }
    It 'détecte une ligne modifiée' {
        $copy = Join-Path -Path $TestDrive -ChildPath 'journal-altere.jsonl'
        $lines = [System.IO.File]::ReadAllLines((Join-Path -Path $Out -ChildPath 'journal.jsonl'))
        $lines[1] = $lines[1] -replace '"Level":"\w+"', '"Level":"Debug"'
        [System.IO.File]::WriteAllLines($copy, $lines)
        $r = & $Audit -VerifyLog $copy 6>$null
        $r.Valid | Should -BeFalse
        $r.FirstBrokenLine | Should -Be 2
    }
}

Describe 'Intégrité des instantanés' {
    It 'refuse un instantané modifié après la collecte' {
        $dir = Join-Path -Path $TestDrive -ChildPath 'snap-altere'
        Copy-Item -Path $Fixtures -Destination $dir -Recurse
        $f = Join-Path -Path $dir -ChildPath 'SRV-APP01.json'
        $text = [System.IO.File]::ReadAllText($f)
        $text.Contains('"IsAdmin":true') | Should -BeTrue
        [System.IO.File]::WriteAllText($f, $text.Replace('"IsAdmin":true', '"IsAdmin":false'))
        $out = Join-Path -Path $TestDrive -ChildPath 'run-altere'
        $null = & $Audit -FromSnapshot $dir -MissionPath $Mission -OutputPath $out -NoHtml 6>$null
        $res = Get-Content -LiteralPath (Join-Path -Path $out -ChildPath 'results.json') -Raw | ConvertFrom-Json
        $res.Summary.Hosts | Should -Be 2
        @($res.Failures | Where-Object { $_.Error -match 'HSF.SNAP.002' }).Count | Should -Be 1
    }
}

Describe 'Garde-fous des profils' {
    It 'refuse le profil Privilégié sans fiche de mission' {
        { & $Audit -FromSnapshot $Fixtures -ExecutionProfile Privileged -OutputPath (Join-Path $TestDrive 'p1') 6>$null } | Should -Throw '*HSF.CORE.001*'
    }
    It 'refuse la collecte distante en profil Standard' {
        { & $Audit -ComputerName 'SRV-APP01' -OutputPath (Join-Path $TestDrive 'p2') 6>$null } | Should -Throw '*HSF.CORE.002*'
    }
    It 'refuse une exécution hors de la période de mission' {
        $m = Join-Path -Path $TestDrive -ChildPath 'mission-expiree.psd1'
        (Get-Content -LiteralPath $Mission -Raw) -replace "EndDate\s+=\s+'2099-12-31'", "EndDate = '2026-01-02'" | Set-Content -LiteralPath $m
        { & $Audit -FromSnapshot $Fixtures -MissionPath $m -OutputPath (Join-Path $TestDrive 'p3') 6>$null } | Should -Throw '*HSF.CORE.003*'
    }
    It 'refuse le profil Privilégié sans référence d''autorisation' {
        $m = Join-Path -Path $TestDrive -ChildPath 'mission-sans-autorisation.psd1'
        (Get-Content -LiteralPath $Mission -Raw) -replace "Privileged = 'AUT-TEST'", "Privileged = ''" | Set-Content -LiteralPath $m
        { & $Audit -FromSnapshot $Fixtures -MissionPath $m -ExecutionProfile Privileged -OutputPath (Join-Path $TestDrive 'p4') 6>$null } | Should -Throw '*HSF.CORE.005*'
    }
}

Describe 'Sélection des contrôles' {
    BeforeAll {
        $script:Cat = Import-HSFTestCatalog -Path $Catalog
        $script:SelFile = Join-Path -Path $TestDrive -ChildPath 'selection.psd1'
        $script:SelOut = Join-Path -Path $TestDrive -ChildPath 'run-selection'
        $null = & $Audit -FromSnapshot $Fixtures -MissionPath $Mission -OutputPath $SelOut -NoHtml -Category laps, ADMIN -MinimumSeverity High -RuleId LSA-001 -ExcludeRuleId ADM-004 -Referential ANSSI -SaveSelectionPath $SelFile 6>$null
        $script:SelRes = Get-Content -LiteralPath (Join-Path -Path $SelOut -ChildPath 'results.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $script:Expected = @($Cat.Rules | Where-Object { (($_.Category -in 'LAPS', 'ADMIN') -and ($_.Severity -in 'Critical', 'High')) -or $_.Id -eq 'HSF-W-LSA-001' } | Where-Object { $_.Id -ne 'HSF-W-ADM-004' } | ForEach-Object { $_.Id } | Sort-Object)
    }
    It 'évalue toutes les règles sans sélection' {
        $Results.Run.Selection.Partial | Should -BeFalse
        $Results.Run.Selection.SelectedRules | Should -Be @($Cat.Rules).Count
        $Results.Run.Selection.Origin | Should -Be 'Catalogue complet'
    }
    It 'retient catégories et sévérité, ajoute les règles nommées et retire les exclusions' {
        foreach ($h in $SelRes.Hosts) { (@($h.Findings | ForEach-Object { $_.RuleId } | Sort-Object) -join ',') | Should -Be ($Expected -join ',') }
        $SelRes.Run.Selection.Partial | Should -BeTrue
        $SelRes.Run.Selection.SelectedRules | Should -Be $Expected.Count
        @($SelRes.Run.Selection.Categories) -join ',' | Should -Be 'LAPS,ADMIN'
        $SelRes.Run.Selection.MinimumSeverity | Should -Be 'High'
    }
    It 'retient le référentiel demandé' {
        @($SelRes.Mission.Referentials) -join ',' | Should -Be 'ANSSI'
    }
    It 'signale la sélection partielle et calcule la couverture sur la sélection' {
        @($SelRes.Warnings | Where-Object { $_ -like 'Sélection partielle*' }).Count | Should -Be 1
        $h = $SelRes.Hosts[0]
        ($h.Counts.Compliant + $h.Counts.NonCompliant + $h.Counts.Exception + $h.Counts.NotEvaluated + $h.Counts.NotApplicable) | Should -Be $Expected.Count
    }
    It 'enregistre une sélection réutilisable, complétée par les paramètres' {
        $d = Import-PowerShellDataFile -LiteralPath $SelFile
        $d.MinimumSeverity | Should -Be 'High'
        @($d.Categories) -join ',' | Should -Be 'LAPS,ADMIN'
        $o = Join-Path -Path $TestDrive -ChildPath 'run-selection-2'
        $null = & $Audit -FromSnapshot $Fixtures -SelectionPath $SelFile -MinimumSeverity Critical -OutputPath $o -NoHtml 6>$null
        $res = Get-Content -LiteralPath (Join-Path -Path $o -ChildPath 'results.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $exp = @($Cat.Rules | Where-Object { (($_.Category -in 'LAPS', 'ADMIN') -and $_.Severity -eq 'Critical') -or $_.Id -eq 'HSF-W-LSA-001' } | Where-Object { $_.Id -ne 'HSF-W-ADM-004' } | ForEach-Object { $_.Id } | Sort-Object)
        (@($res.Hosts[0].Findings | ForEach-Object { $_.RuleId } | Sort-Object) -join ',') | Should -Be ($exp -join ',')
        $res.Run.Selection.Origin | Should -Be 'Fichier de sélection selection.psd1 et paramètres'
        @($res.Mission.Referentials) -join ',' | Should -Be 'ANSSI'
    }
    It 'refuse une sélection invalide avant toute sortie (<Code>)' -TestCases @(
        @{ Code = 'HSF.CONF.032'; Params = @{ Category = 'FOO' }; File = '' },
        @{ Code = 'HSF.CONF.033'; Params = @{ RuleId = 'XYZ-999' }; File = '' },
        @{ Code = 'HSF.CONF.036'; Params = @{ Category = 'LAPS'; ExcludeRuleId = 'LAPS-*' }; File = '' },
        @{ Code = 'HSF.CONF.031'; Params = @{}; File = "@{ Foo = 'bar' }" },
        @{ Code = 'HSF.CONF.034'; Params = @{}; File = "@{ MinimumSeverity = 'Urgent' }" },
        @{ Code = 'HSF.CONF.035'; Params = @{}; File = "@{ Referentials = @('MS') }" }
    ) {
        param($Code, $Params, $File)
        $o = Join-Path -Path $TestDrive -ChildPath ('bad-' + $Code)
        if ($File) {
            $f = Join-Path -Path $TestDrive -ChildPath ('selection-' + $Code + '.psd1')
            Set-Content -LiteralPath $f -Value $File
            $Params = @{ SelectionPath = $f }
        }
        { & $Audit -FromSnapshot $Fixtures -OutputPath $o @Params 6>$null } | Should -Throw ('*' + $Code + '*')
        Test-Path -LiteralPath $o | Should -BeFalse
    }
}

Describe 'Assistant interactif' {
    # Réponses fournies par une file : Read-Host est simulé, aucune saisie réelle n'est attendue.
    BeforeAll {
        $script:Cat = Import-HSFTestCatalog -Path $Catalog
        function Set-Answers { param([string[]] $Answers) $global:HSFAnswers = [System.Collections.Generic.Queue[string]]::new(); foreach ($a in $Answers) { $global:HSFAnswers.Enqueue($a) } }
    }
    BeforeEach {
        Mock Read-Host { $global:HSFAnswers.Dequeue() }
    }
    AfterAll { Remove-Variable -Name HSFAnswers -Scope Global -ErrorAction SilentlyContinue }

    It 'lance une réévaluation hors ligne avec les choix cochés et enregistre la sélection' {
        $o = Join-Path -Path $TestDrive -ChildPath 'wiz1'
        $sel = Join-Path -Path $TestDrive -ChildPath 'wiz-selection.psd1'
        $first = @($Cat.Rules | Where-Object { ($_.Category -in 'LAPS', 'ADMIN') -and ($_.Severity -in 'Critical', 'High') })[0].Id
        # Hors ligne ; mission ; instantanés ; Microsoft décoché ; catégories LAPS et ADMIN ; High et plus ;
        # liste règle par règle dans la console, première règle décochée ; dérogations ; sortie ; enregistrer puis lancer.
        Set-Answers @('3', $Mission, $Fixtures, '2', '', 'a', '1,2', '', '4', '2', '1', '', '', $o, '2', $sel)
        $null = & $Audit -Interactive 6>$null
        $res = Get-Content -LiteralPath (Join-Path -Path $o -ChildPath 'results.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $res.Run.Mode | Should -Be 'Offline'
        $res.Run.Selection.Origin | Should -Be 'Assistant interactif'
        @($res.Mission.Referentials) -join ',' | Should -Be 'ANSSI,CIS'
        @($res.Run.Selection.Categories) -join ',' | Should -Be 'LAPS,ADMIN'
        $res.Run.Selection.MinimumSeverity | Should -Be 'High'
        @($res.Run.Selection.ExcludeRules) -join ',' | Should -Be $first
        @($res.Hosts[0].Findings | Where-Object { $_.RuleId -eq $first }).Count | Should -Be 0
        (Import-PowerShellDataFile -LiteralPath $sel).MinimumSeverity | Should -Be 'High'
        (Get-Content -LiteralPath (Join-Path -Path $o -ChildPath 'journal.jsonl') -Raw) | Should -Match '"WizardCommand":"[^"]*-MinimumSeverity High'
        $global:HSFAnswers.Count | Should -Be 0
    }
    It 'enregistre la sélection sans lancer' {
        $o = Join-Path -Path $TestDrive -ChildPath 'wiz2'
        $sel = Join-Path -Path $TestDrive -ChildPath 'wiz-selection-2.psd1'
        Set-Answers @('3', $Mission, $Fixtures, '', '', '', '1', '', $o, '3', $sel)
        $null = & $Audit -Interactive 6>$null
        Test-Path -LiteralPath $sel | Should -BeTrue
        Test-Path -LiteralPath $o | Should -BeFalse
    }
    It 'abandonne sans rien produire' {
        $o = Join-Path -Path $TestDrive -ChildPath 'wiz3'
        Set-Answers @('q')
        $null = & $Audit -Interactive -OutputPath $o 6>$null
        Test-Path -LiteralPath $o | Should -BeFalse
    }
    It 'redemande une fiche de mission en profil Privilégié' {
        $o = Join-Path -Path $TestDrive -ChildPath 'wiz4'
        # Collecte WinRM : profil Privilégié imposé ; fiche vide refusée puis fournie ; abandon à la question des hôtes.
        Set-Answers @('2', '-', $Mission, 'q')
        $null = & $Audit -Interactive -OutputPath $o 6>$null
        $global:HSFAnswers.Count | Should -Be 0
        Test-Path -LiteralPath $o | Should -BeFalse
    }
}

Describe 'Rapport HTML' {
    It 'range les constats par famille' {
        $html = [System.IO.File]::ReadAllText((Join-Path -Path $Out -ChildPath 'report.html'), [System.Text.Encoding]::UTF8)
        [System.Net.WebUtility]::HtmlDecode($html) | Should -Match '<summary>Bureau à distance <small>\(RDP : '
    }
}

Describe 'Niveaux de sécurité (-Level)' {
    BeforeAll {
        function Invoke-Level {
            param([string] $Name, [hashtable] $Extra)
            $o = Join-Path -Path $TestDrive -ChildPath $Name
            $p = @{ FromSnapshot = $Fixtures; OutputPath = $o } + $Extra
            $null = & $Audit @p 6>$null
            return (Get-Content -LiteralPath (Join-Path -Path $o -ChildPath 'results.json') -Raw -Encoding UTF8 | ConvertFrom-Json)
        }
        function Get-NotRetained {
            param($Results, [string] $Pattern)
            return @($Results.Hosts | ForEach-Object { $_.Findings } | ForEach-Object { $_.Referentials } | Where-Object { $_.Reason -like $Pattern }).Count
        }
        $script:Std = Invoke-Level -Name 'lvl-std' -Extra @{}
        $script:Ren = Invoke-Level -Name 'lvl-ren' -Extra @{ Level = 'Renforce' }
        $script:Ess = Invoke-Level -Name 'lvl-ess' -Extra @{ Level = 'Essentiel' }
    }
    It 'Renforce règle ANSSI Renforcé et CIS L1 + L2' {
        $Ren.Mission.Level | Should -Be 'Renforce'
        $Ren.Mission.AnssiLevel | Should -Be 'Renforce'
        @($Ren.Mission.CisLevels) | Should -Be @('L1', 'L2')
    }
    It 'Renforce évalue les références ANSSI renforcées et CIS L2 écartées en standard' {
        Get-NotRetained -Results $Std -Pattern '*renforcé non retenu*' | Should -BeGreaterThan 0
        Get-NotRetained -Results $Ren -Pattern '*renforcé non retenu*' | Should -Be 0
        Get-NotRetained -Results $Std -Pattern 'Niveau CIS L2*' | Should -BeGreaterThan 0
        Get-NotRetained -Results $Ren -Pattern 'Niveau CIS L2*' | Should -Be 0
    }
    It 'Essentiel ne garde que les règles High et Critical' {
        $Ess.Mission.AnssiLevel | Should -Be 'Minimal'
        $Ess.Run.Selection.MinimumSeverity | Should -Be 'High'
    }
    It 'une sévérité explicite l''emporte sur Essentiel' {
        $r = Invoke-Level -Name 'lvl-ess-sev' -Extra @{ Level = 'Essentiel'; MinimumSeverity = 'Low' }
        $r.Run.Selection.MinimumSeverity | Should -Be 'Low'
    }
    It 'Maximal règle ANSSI Élevé et CIS L1 + L2' {
        $r = Invoke-Level -Name 'lvl-max' -Extra @{ Level = 'Maximal' }
        $r.Mission.Level | Should -Be 'Maximal'
        $r.Mission.AnssiLevel | Should -Be 'Eleve'
        @($r.Mission.CisLevels) | Should -Be @('L1', 'L2')
    }
    It 'n''évalue un ajout de durcissement (Extra) qu''au niveau Maximal' {
        $cat = Join-Path -Path $TestDrive -ChildPath 'extra.psd1'
        $text = [System.IO.File]::ReadAllText($Catalog, [System.Text.Encoding]::UTF8)
        $text = $text.Replace("Id = 'HSF-W-SYS-008'", "Id = 'HSF-W-SYS-008'`r`n            Extra = `$true")
        [System.IO.File]::WriteAllText($cat, $text, (New-Object System.Text.UTF8Encoding $true))
        $std = Invoke-Level -Name 'extra-std' -Extra @{ CatalogPath = $cat }
        $max = Invoke-Level -Name 'extra-max' -Extra @{ CatalogPath = $cat; Level = 'Maximal' }
        $f = @($std.Hosts[0].Findings | Where-Object { $_.RuleId -eq 'HSF-W-SYS-008' })[0]
        $f.Status | Should -Be 'NotApplicable'
        $f.Cause | Should -Be 'Ajout de durcissement Ataraxie : évalué au niveau Maximal'
        @($max.Hosts[0].Findings | Where-Object { $_.RuleId -eq 'HSF-W-SYS-008' })[0].Status | Should -Not -Be 'NotApplicable'
    }
    It 'Maximal évalue les ajouts NTLM sortant et Sysmon, proposés seulement aux autres niveaux' {
        $max = Invoke-Level -Name 'extra-real-max' -Extra @{ Level = 'Maximal' }
        foreach ($id in 'HSF-W-NTLM-005', 'HSF-W-LOG-007') {
            @($Std.Hosts[0].Findings | Where-Object { $_.RuleId -eq $id })[0].Cause | Should -Be 'Ajout de durcissement Ataraxie : évalué au niveau Maximal'
            @($max.Hosts[0].Findings | Where-Object { $_.RuleId -eq $id })[0].Status | Should -Be 'NonCompliant'
        }
    }
    It 'lit le niveau dans le fichier de sélection' {
        $sel = Join-Path -Path $TestDrive -ChildPath 'lvl-sel.psd1'
        Set-Content -LiteralPath $sel -Value "@{ Level = 'Renforce'; Categories = @('RDP') }" -Encoding UTF8
        $r = Invoke-Level -Name 'lvl-sel' -Extra @{ SelectionPath = $sel }
        $r.Mission.Level | Should -Be 'Renforce'
        @($r.Run.Selection.Categories) | Should -Be @('RDP')
    }
    It 'refuse un niveau inconnu' {
        { & $Audit -FromSnapshot $Fixtures -OutputPath (Join-Path -Path $TestDrive -ChildPath 'lvl-bad') -Level 'Ultime' 6>$null } | Should -Throw
    }
}
