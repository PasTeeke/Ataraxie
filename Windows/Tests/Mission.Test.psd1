@{
    SchemaVersion     = '1.0'
    Client            = 'Test'
    MissionReference  = 'TEST-001'
    Mandate           = 'TEST'
    StartDate         = '2026-01-01'
    EndDate           = '2099-12-31'
    AuthorizedProfile = 'Privileged'
    Authorizations    = @{ Privileged = 'AUT-TEST' }
    Scope             = @{ Hosts = @('*'); Domains = @() }
    Referentials      = @('ANSSI', 'Microsoft', 'CIS')
    AnssiLevel        = 'Intermediaire'
    CisLevels         = @('L1')
    Thresholds        = @{ MaxDaysSinceLastUpdate = 45 }
    HostTiers         = @{}
    Tier0Principals   = @()
    LocalAdmins       = @{ Allowed = @{ Tier1 = @('S-1-5-21-111-222-333-4101') } }
    Execution         = @{ TrustedHosts = @(); PawEnforcement = 'Warn' }
    ExceptionsPath    = ''
}
