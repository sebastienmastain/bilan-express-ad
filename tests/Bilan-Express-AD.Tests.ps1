# Tests Pester du Bilan express AD (Pester 3.4, livré avec Windows, ou plus récent en mode compatible).
# Aucun annuaire n'est lu : chaque contrôle reçoit des objets AD simulés (mêmes clés que Find-AD, en minuscules).
# Lancer : Invoke-Pester .\tests

$CheminScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'Bilan-Express-AD.ps1'
. $CheminScript   # charge les fonctions seulement (le script s'arrête avant le programme quand il est dot-sourcé)

$SidDomaineTest = 'S-1-5-21-1111111111-2222222222-3333333333'

function New-CompteSimule([string]$Nom, [int]$Uac = 0x200, [int]$JoursSansConnexion = 1, $Spn = $null, [hashtable]$Autres = @{}) {
    $Compte = @{
        samaccountname       = $Nom
        distinguishedname    = "CN=$Nom,CN=Users,DC=test,DC=lab"
        useraccountcontrol   = $Uac
        lastlogontimestamp   = $Maintenant.AddDays(-$JoursSansConnexion).ToFileTime()
        whencreated          = $Maintenant.AddDays(-2000)
        serviceprincipalname = $Spn
    }
    foreach ($Cle in $Autres.Keys) { $Compte[$Cle] = $Autres[$Cle] }
    $Compte
}
function New-MachineSimulee([string]$Nom, [string]$Systeme = 'Windows 11 Professionnel', [int]$JoursSansConnexion = 1, [int]$Uac = 0x1000, [hashtable]$Autres = @{}) {
    $Machine = @{
        name                 = $Nom
        operatingsystem      = $Systeme
        useraccountcontrol   = $Uac
        lastlogontimestamp   = $Maintenant.AddDays(-$JoursSansConnexion).ToFileTime()
        whencreated          = $Maintenant.AddDays(-2000)
        primarygroupid       = 515
    }
    foreach ($Cle in $Autres.Keys) { $Machine[$Cle] = $Autres[$Cle] }
    $Machine
}
function New-DomaineSimule([int]$LongueurMinimale = 14, [int]$Complexite = 1, [int]$Verrouillage = 5, [int]$Quota = 0, [int]$Niveau = 7) {
    @{ minpwdlength = $LongueurMinimale; pwdproperties = $Complexite; lockoutthreshold = $Verrouillage; 'ms-ds-machineaccountquota' = $Quota; 'msds-behavior-version' = $Niveau }
}
function Get-SidEnOctets([string]$Sid) {
    $Identifiant = New-Object Security.Principal.SecurityIdentifier($Sid)
    $Octets = New-Object byte[] ($Identifiant.BinaryLength)
    $Identifiant.GetBinaryForm($Octets, 0)
    , $Octets
}

Describe 'Note sur 100' {
    It 'aucun constat et tout vérifié : 100' { Get-NoteBilan @() 0 | Should Be 100 }
    It 'aucun constat mais un contrôle non vérifié : 95, jamais 100' { Get-NoteBilan @() 1 | Should Be 95 }
    It 'un critique (20) et un important (10) : 70' {
        $Liste = @([pscustomobject]@{ Gravite = 'Critique' }, [pscustomobject]@{ Gravite = 'Important' })
        Get-NoteBilan $Liste 0 | Should Be 70
    }
    It 'un moyen (5) et un faible (2) : 93' {
        $Liste = @([pscustomobject]@{ Gravite = 'Moyen' }, [pscustomobject]@{ Gravite = 'Faible' })
        Get-NoteBilan $Liste 0 | Should Be 93
    }
    It 'jamais en dessous de 0' {
        $Liste = @(1..7 | ForEach-Object { [pscustomobject]@{ Gravite = 'Critique' } })
        Get-NoteBilan $Liste 0 | Should Be 0
    }
}

Describe 'Accords et contrôle qui plante' {
    BeforeEach { $NonVerifies.Clear() }
    It 'singulier pour 0 et 1, pluriel au-delà' {
        Get-Accord 0 'compte' 'comptes' | Should BeExactly 'compte'
        Get-Accord 1 'compte' 'comptes' | Should BeExactly 'compte'
        Get-Accord 2 'compte' 'comptes' | Should BeExactly 'comptes'
    }
    It 'un contrôle qui plante est « non vérifié », sans arrêter le bilan' {
        { Invoke-Controle 'Essai' { throw 'accès refusé' } } | Should Not Throw
        $NonVerifies.Count | Should Be 1
        $NonVerifies[0] | Should BeExactly 'Essai'
    }
}

Describe 'Politique de mot de passe (0.1.2 : ANSSI, 12 caractères)' {
    BeforeEach { $Constats.Clear() }
    It '8 caractères : « Important », recommandation ANSSI' {
        Test-ControlePolitiqueMotDePasse (New-DomaineSimule -LongueurMinimale 8)
        $Constats.Count | Should Be 1
        $Constats[0].Gravite | Should BeExactly 'Important'
        $Constats[0].Phrase | Should Match '12 caractères minimum avec complexité'
        $Constats[0].Phrase | Should Match 'ANSSI'
    }
    It '11 caractères : « Important »' {
        Test-ControlePolitiqueMotDePasse (New-DomaineSimule -LongueurMinimale 11)
        $Constats.Count | Should Be 1
        $Constats[0].Gravite | Should BeExactly 'Important'
        $Constats[0].Phrase | Should Match '11 caractères'
    }
    It '12 caractères : aucun constat de longueur' {
        Test-ControlePolitiqueMotDePasse (New-DomaineSimule -LongueurMinimale 12)
        $Constats.Count | Should Be 0
    }
    It '7 caractères : « Critique »' {
        Test-ControlePolitiqueMotDePasse (New-DomaineSimule -LongueurMinimale 7)
        $Constats[0].Gravite | Should BeExactly 'Critique'
    }
    It '0 caractère : « mots de passe vides »' {
        Test-ControlePolitiqueMotDePasse (New-DomaineSimule -LongueurMinimale 0)
        $Constats[0].Phrase | Should Match 'mots de passe vides'
    }
    It 'sans complexité, sans verrouillage, quota de 10 machines : 3 constats' {
        Test-ControlePolitiqueMotDePasse (New-DomaineSimule -LongueurMinimale 14 -Complexite 0 -Verrouillage 0 -Quota 10)
        $Constats.Count | Should Be 3
        ($Constats | Where-Object Titre -eq 'Tout utilisateur peut ajouter des PC au domaine').Gravite | Should BeExactly 'Faible'
    }
}

Describe 'Authentification forte des administrateurs (0.1.2)' {
    BeforeEach { $Constats.Clear() }
    $AdminSimple = New-CompteSimule 'adm.simple'
    $AdminProtege = New-CompteSimule 'adm.protege'
    $AdminCarte = New-CompteSimule 'adm.carte' -Uac (0x200 + 0x40000)
    $AdminPolitique = New-CompteSimule 'adm.politique' -Autres @{ 'msds-assignedauthnpolicy' = 'CN=Admins,CN=AuthN Policies,CN=AuthN Policy Configuration,CN=Services,CN=Configuration,DC=test,DC=lab' }
    $AdminSilo = New-CompteSimule 'adm.silo' -Autres @{ 'msds-assignedauthnpolicysilo' = 'CN=Tier0,CN=AuthN Silos,CN=AuthN Policy Configuration,CN=Services,CN=Configuration,DC=test,DC=lab' }
    $ProtectedUsers = @{ ([string]$AdminProtege['distinguishedname']) = $true }

    It 'admin hors « Protected Users », sans carte ni politique : 1 constat « Moyen »' {
        Test-ControleAuthentificationForte @($AdminSimple) @{}
        $Constats.Count | Should Be 1
        $Constats[0].Gravite | Should BeExactly 'Moyen'
        $Constats[0].Phrase | Should Match '^1 compte administrateur actif n''a'
    }
    It 'le texte dit « pas visible depuis l''AD », jamais « pas de MFA »' {
        Test-ControleAuthentificationForte @($AdminSimple) @{}
        $Constats[0].Phrase | Should Match 'pas visible depuis l''AD'
        $Constats[0].Phrase | Should Not Match 'pas de MFA'
    }
    It 'admin dans « Protected Users » : aucun constat' {
        Test-ControleAuthentificationForte @($AdminProtege) $ProtectedUsers
        $Constats.Count | Should Be 0
    }
    It 'admin avec « carte à puce exigée » (0x40000) : aucun constat' {
        Test-ControleAuthentificationForte @($AdminCarte) @{}
        $Constats.Count | Should Be 0
    }
    It 'admin avec politique ou silo d''authentification : aucun constat' {
        Test-ControleAuthentificationForte @($AdminPolitique, $AdminSilo) @{}
        $Constats.Count | Should Be 0
    }
    It 'mélange : seuls les 2 non protégés comptent, au pluriel' {
        Test-ControleAuthentificationForte @($AdminSimple, (New-CompteSimule 'adm.deux'), $AdminProtege, $AdminCarte) $ProtectedUsers
        $Constats.Count | Should Be 1
        $Constats[0].Phrase | Should Match '^2 comptes administrateurs actifs n''ont'
    }
    It 'aucun administrateur sensible : aucun constat' {
        Test-ControleAuthentificationForte @() @{}
        $Constats.Count | Should Be 0
    }
}

Describe 'Comptes à privilèges' {
    BeforeEach { $Constats.Clear() }
    It 'krbtgt de 400 jours : « Critique »' {
        Test-ControleKrbtgt @{ pwdlastset = $Maintenant.AddDays(-400).ToFileTime() }
        $Constats[0].Gravite | Should BeExactly 'Critique'
    }
    It 'krbtgt de 200 jours : « Moyen »' {
        Test-ControleKrbtgt @{ pwdlastset = $Maintenant.AddDays(-200).ToFileTime() }
        $Constats[0].Gravite | Should BeExactly 'Moyen'
    }
    It 'krbtgt de 10 jours : rien' {
        Test-ControleKrbtgt @{ pwdlastset = $Maintenant.AddDays(-10).ToFileTime() }
        $Constats.Count | Should Be 0
    }
    It 'krbtgt introuvable : le contrôle plante (donc « non vérifié »), jamais « bon »' {
        { Test-ControleKrbtgt $null } | Should Throw
    }
    It '6 administrateurs du domaine : « Important » ; 5 : rien' {
        Test-ControleNombreAdmins 6
        $Constats.Count | Should Be 1
        $Constats.Clear()
        Test-ControleNombreAdmins 5
        $Constats.Count | Should Be 0
    }
    It 'admin sans connexion depuis 120 jours : « Important »' {
        Test-ControleAdminsInactifs @((New-CompteSimule 'adm' -JoursSansConnexion 120), (New-CompteSimule 'adm2'))
        $Constats.Count | Should Be 1
        $Constats[0].Phrase | Should Match '^1 compte à privilèges'
    }
    It 'admin dont le mot de passe n''expire jamais : « Important »' {
        Test-ControleAdminsSansExpiration @(New-CompteSimule 'adm' -Uac (0x200 + 0x10000))
        $Constats[0].Gravite | Should BeExactly 'Important'
    }
    It 'admin avec un nom de service : « Critique »' {
        $Admin = New-CompteSimule 'adm.sql' -Spn 'MSSQLSvc/srv:1433'
        Test-ControleKerberoast @($Admin) @($Admin)
        $Constats[0].Gravite | Should BeExactly 'Critique'
    }
    It 'compte de service ordinaire avec un nom de service : « Moyen » ; krbtgt ignoré' {
        Test-ControleKerberoast @() @((New-CompteSimule 'svc.sql' -Spn 'MSSQLSvc/srv:1433'), (New-CompteSimule 'krbtgt' -Spn 'kadmin/changepw'))
        $Constats.Count | Should Be 1
        $Constats[0].Gravite | Should BeExactly 'Moyen'
        $Constats[0].Phrase | Should Match '^1 compte de service'
    }
}

Describe 'Comptes' {
    BeforeEach { $Constats.Clear() }
    It 'compte sans pré-authentification Kerberos : « Important »' {
        Test-ControlePreAuthentification @(New-CompteSimule 'u1' -Uac (0x200 + 0x400000))
        $Constats[0].Gravite | Should BeExactly 'Important'
    }
    It 'compte avec mot de passe facultatif : « Important »' {
        Test-ControleMotDePasseFacultatif @(New-CompteSimule 'u1' -Uac (0x200 + 0x20))
        $Constats[0].Gravite | Should BeExactly 'Important'
    }
    It '5 comptes sur 10 sans expiration : « Moyen » ; 1 sur 10 : rien' {
        $Comptes = @(1..5 | ForEach-Object { New-CompteSimule "x$_" -Uac (0x200 + 0x10000) }) + @(1..5 | ForEach-Object { New-CompteSimule "y$_" })
        Test-ControleSansExpiration $Comptes @{}
        $Constats.Count | Should Be 1
        $Constats.Clear()
        $Comptes = @(New-CompteSimule 'x1' -Uac (0x200 + 0x10000)) + @(1..9 | ForEach-Object { New-CompteSimule "y$_" })
        Test-ControleSansExpiration $Comptes @{}
        $Constats.Count | Should Be 0
    }
    It '10 comptes inactifs : « Moyen » ; 1 : « Faible » ; un admin inactif ne compte pas ici' {
        Test-ControleUtilisateursInactifs @(1..10 | ForEach-Object { New-CompteSimule "old$_" -JoursSansConnexion 200 }) @{}
        $Constats[0].Gravite | Should BeExactly 'Moyen'
        $Constats.Clear()
        $Admin = New-CompteSimule 'adm' -JoursSansConnexion 200
        Test-ControleUtilisateursInactifs @((New-CompteSimule 'old1' -JoursSansConnexion 200), $Admin) @{ ([string]$Admin['distinguishedname']) = 'adm' }
        $Constats.Count | Should Be 1
        $Constats[0].Gravite | Should BeExactly 'Faible'
    }
    It 'compte Invité activé : « Important » ; désactivé : rien' {
        $Invite = New-CompteSimule 'Invité' -Autres @{ objectsid = (Get-SidEnOctets "$SidDomaineTest-501") }
        Test-ControleInvite @($Invite) $SidDomaineTest
        $Constats.Count | Should Be 1
        $Constats.Clear()
        $Invite['useraccountcontrol'] = 0x202
        Test-ControleInvite @($Invite) $SidDomaineTest
        $Constats.Count | Should Be 0
    }
}

Describe 'Ordinateurs' {
    BeforeEach { $Constats.Clear() }
    It 'délégation sans limite sur un PC : « Critique »' {
        Test-ControleDelegation @(New-MachineSimulee 'PC1' -Uac (0x1000 + 0x80000)) @()
        $Constats[0].Gravite | Should BeExactly 'Critique'
    }
    It 'contrôleur de domaine en 2012 R2 : « Critique »' {
        Test-ControleSystemesObsoletes @(New-MachineSimulee 'DC1' 'Windows Server 2012 R2 Standard') @()
        $Constats[0].Gravite | Should BeExactly 'Critique'
    }
    It '1 PC Windows 10 en service : « Moyen » ; 5 : « Important » ; un Windows 7 éteint depuis longtemps est ignoré' {
        Test-ControleSystemesObsoletes @() @((New-MachineSimulee 'PC1' 'Windows 10 Pro'), (New-MachineSimulee 'VIEUX' 'Windows 7 Professionnel' -JoursSansConnexion 400))
        $Constats.Count | Should Be 1
        $Constats[0].Gravite | Should BeExactly 'Moyen'
        $Constats.Clear()
        Test-ControleSystemesObsoletes @() @(1..5 | ForEach-Object { New-MachineSimulee "PC$_" 'Windows 10 Pro' })
        $Constats[0].Gravite | Should BeExactly 'Important'
    }
    It 'pas de LAPS : « Important » ; 1 PC sur 5 : « Moyen » ; 5 sur 5 : rien' {
        $SansLaps = @(1..5 | ForEach-Object { New-MachineSimulee "PC$_" })
        Test-ControleLaps $false $SansLaps
        $Constats[0].Gravite | Should BeExactly 'Important'
        $Constats.Clear()
        $UnSurCinq = @((New-MachineSimulee 'PC1' -Autres @{ 'mslaps-passwordexpirationtime' = 1 })) + @(2..5 | ForEach-Object { New-MachineSimulee "PC$_" })
        Test-ControleLaps $true $UnSurCinq
        $Constats[0].Gravite | Should BeExactly 'Moyen'
        $Constats[0].Phrase | Should Match '^Seul 1 ordinateur sur 5 change'
        $Constats.Clear()
        Test-ControleLaps $true @(1..5 | ForEach-Object { New-MachineSimulee "PC$_" -Autres @{ 'ms-mcs-admpwdexpirationtime' = 1 } })
        $Constats.Count | Should Be 0
    }
    It '10 ordinateurs inactifs depuis 6 mois : « Faible »' {
        Test-ControleOrdinateursInactifs @(1..10 | ForEach-Object { New-MachineSimulee "OLD$_" -JoursSansConnexion 200 })
        $Constats[0].Gravite | Should BeExactly 'Faible'
    }
}

Describe 'Configuration du domaine' {
    BeforeEach { $Constats.Clear() }
    It '« Tout le monde » dans pré-Windows 2000 : « Important »' {
        Test-ControleAccesAnonyme @{ member = @('CN=S-1-1-0,CN=ForeignSecurityPrincipals,DC=test,DC=lab', 'CN=Utilisateurs authentifiés,CN=WellKnown,DC=test,DC=lab') }
        $Constats[0].Gravite | Should BeExactly 'Important'
    }
    It 'pré-Windows 2000 avec « Utilisateurs authentifiés » seulement : rien' {
        Test-ControleAccesAnonyme @{ member = 'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=test,DC=lab' }
        $Constats.Count | Should Be 0
    }
    It 'corbeille désactivée : « Faible » ; activée : rien' {
        Test-ControleCorbeille @{ 'msds-enabledfeaturebl' = $null }
        $Constats.Count | Should Be 1
        $Constats.Clear()
        Test-ControleCorbeille @{ 'msds-enabledfeaturebl' = 'CN=NTDS Settings,CN=DC1' }
        $Constats.Count | Should Be 0
    }
    It 'niveau fonctionnel 2012 R2 (6) : « Faible » ; 2016 (7) : rien' {
        Test-ControleNiveauDomaine (New-DomaineSimule -Niveau 6)
        $Constats.Count | Should Be 1
        $Constats.Clear()
        Test-ControleNiveauDomaine (New-DomaineSimule -Niveau 7)
        $Constats.Count | Should Be 0
    }
    It 'mot de passe « cpassword » dans une GPO : « Critique » ; SYSVOL illisible : le contrôle plante (non vérifié)' {
        $Dossier = Join-Path $TestDrive 'Policies\{GUID}\Machine\Preferences\Groups'
        New-Item -ItemType Directory -Force -Path $Dossier | Out-Null
        Set-Content -LiteralPath (Join-Path $Dossier 'Groups.xml') -Value '<Groups><User><Properties cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="Administrateur"/></User></Groups>'
        Test-ControleMotsDePasseGpo (Join-Path $TestDrive 'Policies')
        $Constats[0].Gravite | Should BeExactly 'Critique'
        { Test-ControleMotsDePasseGpo (Join-Path $TestDrive 'Introuvable') } | Should Throw
    }
}

# SIG # Begin signature block
# MIInXgYJKoZIhvcNAQcCoIInTzCCJ0sCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBm3TxXTxWsA33K
# dn9Zk3QF304/UcQmvW2OKA8oUmAP3KCCIBIwggXJMIIEsaADAgECAhAbtY8lKt8j
# AEkoya49fu0nMA0GCSqGSIb3DQEBDAUAMH4xCzAJBgNVBAYTAlBMMSIwIAYDVQQK
# ExlVbml6ZXRvIFRlY2hub2xvZ2llcyBTLkEuMScwJQYDVQQLEx5DZXJ0dW0gQ2Vy
# dGlmaWNhdGlvbiBBdXRob3JpdHkxIjAgBgNVBAMTGUNlcnR1bSBUcnVzdGVkIE5l
# dHdvcmsgQ0EwHhcNMjEwNTMxMDY0MzA2WhcNMjkwOTE3MDY0MzA2WjCBgDELMAkG
# A1UEBhMCUEwxIjAgBgNVBAoTGVVuaXpldG8gVGVjaG5vbG9naWVzIFMuQS4xJzAl
# BgNVBAsTHkNlcnR1bSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTEkMCIGA1UEAxMb
# Q2VydHVtIFRydXN0ZWQgTmV0d29yayBDQSAyMIICIjANBgkqhkiG9w0BAQEFAAOC
# Ag8AMIICCgKCAgEAvfl4+ObVgAxknYYblmRnPyI6HnUBfe/7XGeMycxca6mR5rlC
# 5SBLm9qbe7mZXdmbgEvXhEArJ9PoujC7Pgkap0mV7ytAJMKXx6fumyXvqAoAl4Va
# qp3cKcniNQfrcE1K1sGzVrihQTib0fsxf4/gX+GxPw+OFklg1waNGPmqJhCrKtPQ
# 0WeNG0a+RzDVLnLRxWPa52N5RH5LYySJhi40PylMUosqp8DikSiJucBb+R3Z5yet
# /5oCl8HGUJKbAiy9qbk0WQq/hEr/3/6zn+vZnuCYI+yma3cWKtvMrTscpIfcRnNe
# GWJoRVfkkIJCu0LW8GHgwaM9ZqNd9BjuiMmNF0UpmTJ1AjHuKSbIawLmtWJFfzcV
# WiNoidQ+3k4nsPBADLxNF8tNorMe0AZa3faTz1d1mfX6hhpneLO/lv403L3nUlbl
# s+V1e9dBkQXcXWnjlQ1DufyDljmVe2yAWk8TcsbXfSl6RLpSpCrVQUYJIP4ioLZb
# MI28iQzV13D4h1L92u+sUS4Hs07+0AnacO+Y+lbmbdu1V0vc5SwlFcieLnhO+Nqc
# noYsylfzGuXIkosagpZ6w7xQEmnYDlpGizrrJvojybawgb5CAKT41v4wLsfSRvbl
# jnX98sy50IdbzAYQYLuDNbdeZ95H7JlI8aShFf6tjGKOOVVPORa5sWOd/7cCAwEA
# AaOCAT4wggE6MA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFLahVDkCw6A/joq8
# +tT4HKbROg79MB8GA1UdIwQYMBaAFAh2zcsH/yT2xc3tu5C84oQ3RnX3MA4GA1Ud
# DwEB/wQEAwIBBjAvBgNVHR8EKDAmMCSgIqAghh5odHRwOi8vY3JsLmNlcnR1bS5w
# bC9jdG5jYS5jcmwwawYIKwYBBQUHAQEEXzBdMCgGCCsGAQUFBzABhhxodHRwOi8v
# c3ViY2Eub2NzcC1jZXJ0dW0uY29tMDEGCCsGAQUFBzAChiVodHRwOi8vcmVwb3Np
# dG9yeS5jZXJ0dW0ucGwvY3RuY2EuY2VyMDkGA1UdIAQyMDAwLgYEVR0gADAmMCQG
# CCsGAQUFBwIBFhhodHRwOi8vd3d3LmNlcnR1bS5wbC9DUFMwDQYJKoZIhvcNAQEM
# BQADggEBAFHCoVgWIhCL/IYx1MIy01z4S6Ivaj5N+KsIHu3V6PrnCA3st8YeDrJ1
# BXqxC/rXdGoABh+kzqrya33YEcARCNQOTWHFOqj6seHjmOriY/1B9ZN9DbxdkjuR
# mmW60F9MvkyNaAMQFtXx0ASKhTP5N+dbLiZpQjy6zbzUeulNndrnQ/tjUoCFBMQl
# lVXwfqefAcVbKPjgzoZwpic7Ofs4LphTZSJ1Ldf23SIikZbr3WjtP6MZl9M7JYjs
# NhI9qX7OAo0FmpKnJ25FspxihjcNpDOO16hO0EoXQ0zF8ads0h5YbBRRfopUofbv
# n3l6XYGaFpAP4bvxSgD5+d2+7arszgowggZBMIIEKaADAgECAhAypfw8hl+z1GOu
# 260HHlxgMA0GCSqGSIb3DQEBCwUAMFYxCzAJBgNVBAYTAlBMMSEwHwYDVQQKExhB
# c3NlY28gRGF0YSBTeXN0ZW1zIFMuQS4xJDAiBgNVBAMTG0NlcnR1bSBDb2RlIFNp
# Z25pbmcgMjAyMSBDQTAeFw0yNjEyMTkxNTQ1NDVaFw0yNzEyMTkxNTQ1NDRaMGcx
# CzAJBgNVBAYTAkZSMR4wHAYDVQQIDBVBdXZlcmduZS1SaMO0bmUtQWxwZXMxEDAO
# BgNVBAcMB1R1bGxpbnMxEjAQBgNVBAoMCVNFUkVOSVQzODESMBAGA1UEAwwJU0VS
# RU5JVDM4MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAya0nupfH34FO
# Qb9Pia+e14lYXermEJLapFhHeH4Zh3aO0nb+ea8OVRX9gDF8n6ez8RdYRbE61wqX
# I86FqMNA1U24Z3c1q1RHjzseODit93rRAOP11H1uVFHGUOFQ8wCMon92YIqsv29x
# VlIre0BDaw3aGQkM+OcWmIvGEByegkZC1KPcErAPewDCTZbl3q15unPO1H0uQU8t
# 1U0n9BKsNU3nslG9JKCY8xjb7wXAN3jIpd3U8fwZV5TSX2xL3+DZdjU6CLjbTl2s
# xAB34rMeF6HmaGMf0CRrXyjoSndbs9Rc2tCpJbxDPkgHDYJW2Qg5YuO2ZUMz0w87
# AghHmRux12Mop9UuQLbjvkG7iAdLdQs1TZqd0eMc+Vr057RTH0vceyUGJY/hrwSl
# gb0lcPbYAwSOi74jcxmaTFPFvpGkXCo0ivqFAXXmybgr+EtkTrglKu7ire7lKrtc
# MTJSjs1Ct5zFvS+I49QX99XRjZnlAZXhd6+1v1iI84gYFibA7G5vAgMBAAGjggF4
# MIIBdDAMBgNVHRMBAf8EAjAAMD0GA1UdHwQ2MDQwMqAwoC6GLGh0dHA6Ly9jY3Nj
# YTIwMjEuY3JsLmNlcnR1bS5wbC9jY3NjYTIwMjEuY3JsMHMGCCsGAQUFBwEBBGcw
# ZTAsBggrBgEFBQcwAYYgaHR0cDovL2Njc2NhMjAyMS5vY3NwLWNlcnR1bS5jb20w
# NQYIKwYBBQUHMAKGKWh0dHA6Ly9yZXBvc2l0b3J5LmNlcnR1bS5wbC9jY3NjYTIw
# MjEuY2VyMB8GA1UdIwQYMBaAFN10XUwA23ufoHTKsW73PMAywHDNMB0GA1UdDgQW
# BBQenl0BYBQFJCXTzLL3Tox70wzNWTBLBgNVHSAERDBCMAgGBmeBDAEEATA2Bgsq
# hGgBhvZ3AgUBBDAnMCUGCCsGAQUFBwIBFhlodHRwczovL3d3dy5jZXJ0dW0ucGwv
# Q1BTMBMGA1UdJQQMMAoGCCsGAQUFBwMDMA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG
# 9w0BAQsFAAOCAgEANRnIKNXarZnZY4+RXaw+yhPNnhF5a1fA/X6whuYKku9NMPEt
# U2uSqETXpFk7P366csdJAtHDklDuhz3Gx8njKObog7s+riYzFLV7obh/VWNSY187
# uqLuZNtCJ6nhijnAigTdHjT5tCFPnC/zGaw5s+HcGi/gv7KPlCQRbGVBNAbx/jmc
# DMxo5rw0MQETaqHhPyYO2lI2V2IwEiMDtkmLTHEYYTRQdehCS3JmXx25xoUOpKWA
# x+vO6DXSFdfczh62wgdhqJz34BLZD48uINlSxQ6XxRDJHZ/6mViqhFj7kt2xv0Uu
# pLReBfBzLr8zu1Uu1Gc4rSPq2AumBUpIr6LM3k6YEuKtDLZRP8FugjVOCwcBKjai
# MPfS+gtz55OK/uvdev8RZvDpBiLdalH6hyQPjohmdrNZkR1hH4vLbFIqFmWqyqqF
# WOVeeGr66Vnik5Yl2k9BYVRWeQ9BVB1wbDK//qs43UDipkOW6gI608mMmdfXo07B
# Gj4WehYn1RvRMzzDEH6ySy8LA2JkPki2TrWAd5Or0pIx5PT0hQPOlIf4UeWxHQ4W
# 13IgKVsaW215RIXdPYfPzPPuCzBZSv52ALhez03DHEhYqvSLkfSz1MiYFEgXfA2T
# lwbWSHNgkveYEltdJ/PVDmPSJ+rv9EQ7yYkuHC0IRT6LjdxO3TnY3KBYeDYwggaC
# MIIEaqADAgECAhAo8HfBHDa9/l90MkdwJy4DMA0GCSqGSIb3DQEBDAUAMFYxCzAJ
# BgNVBAYTAlBMMSEwHwYDVQQKExhBc3NlY28gRGF0YSBTeXN0ZW1zIFMuQS4xJDAi
# BgNVBAMTG0NlcnR1bSBUaW1lc3RhbXBpbmcgMjAyMSBDQTAeFw0yNjAzMTEwNzM0
# NTRaFw0zNjAyMjcwNzM0NTRaMFAxCzAJBgNVBAYTAlBMMSEwHwYDVQQKDBhBc3Nl
# Y28gRGF0YSBTeXN0ZW1zIFMuQS4xHjAcBgNVBAMMFUNlcnR1bSBUaW1lc3RhbXAg
# MjAyNjCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALi9zfBw+xI12hi2
# F9uNQBNOSTkTIi13fuh3DiWybI5392bBfJw6tO7zDs7UqP/rejVf4xFTU3XNOPsu
# OFkP5SPFsnWwn3VJL+NhNhsuujvYsQtaQnvNo1wk46reTgws1L8OFEdKaxgyqT4z
# OQx81mLwNZSqXNU9Rrb9oAJWJF4Mydz+C1ebu0D0+vgM3tqAQ8TU203fqgKCPqId
# HloaFqH9eyR+8tnpmy2hnnN59ZOtmsuHeRwf5iTOhlhf0d/qqquLOSIGPgGVL1Hj
# 5XBUox2OE7tQRr+l/xxNbL6OuwBO4Aa2EbuxYg37cpXv5i2/lTL4NASB/duf9W4f
# jA3Ro+GP+bC54n2OYiM3Cq8z92ejx8F5HWO2e4/75eC95B9tMw/eq7109GDyW2+2
# ut5Bn0o8MXJTERkyystWbqcnUkomA97qfiDCwvpWuOMdfTOksXe9S+xDxOJaCbiy
# TivgPulxcT+tfQTRXBr5UwtPvc+INnafOEilzVHA11tv+pHcylryxBc08cUihf/t
# tqkZS0bmx3VxQay8uohaTp0//ECA9vYGW51SKdJMJhXvKyIdBLy8WYNchTt8yRIT
# v9Adxg9JqGujh+TnP1bW3aQjFtlEl7SzgNeI8OVA/CJAWWUuRT3Au9ToOpHy/flr
# rknhN4heEw7/6ILMv4HSsj0YZ4otAgMBAAGjggFQMIIBTDB1BggrBgEFBQcBAQRp
# MGcwOwYIKwYBBQUHMAKGL2h0dHA6Ly9zdWJjYS5yZXBvc2l0b3J5LmNlcnR1bS5w
# bC9jdHNjYTIwMjEuY2VyMCgGCCsGAQUFBzABhhxodHRwOi8vc3ViY2Eub2NzcC1j
# ZXJ0dW0uY29tMB8GA1UdIwQYMBaAFL5UAi+/QGxzQ86sCSVOnkNEGu7gMAwGA1Ud
# EwEB/wQCMAAwOQYDVR0fBDIwMDAuoCygKoYoaHR0cDovL3N1YmNhLmNybC5jZXJ0
# dW0ucGwvY3RzY2EyMDIxLmNybDAWBgNVHSUBAf8EDDAKBggrBgEFBQcDCDAOBgNV
# HQ8BAf8EBAMCB4AwIgYDVR0gBBswGTAIBgZngQwBBAIwDQYLKoRoAYb2dwIFAQsw
# HQYDVR0OBBYEFCM5aiirmhKnpKfyH/lFmr+N/oIDMA0GCSqGSIb3DQEBDAUAA4IC
# AQBm/pObrAveTqYFPCSthxNVwBHTW4TfuBQY2KGCdMlH6ALjVPYf2XARNGMTXScR
# 0JQ2/c2LxLpoHHhRwxFf3d933DhFS165rYj6iPSQKm41rc9AMpTCjMdmai1aK9o8
# 70pOzTzLRhWFVIxm+5Qf+t4V5z14tPoUsAWdfRKD1Zzvzfe5AHlE9rxOZcGROiUL
# xs3Edf7ZJ8RZI0jzD9juj2oEX2XS7BVKuNCK1W0h1mjapv028yqo8UtZh5/1Ib48
# Yyp88BDYShh5PSGUUuS5tYXVfcduIPBe3PdNTYRYdT5VNxkwLgjMzIcr/6SH2fej
# FJDjnCxjvXLuarErJg/IdI+hXdGIBDVOGv1zrkF4ktoQvFZIp5DIAYh0GwyUhc87
# qqn5UaYTj2+iyiBDSNh7aGCrkuAnqg7Qh7frhX+QhMGeJ9SpLpnG76qN85hLyjvY
# R6gRYiLTj8G4fxjqV400/buPw0rBo9yJZyq/8cGdCOLPOYf9qpefTcrZKeO9pg+U
# JHx8UABbaTqizRxm8sUSEycccCCFhIit3AI/3wGuSOADeiA676NcQ7+dsP04Yvzv
# dN7pTZNyg672WpBDJdg0eItHl4yomvNeIOWh1qs4QqOW6TI8Ocsi4uSDTLorxLUD
# nBTwKQzzpxd1YUctEgRh32R0J9FkFkeEruJU94RljFr1uDCCBrkwggShoAMCAQIC
# EQCZo4AKJlU7ZavcboSms+o5MA0GCSqGSIb3DQEBDAUAMIGAMQswCQYDVQQGEwJQ
# TDEiMCAGA1UEChMZVW5pemV0byBUZWNobm9sb2dpZXMgUy5BLjEnMCUGA1UECxMe
# Q2VydHVtIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MSQwIgYDVQQDExtDZXJ0dW0g
# VHJ1c3RlZCBOZXR3b3JrIENBIDIwHhcNMjEwNTE5MDUzMjE4WhcNMzYwNTE4MDUz
# MjE4WjBWMQswCQYDVQQGEwJQTDEhMB8GA1UEChMYQXNzZWNvIERhdGEgU3lzdGVt
# cyBTLkEuMSQwIgYDVQQDExtDZXJ0dW0gQ29kZSBTaWduaW5nIDIwMjEgQ0EwggIi
# MA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCdI88EMCM7wUYs5zNzPmNdenW6
# vlxNur3rLfi+5OZ+U3iZIB+AspO+CC/bj+taJUbMbFP1gQBJUzDUCPx7BNLgid1T
# yztVLn52NKgxxu8gpyTr6EjWyGzKU/gnIu+bHAse1LCitX3CaOE13rbuHbtrxF2t
# PU8f253QgX6eO8yTbGps1Mg+yda3DcTsOYOhSYNCJiL+5wnjZ9weoGRtvFgMHtJg
# 6i671OPXIciiHO4Lwo2p9xh/tnj+JmCQEn5QU0NxzrOiRna4kjFaA9ZcwSaG7WAx
# eC/xoZSxF1oK1UPZtKVt+yrsGKqWONoK6f5EmBOAVEK2y4ATDSkb34UD7JA32f+R
# m0wsr5ajzftDhA5mBipVZDjHpwzv8bTKzCDUSUuUmPo1govD0RwFcTtMXcfJtm1i
# +P2UNXadPyYVKRxKQATHN3imsfBiNRdN5kiVVeqP55piqgxOkyt+HkwIA4gbmSc3
# hD8ke66t9MjlcNg73rZZlrLHsAIV/nJ0mmgSjBI/TthoGJDydekOQ2tQD2Dup/+s
# KQptalDlui59SerVSJg8gAeV7N/ia4mrGoiez+SqV3olVfxyLFt3o/OQOnBmjhKU
# ANoKLYlKmUpKEFI0PfoT8Q1W/y6s9LTI6ekbi0igEbFUIBE8KDUGfIwnisEkBw5K
# cBZ3XwnHmfznwlKo8QIDAQABo4IBVTCCAVEwDwYDVR0TAQH/BAUwAwEB/zAdBgNV
# HQ4EFgQU3XRdTADbe5+gdMqxbvc8wDLAcM0wHwYDVR0jBBgwFoAUtqFUOQLDoD+O
# irz61PgcptE6Dv0wDgYDVR0PAQH/BAQDAgEGMBMGA1UdJQQMMAoGCCsGAQUFBwMD
# MDAGA1UdHwQpMCcwJaAjoCGGH2h0dHA6Ly9jcmwuY2VydHVtLnBsL2N0bmNhMi5j
# cmwwbAYIKwYBBQUHAQEEYDBeMCgGCCsGAQUFBzABhhxodHRwOi8vc3ViY2Eub2Nz
# cC1jZXJ0dW0uY29tMDIGCCsGAQUFBzAChiZodHRwOi8vcmVwb3NpdG9yeS5jZXJ0
# dW0ucGwvY3RuY2EyLmNlcjA5BgNVHSAEMjAwMC4GBFUdIAAwJjAkBggrBgEFBQcC
# ARYYaHR0cDovL3d3dy5jZXJ0dW0ucGwvQ1BTMA0GCSqGSIb3DQEBDAUAA4ICAQB1
# iFgP5Y9QKJpTnxDsQ/z0O23JmoZifZdEOEmQvo/79PQg9nLF/GJe6ZiUBEyDBHMt
# FRK0mXj3Qv3gL0sYXe+PPMfwmreJHvgFGWQ7XwnfMh2YIpBrkvJnjwh8gIlNlUl4
# KENTK5DLqsYPEtRQCw7R6p4s2EtWyDDr/M58iY2UBEqfUU/ujR9NuPyKk0bEcEi6
# 2JGxauFYzZ/yld13fHaZskIoq2XazjaD0pQkcQiIueL0HKiohS6XgZuUtCKA7S6C
# HttZEsObQJ1j2s0urIDdqF7xaXFVaTHKtAuMfwi0jXtF3JJphrJfc+FFILgCbX/u
# YBPBlbBIP4Ht4xxk2GmfzMn7oxPITpigQFJFWuzTMUUgdRHTxaTSKRJ/6Uh7ki/p
# Fjf9sUASWgxT69QF9Ki4JF5nBIujxZ2sOU9e1HSCJwOfK07t5nnzbs1LbHuAIGJs
# RJiQ6HX/DW1XFOlXY1rc9HufFhWU+7Uk+hFkJsfzqBz3pRO+5aI6u5abI4Qws4Ya
# eJH7H7M8X/YNoaArZbV4Ql+jarKsE0+8XvC4DJB+IVcvC9Ydqahi09mjQse4fxfe
# f0L7E3hho2O3bLDM6v60rIRUCi2fJT2/IRU5ohgyTch4GuYWefSBsp5NPJh4QRTP
# 9DC3gc5QEKtbrTY0Ka87Web7/zScvLmvQBm8JDFpDjCCBrkwggShoAMCAQICEQDn
# /2nHOzXOS5Em2HR8aKWHMA0GCSqGSIb3DQEBDAUAMIGAMQswCQYDVQQGEwJQTDEi
# MCAGA1UEChMZVW5pemV0byBUZWNobm9sb2dpZXMgUy5BLjEnMCUGA1UECxMeQ2Vy
# dHVtIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MSQwIgYDVQQDExtDZXJ0dW0gVHJ1
# c3RlZCBOZXR3b3JrIENBIDIwHhcNMjEwNTE5MDUzMjA3WhcNMzYwNTE4MDUzMjA3
# WjBWMQswCQYDVQQGEwJQTDEhMB8GA1UEChMYQXNzZWNvIERhdGEgU3lzdGVtcyBT
# LkEuMSQwIgYDVQQDExtDZXJ0dW0gVGltZXN0YW1waW5nIDIwMjEgQ0EwggIiMA0G
# CSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDpEh8ENe25XXrFppVBvoplf0530W0l
# ddNmjtv4YSh/f7eDQKFaIqc7tHj7ox+u8vIsJZlroakUeMS3i3T8aJRC+eQs4FF0
# GqvkM6+WZO8kmzZfxmZaBYmMLs8FktgFYCzywmXeQ1fEExflee2OpbHVk665eXRH
# jH7MYZIzNnjl2m8Hy8ulB9mR8wL/W0v0pjKNT6G0sfrx1kk+3OGosFUb7yWNnVkW
# KU4qSxLv16kJ6oVJ4BSbZ4xMak6JLeB8szrK9vwGDpvGDnKCUMYL3NuviwH1x4gZ
# G0JAXU3x2pOAz91JWKJSAmRy/l0s0l5bEYKolg+DMqVhlOANd8Yh5mkQWaMEvBRE
# /kAGzIqgWhwzN2OsKIVtO8mf5sPWSrvyplSABAYa13rMYnzwfg08nljZHghquCJY
# Ca/xHK9acev9UD7Y+usr15d7mrszzxhF1JOr1Mpup2chNSBlyOObhlSO16rwrffV
# rg/SzaKfSndS5swRhr8bnDqNJY9TNyEYvBYpgF95K7p0g4LguR4A++Z1nFIHWVY5
# v0fNVZmgzxD9uVo/gta3onGOQj3JCxgYx0KrCXu4yc9QiVwTFLWbNdHFSjBCt5/8
# Q9pLuRhVocdCunhcHudMS1CGQ/Rn0+7P+fzMgWdRKfEOh/hjLrnQ8BdJiYrZNxvI
# OhM2aa3zEDHNwwIDAQABo4IBVTCCAVEwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4E
# FgQUvlQCL79AbHNDzqwJJU6eQ0Qa7uAwHwYDVR0jBBgwFoAUtqFUOQLDoD+Oirz6
# 1PgcptE6Dv0wDgYDVR0PAQH/BAQDAgEGMBMGA1UdJQQMMAoGCCsGAQUFBwMIMDAG
# A1UdHwQpMCcwJaAjoCGGH2h0dHA6Ly9jcmwuY2VydHVtLnBsL2N0bmNhMi5jcmww
# bAYIKwYBBQUHAQEEYDBeMCgGCCsGAQUFBzABhhxodHRwOi8vc3ViY2Eub2NzcC1j
# ZXJ0dW0uY29tMDIGCCsGAQUFBzAChiZodHRwOi8vcmVwb3NpdG9yeS5jZXJ0dW0u
# cGwvY3RuY2EyLmNlcjA5BgNVHSAEMjAwMC4GBFUdIAAwJjAkBggrBgEFBQcCARYY
# aHR0cDovL3d3dy5jZXJ0dW0ucGwvQ1BTMA0GCSqGSIb3DQEBDAUAA4ICAQC4k1l3
# yUwV/ZQHCKCneqAs8EGTnwEUJLdDpokN/dMhKjK0rR5qX8nIIHzxpQR3TAw2IRw1
# Uxsr2PliG3bCFqSdQTUbfaTq6V3vBzEebDru9QFjqlKnxCF2h1jhLNFFplbPJiW+
# JSnJTh1fKEqEdKdxgl9rVTvlxfEJ7exOn25MGbd/wGPwuSmMxRJVO0wnqgS7kmoJ
# jNF9zqeehFSDDP8ZVkWg4EZ2tIS0M3uZmByRr+1Lkwjjt8AtW83mVnZTyTsOb+FN
# fwJY7DS4FmWhkRbgcHRetreoTirPOr/ozyDKhT8MTSTf6Lttg6s6T/u08mDWw6HK
# 04ZRDfQ9sb77QV8mKgO44WGP31vXnVKoWVJpFBjPvjL8/Zck/5wXX2iqjOaLStFO
# R/IQki+Ehn4zlcgVm22ZVCBPF+l8nAwUUShCtKuSU7GmZLKCmmxQMkSiWILTm8Et
# VD6AxnJhoq8EnhjEEyUoflkeRF2WhFiVQOmWTwZRr44IxWGkNJC6tTorW5rl2Zl+
# 2e9JLPYf3pStAPMDoPKIjVXd6NW2+fZrNUBeDo2eOa5Fn7Brs/HLQff5Xgris5Me
# UbdVgDrF8uxO6cLPvZPo63j62SsNg55pTWk9fUIF9iPoRbb4QurjoY/woI1RAOKt
# YtTic6aAJq3u83RIPpGXBSJKwx4KJAOZnCDCtTGCBqIwggaeAgEBMGowVjELMAkG
# A1UEBhMCUEwxITAfBgNVBAoTGEFzc2VjbyBEYXRhIFN5c3RlbXMgUy5BLjEkMCIG
# A1UEAxMbQ2VydHVtIENvZGUgU2lnbmluZyAyMDIxIENBAhAypfw8hl+z1GOu260H
# HlxgMA0GCWCGSAFlAwQCAQUAoIGEMBgGCisGAQQBgjcCAQwxCjAIoAKAAKECgAAw
# GQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisG
# AQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEICEAALyA0By82yKfvxNpPJDeplqiBs87
# wOLcLLsIZ6zlMA0GCSqGSIb3DQEBAQUABIIBgB3UaNUvPeBFwm/p9xaOTV+CJWZc
# cZ2fUSAb3ggyb50b3V3TQaXT0s3mNcFGnCALJJaZYYkz5JEZrvbA4I0yn7fdMbHu
# OrJu0OItxH2HyT2X2KqQ6gQNlhfs7yvZHAr/apsk6ivrXd5UBwxuUzszy5ap3ZEC
# RHMsj7M8sR+TWijGg2NV5TMEbnOR5nyHKXQueEQdxFTVe4NlDiSyzSiKTunI9lRp
# N4JviQ1DR6hS0sTOYasuJv9uIhgSCEUbLaIklalFUVJtRiE5ZLPZbs2PQT/XXL3P
# 5/FTMV/q7hti/fpxqaawdnrRNM40Knj9mpopzyCaNEbUGiqcs9VLGvFI1vMBVxkk
# OgAeS9Zlpcg0ZG3bdOA02ueldDv8Z0ZVjtrPadHTmGAjDSToTv2L37APaeOJ4dbl
# Vyjo2XIUwnaWYCN8sLdrPGsNeXhLy36shExX9uNMgfJP7ohGK7e4DDZrXA1nJ+FO
# WJcMP7MI0QwoCghLyjw3N149nTOlvHani1liAKGCBAIwggP+BgkqhkiG9w0BCQYx
# ggPvMIID6wIBATBqMFYxCzAJBgNVBAYTAlBMMSEwHwYDVQQKExhBc3NlY28gRGF0
# YSBTeXN0ZW1zIFMuQS4xJDAiBgNVBAMTG0NlcnR1bSBUaW1lc3RhbXBpbmcgMjAy
# MSBDQQIQKPB3wRw2vf5fdDJHcCcuAzANBglghkgBZQMEAgIFAKCCAVYwGgYJKoZI
# hvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjEyMjExMjAz
# NDNaMDcGCyqGSIb3DQEJEAIvMSgwJjAkMCIEIIW+kOEK0kONfMkotq9IsJqyCBd8
# 7PiwEmxY05EFJcQ8MD8GCSqGSIb3DQEJBDEyBDD5rglZiEQeUJwwHsc/5XAk+uO3
# hQbwlp4o/TNsOfsbaAhrbsAvijb9DJaINku2Zm8wgZ8GCyqGSIb3DQEJEAIMMYGP
# MIGMMIGJMIGGBBRXFGhBDKha80JO+RZKUTYQ9NONmDBuMFqkWDBWMQswCQYDVQQG
# EwJQTDEhMB8GA1UEChMYQXNzZWNvIERhdGEgU3lzdGVtcyBTLkEuMSQwIgYDVQQD
# ExtDZXJ0dW0gVGltZXN0YW1waW5nIDIwMjEgQ0ECECjwd8EcNr3+X3QyR3AnLgMw
# DQYJKoZIhvcNAQEBBQAEggIAJpDTnAiX2gxlYTfRul+wUYgowYAafjGw4824/Fh/
# +Xm9i21cko0By+3tUtjagHxAGGX987GyleN7Im7B+l5IuFq+lksq8BObeQnb1a6B
# MasrbjkD+7AKyEIr9s2AbmwTHEr+AJ0FN8EK7Sh7UrW3dL70jyUpPZmesmXsfzEY
# hpRvQ3eBvBfxLk2DTSDxyVXKRcvg4lZznCI5ZJCJdBEqutlr0DedzlSAoSqK0mLX
# Ay8a51imQDNAewz7zmJsSYuDRcq1s/PGXQrtVVb7Ys/uYuZ8HWPIXKkDfuZhI9Nr
# UktkH/YawapSrpFlpsh2ngzfx44+XsSz5JDRr53BjI2USomlcAGlgPpNGFQBN+lW
# mBcTwFcJ+KtL5uOShfvbqepEeFe6c+Kn4qWV5+ZjgEj/vcVUvc8ERN2RrVpRo+1/
# KuZBiHY6gcf2ya4wH6SIUyKPVX0NanT8hEqBDdYM+v8VPsgJOBZJA0408K8BrSz2
# CFgmjaWuV8pseV/B7lLbstLoYpIbwVwIWf2QpF/KNdpC07kafo8RDFtMLNG3LUP3
# zBum/LeR1AiVvqesViCKHhYJImWuT6GuZJZoR1sEpYdPq0aauB+X9VyqiTxutXAW
# ZaHVqHhwdRaRDqSt8qGCNFpP+uvIrV5RG90WFwHUQWtQEX/cty6e2i2pbUValDdM
# lis=
# SIG # End signature block
