<#PSScriptInfo
.VERSION 0.1.1
.GUID 72b775f9-1ba4-4fa2-911c-cf941640d773
.AUTHOR Sébastien Mastain
.COMPANYNAME Pactio
.COPYRIGHT (c) 2026 Sebastien Mastain - Tous droits reserves (Pactio). Gratuit, usage libre y compris chez vos clients. Revente et redistribution interdites.
.TAGS ActiveDirectory AD Audit Security Bilan French Sysadmin MSP ReadOnly
.LICENSEURI https://github.com/sebastienmastain/bilan-express-ad/blob/main/LICENCE.txt
.PROJECTURI https://github.com/sebastienmastain/bilan-express-ad
.RELEASENOTES 0.1.1 - accords selon le nombre (plus de « (s) »), phrase « mot de passe vide » précisée. 0.1.0 - première version : note sur 100 de l'annuaire Active Directory et les 5 points les plus graves, en lecture seule, avec un simple compte du domaine.
#>

<#
.SYNOPSIS
    Pactio · Bilan express AD (gratuit) : note sur 100 de l'annuaire Active Directory + les 5 points les plus graves.

.DESCRIPTION
    À lancer sur un PC ou un serveur du domaine, avec un simple compte utilisateur du domaine.
        .\Bilan-Express-AD.ps1 -Client "Cabinet Martin"

    LECTURE SEULE STRICTE : le bilan ne fait que des recherches LDAP dans l'annuaire et lit les
    stratégies de groupe (dossier SYSVOL). Aucune écriture, aucun module à installer.

    Version gratuite : la note et les 5 points les plus graves, chacun en une phrase.
    Pour tout voir et corriger : Pactio, https://www.pactio-it.fr

.PARAMETER Client
    Nom du client, affiché sur le rapport.

.PARAMETER Dossier
    Dossier du rapport (par défaut : « Bilan_AD_<client> » à côté du script).

.NOTES
    Pactio · Bilan express AD — v0.1.1 (gratuit)
      0.1.1 (19/12/2026) — accords selon le nombre partout (plus de « (s) »), phrase « mot de passe vide » précisée (Chef 18:20).
      0.1.0 (19/12/2026) — première version (chantier P214, Chef 19/12 17:52). Contrôles écrits par Pactio.
    Prérequis : Windows 10 / 11 ou Windows Server, PowerShell 5.1, PC membre du domaine.
    Droits    : un simple utilisateur du domaine suffit.
    Licence   : gratuit, usage libre y compris chez vos clients, adaptation permise ; revente et redistribution hors pages officielles interdites (LICENCE.txt).
#>
# ==============================================================================
# (c) 2026 Sebastien Mastain - Tous droits reserves. Diffuse sous la marque Pactio.
# Licence : outil gratuit, usage libre y compris chez vos clients.
# Interdit : revendre ou redistribuer ce script ailleurs que depuis ses pages officielles.
# Contact : contact@serenit38.fr
# ==============================================================================

[CmdletBinding()]
param(
    [string]$Client = 'Client',
    [string]$Dossier
)

$Version = '0.1.1'
$SitePactio = 'https://www.pactio-it.fr'
$ErrorActionPreference = 'Stop'
$fr = [Globalization.CultureInfo]::GetCultureInfo('fr-FR')
$Maintenant = Get-Date
$Ici = Split-Path -Parent $PSCommandPath
$Client = ($Client -replace '[\\/:*?"<>|]', '').Trim(); if (-not $Client) { $Client = 'Client' }
if (-not $Dossier) { $Dossier = Join-Path $Ici ('Bilan_AD_' + $Client) }

function Etape([string]$t) { Write-Host "  > $t" -ForegroundColor Cyan }

# ---------------------------------------------------------------- Lecture de l'annuaire (LDAP, lecture seule)
Add-Type -AssemblyName System.DirectoryServices

function Get-Racine {
    try { $r = [ADSI]'LDAP://RootDSE'; [void]$r.defaultNamingContext.Value; return $r } catch { return $null }
}

# Recherche paginée : renvoie des tables (nom d'attribut en minuscules -> valeur ou tableau)
function Find-AD([string]$Filtre, [string[]]$Attributs, [string]$Base = $script:DnDomaine, [string]$Portee = 'Subtree') {
    $s = New-Object System.DirectoryServices.DirectorySearcher
    $s.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$script:Serveur/$Base")
    $s.Filter = $Filtre
    $s.PageSize = 500
    $s.SearchScope = $Portee
    $s.ServerTimeLimit = [TimeSpan]::FromSeconds(60)
    foreach ($a in $Attributs) { [void]$s.PropertiesToLoad.Add($a) }
    $res = $s.FindAll()
    try {
        foreach ($r in $res) {
            $o = @{}
            foreach ($a in $Attributs) {
                $v = $r.Properties[$a.ToLowerInvariant()]
                if ($null -eq $v -or $v.Count -eq 0) { $o[$a.ToLowerInvariant()] = $null }
                elseif ($v.Count -eq 1) { $o[$a.ToLowerInvariant()] = $v[0] }
                else { $o[$a.ToLowerInvariant()] = @($v) }
            }
            $o
        }
    } finally { $res.Dispose(); $s.Dispose() }
}

function Get-Date-AD($v) {
    if ($null -eq $v) { return $null }
    try { $n = [int64]$v; if ($n -le 0 -or $n -eq [int64]::MaxValue) { return $null }; return [DateTime]::FromFileTime($n) } catch { return $null }
}
function Test-Drapeau($uac, [int]$d) { return (([int64]$uac) -band $d) -ne 0 }
function Get-Sid($octets) { try { return (New-Object Security.Principal.SecurityIdentifier([byte[]]$octets, 0)).Value } catch { return $null } }

# ---------------------------------------------------------------- Constats
$Constats = New-Object System.Collections.Generic.List[object]
$NonVerifies = New-Object System.Collections.Generic.List[string]
$Rang = @{ Critique = 4; Important = 3; Moyen = 2; Faible = 1 }
$Retrait = @{ Critique = 20; Important = 10; Moyen = 5; Faible = 2 }

function Add-Constat([string]$Gravite, [int]$Poids, [string]$Titre, [string]$Phrase) {
    $Constats.Add([pscustomobject]@{ Gravite = $Gravite; Poids = $Poids; Titre = $Titre; Phrase = $Phrase })
}
# Chaque contrôle tourne seul : s'il échoue, il est « non vérifié », jamais compté comme bon.
function Invoke-Controle([string]$Nom, [scriptblock]$Bloc) {
    try { & $Bloc } catch { $NonVerifies.Add($Nom); Write-Verbose "$Nom : $($_.Exception.Message)" }
}
function Nb($n) { ([int]$n).ToString('N0', $fr) }
# Accord selon le nombre (0 et 1 : singulier), jamais de « (s) » (Chef 19/12 18:20)
function P($n, [string]$Un, [string]$Plusieurs) { if ([Math]::Abs([int]$n) -le 1) { $Un } else { $Plusieurs } }
function NP($n, [string]$Un, [string]$Plusieurs) { "$(Nb $n) $(P $n $Un $Plusieurs)" }

# ---------------------------------------------------------------- Programme
Write-Host ''
Write-Host '  Pactio · Bilan express AD (lecture seule)' -ForegroundColor Green
Write-Host ''

$racine = Get-Racine
if (-not $racine) {
    Write-Host '  Annuaire introuvable : lancez le bilan sur un PC ou un serveur MEMBRE du domaine, avec un compte du domaine.' -ForegroundColor Red
    exit 2
}
$script:DnDomaine = [string]$racine.defaultNamingContext.Value
$DnConfig = [string]$racine.configurationNamingContext.Value
$DnSchema = [string]$racine.schemaNamingContext.Value
$script:Serveur = [string]$racine.dnsHostName.Value
$NomDomaine = ($script:DnDomaine -split ',' | ForEach-Object { $_ -replace '^DC=', '' }) -join '.'
Etape "Domaine $NomDomaine (contrôleur interrogé : $script:Serveur)"

$dom = @(Find-AD '(objectClass=domainDNS)' @('objectSid', 'minPwdLength', 'lockoutThreshold', 'pwdProperties', 'maxPwdAge', 'ms-DS-MachineAccountQuota', 'msDS-Behavior-Version') $script:DnDomaine 'Base')[0]
$SidDomaine = Get-Sid $dom['objectsid']

# --- Comptes et groupes à privilèges (appartenance directe ou indirecte)
Etape 'Comptes à privilèges'
$Admins = @{}
$script:nbDomainAdmins = 0
Invoke-Controle 'Comptes à privilèges' {
    $sids = @("$SidDomaine-512", "$SidDomaine-518", "$SidDomaine-519", 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
    foreach ($sid in $sids) {
        $g = @(Find-AD "(objectSid=$sid)" @('distinguishedName'))
        if (-not $g) { continue }
        $dnG = [string]$g[0]['distinguishedname']
        $dnEchappe = $dnG -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a'
        $membres = @(Find-AD "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$dnEchappe))" @('sAMAccountName', 'distinguishedName'))
        if ($sid -eq "$SidDomaine-512") { $script:nbDomainAdmins = $membres.Count }
        foreach ($m in $membres) { $Admins[[string]$m['distinguishedname']] = [string]$m['samaccountname'] }
    }
}

# --- Utilisateurs
Etape 'Comptes utilisateurs'
$Users = @(Find-AD '(&(objectCategory=person)(objectClass=user))' @('sAMAccountName', 'distinguishedName', 'userAccountControl', 'pwdLastSet', 'lastLogonTimestamp', 'whenCreated', 'servicePrincipalName', 'objectSid'))
$Actifs = @($Users | Where-Object { -not (Test-Drapeau $_['useraccountcontrol'] 0x2) })
$UsersAdmins = @($Actifs | Where-Object { $Admins.ContainsKey([string]$_['distinguishedname']) })

function Get-DerniereConnexion($u) {
    $d = Get-Date-AD $u['lastlogontimestamp']
    if ($d) { return $d }
    return $null
}
function Test-Inactif($u, [int]$Jours) {
    $d = Get-DerniereConnexion $u
    $cree = $u['whencreated']
    if ($d) { return ($Maintenant - $d).TotalDays -gt $Jours }
    return ($cree -and ($Maintenant - [DateTime]$cree).TotalDays -gt $Jours)
}

Invoke-Controle 'Compte krbtgt' {
    $k = @(Find-AD '(sAMAccountName=krbtgt)' @('pwdLastSet'))[0]
    $d = Get-Date-AD $k['pwdlastset']
    if ($d) {
        $j = [int]($Maintenant - $d).TotalDays
        if ($j -gt 365) { Add-Constat 'Critique' 95 'Clé maîtresse du domaine jamais changée' "Le mot de passe du compte krbtgt, qui signe toutes les connexions du domaine, n'a pas changé depuis $(Nb $j) jours : un attaquant qui l'a volé un jour peut encore se fabriquer des accès d'administrateur." }
        elseif ($j -gt 180) { Add-Constat 'Moyen' 40 'Clé maîtresse du domaine ancienne' "Le mot de passe du compte krbtgt a $(Nb $j) jours : il devrait être changé au moins deux fois par an." }
    }
}

Invoke-Controle 'Nombre d''administrateurs' {
    if ($script:nbDomainAdmins -gt 5) { Add-Constat 'Important' 70 'Trop d''administrateurs du domaine' "$(Nb $script:nbDomainAdmins) comptes ont les pleins pouvoirs sur tout le domaine : chacun est une porte d'entrée pour un attaquant ; deux ou trois suffisent." }
}

Invoke-Controle 'Administrateurs inactifs' {
    $n = @($UsersAdmins | Where-Object { Test-Inactif $_ 90 }).Count
    if ($n -gt 0) { Add-Constat 'Important' 75 'Comptes administrateurs inutilisés mais actifs' "$(NP $n 'compte à privilèges ne s''est pas connecté' 'comptes à privilèges ne se sont pas connectés') depuis plus de 90 jours mais $(P $n 'reste actif : c''est un accès puissant' 'restent actifs : ce sont des accès puissants') que personne ne surveille." }
}

Invoke-Controle 'Mots de passe administrateurs sans expiration' {
    $n = @($UsersAdmins | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x10000 }).Count
    if ($n -gt 0) { Add-Constat 'Important' 65 'Mots de passe d''administrateurs qui n''expirent jamais' "$(NP $n 'compte à privilèges a' 'comptes à privilèges ont') un mot de passe qui n'expire jamais : un mot de passe volé il y a des années peut encore ouvrir tout le domaine." }
}

Invoke-Controle 'Administrateurs attaquables par Kerberos' {
    $n = @($UsersAdmins | Where-Object { $_['serviceprincipalname'] }).Count
    $nTous = @($Actifs | Where-Object { $_['serviceprincipalname'] -and [string]$_['samaccountname'] -ne 'krbtgt' }).Count
    if ($n -gt 0) { Add-Constat 'Critique' 90 'Comptes administrateurs dont le mot de passe peut être cassé hors ligne' "$(NP $n 'compte à privilèges porte' 'comptes à privilèges portent') un nom de service : n'importe quel utilisateur du domaine peut récupérer de quoi deviner $(P $n 'son' 'leur') mot de passe sur son propre PC, sans limite d'essais." }
    elseif ($nTous -gt 0) { Add-Constat 'Moyen' 35 'Comptes de service dont le mot de passe peut être cassé hors ligne' "$(NP $nTous 'compte de service peut voir son' 'comptes de service peuvent voir leur') mot de passe deviné hors ligne par n'importe quel utilisateur : il faut des mots de passe très longs." }
}

Invoke-Controle 'Pré-authentification Kerberos' {
    $n = @($Actifs | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x400000 }).Count
    if ($n -gt 0) { Add-Constat 'Important' 72 'Comptes sans pré-authentification Kerberos' "$(NP $n 'compte accepte qu''on demande son' 'comptes acceptent qu''on demande leur') ticket sans prouver qui on est : $(P $n 'son' 'leur') mot de passe peut être deviné hors ligne par n'importe qui sur le réseau." }
}

Invoke-Controle 'Mot de passe facultatif' {
    $n = @($Actifs | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x20 }).Count
    if ($n -gt 0) { Add-Constat 'Important' 60 'Comptes autorisés à ne pas avoir de mot de passe' "$(NP $n 'compte actif peut' 'comptes actifs peuvent') avoir un mot de passe vide : si c'est le cas, il suffit de connaître $(P $n 'son' 'leur') nom pour entrer." }
}

Invoke-Controle 'Mots de passe sans expiration' {
    $n = @($Actifs | Where-Object { (Test-Drapeau $_['useraccountcontrol'] 0x10000) -and -not $Admins.ContainsKey([string]$_['distinguishedname']) }).Count
    if ($Actifs.Count -gt 0 -and $n -ge [Math]::Max(5, $Actifs.Count * 0.2)) { Add-Constat 'Moyen' 30 'Beaucoup de mots de passe qui n''expirent jamais' "$(Nb $n) comptes sur $(Nb $Actifs.Count) gardent le même mot de passe à vie : une fuite ancienne reste utilisable." }
}

Invoke-Controle 'Comptes utilisateurs inactifs' {
    $n = @($Actifs | Where-Object { -not $Admins.ContainsKey([string]$_['distinguishedname']) -and (Test-Inactif $_ 180) }).Count
    if ($n -ge 10) { Add-Constat 'Moyen' 28 'Comptes d''anciens utilisateurs encore actifs' "$(Nb $n) comptes ne servent plus depuis plus de 6 mois mais restent ouverts : un ancien salarié ou un attaquant peut s'en servir sans que personne ne le remarque." }
    elseif ($n -gt 0) { Add-Constat 'Faible' 15 'Quelques comptes inutilisés encore actifs' "$(NP $n 'compte ne sert plus depuis plus de 6 mois mais reste ouvert' 'comptes ne servent plus depuis plus de 6 mois mais restent ouverts')." }
}

Invoke-Controle 'Compte Invité' {
    $g = @($Users | Where-Object { (Get-Sid $_['objectsid']) -eq "$SidDomaine-501" })
    if ($g -and -not (Test-Drapeau $g[0]['useraccountcontrol'] 0x2)) { Add-Constat 'Important' 62 'Compte Invité activé' "Le compte Invité du domaine est ouvert : n'importe qui peut entrer sans compte personnel." }
}

# --- Politique de mot de passe
Etape 'Règles de mot de passe'
Invoke-Controle 'Politique de mot de passe' {
    $min = [int]$dom['minpwdlength']
    if ($min -lt 8) { Add-Constat 'Critique' 85 'Mots de passe beaucoup trop courts autorisés' "Le domaine accepte $(if ($min -le 0) { 'des mots de passe vides' } else { "des mots de passe de $(NP $min 'caractère' 'caractères')" }) : ils se devinent en quelques secondes ; 12 caractères est le minimum conseillé." }
    elseif ($min -lt 12) { Add-Constat 'Moyen' 32 'Mots de passe trop courts autorisés' "Le domaine accepte des mots de passe de $min caractères : 12 caractères est le minimum conseillé aujourd'hui." }
    if (([int]$dom['pwdproperties'] -band 1) -eq 0) { Add-Constat 'Important' 58 'Mots de passe simples autorisés' "Le domaine n'exige pas de mélanger lettres, chiffres et signes : « azerty123 » est accepté." }
    if ([int]$dom['lockoutthreshold'] -eq 0) { Add-Constat 'Important' 55 'Aucun verrouillage après des erreurs de mot de passe' "Un attaquant peut essayer des milliers de mots de passe sur un compte sans jamais le bloquer." }
    $q = $dom['ms-ds-machineaccountquota']
    if ($null -ne $q -and [int]$q -gt 0) { Add-Constat 'Faible' 12 'Tout utilisateur peut ajouter des PC au domaine' "Chaque utilisateur peut inscrire jusqu'à $([int]$q) ordinateurs dans le domaine sans l'accord de l'informaticien." }
}

# --- Ordinateurs
Etape 'Ordinateurs et serveurs'
$PCs = @(Find-AD '(objectCategory=computer)' @('name', 'operatingSystem', 'operatingSystemVersion', 'userAccountControl', 'lastLogonTimestamp', 'whenCreated', 'primaryGroupID', 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime'))
$PCsActifs = @($PCs | Where-Object { -not (Test-Drapeau $_['useraccountcontrol'] 0x2) })
$DCs = @($PCsActifs | Where-Object { [int]$_['primarygroupid'] -eq 516 -or [int]$_['primarygroupid'] -eq 521 })
$Membres = @($PCsActifs | Where-Object { [int]$_['primarygroupid'] -ne 516 -and [int]$_['primarygroupid'] -ne 521 })

Invoke-Controle 'Délégation non contrainte' {
    $nPc = @($Membres | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x80000 }).Count
    $nUs = @($Actifs | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x80000 }).Count
    if ($nPc + $nUs -gt 0) { Add-Constat 'Critique' 88 'Délégation sans limite sur des machines ou comptes ordinaires' "$(NP ($nPc + $nUs) 'machine ou compte, qui n''est pas un contrôleur de domaine, peut' 'machines ou comptes, qui ne sont pas des contrôleurs de domaine, peuvent') se faire passer pour n'importe qui, administrateurs compris : en prendre le contrôle suffit pour prendre tout le domaine." }
}

function Test-Obsolete([string]$os, [string]$ver) {
    if (-not $os) { return $false }
    if ($os -match 'XP|Vista|Windows 7|Windows 8|2000|2003|2008|2012') { return $true }
    if ($os -match 'Windows 10') { return $true }   # fin de support le 14/10/2025 (hors abonnement de sécurité étendu)
    return $false
}
Invoke-Controle 'Systèmes obsolètes' {
    $dcVieux = @($DCs | Where-Object { Test-Obsolete ([string]$_['operatingsystem']) ([string]$_['operatingsystemversion']) }).Count
    $pcVieux = @($Membres | Where-Object { -not (Test-Inactif $_ 90) -and (Test-Obsolete ([string]$_['operatingsystem']) ([string]$_['operatingsystemversion'])) }).Count
    if ($dcVieux -gt 0) { Add-Constat 'Critique' 92 'Contrôleur de domaine sur un Windows sans mises à jour' "$(NP $dcVieux 'contrôleur de domaine tourne' 'contrôleurs de domaine tournent') sur une version de Windows Server qui ne reçoit plus de correctifs de sécurité : c'est le cœur du réseau." }
    if ($pcVieux -gt 0) { Add-Constat $(if ($pcVieux -ge 5) { 'Important' } else { 'Moyen' }) $(if ($pcVieux -ge 5) { 68 } else { 38 }) 'Ordinateurs sur un Windows sans mises à jour' "$(NP $pcVieux 'ordinateur ou serveur en service tourne' 'ordinateurs ou serveurs en service tournent') sur une version de Windows qui ne reçoit plus de correctifs de sécurité." }
}

Invoke-Controle 'LAPS' {
    $schemaLaps = @(Find-AD '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password))' @('lDAPDisplayName') $DnSchema 'OneLevel').Count -gt 0
    $avec = @($Membres | Where-Object { $_['ms-mcs-admpwdexpirationtime'] -or $_['mslaps-passwordexpirationtime'] }).Count
    if ($Membres.Count -gt 0) {
        if (-not $schemaLaps -or $avec -eq 0) { Add-Constat 'Important' 74 'Même mot de passe administrateur local partout (pas de LAPS)' "Aucun ordinateur ne change automatiquement le mot de passe de son compte administrateur local : si c'est le même partout, un seul PC piraté ouvre tous les autres." }
        elseif ($avec -lt $Membres.Count * 0.8) { Add-Constat 'Moyen' 36 'Mot de passe administrateur local géré sur une partie des PC seulement' "$(P $avec 'Seul' 'Seuls') $(NP $avec 'ordinateur' 'ordinateurs') sur $(Nb $Membres.Count) $(P $avec 'change' 'changent') automatiquement le mot de passe de $(P $avec 'son' 'leur') administrateur local." }
    }
}

Invoke-Controle 'Ordinateurs inactifs' {
    $n = @($Membres | Where-Object { Test-Inactif $_ 180 }).Count
    if ($n -ge 10) { Add-Constat 'Faible' 14 'Anciens ordinateurs encore inscrits' "$(Nb $n) ordinateurs ne se sont pas connectés depuis plus de 6 mois mais sont toujours inscrits dans le domaine." }
}

# --- Configuration du domaine
Etape 'Configuration du domaine'
Invoke-Controle 'Accès anonyme (compatibilité pré-Windows 2000)' {
    $g = @(Find-AD '(objectSid=S-1-5-32-554)' @('member'))
    if ($g) {
        $m = @($g[0]['member']) -join ';'
        if ($m -match 'CN=S-1-1-0,|CN=S-1-5-7,') { Add-Constat 'Important' 64 'Annuaire lisible sans compte' "Le groupe de compatibilité « pré-Windows 2000 » contient « Tout le monde » ou « Anonyme » : une personne sans compte peut lire la liste des utilisateurs et des groupes." }
    }
}

Invoke-Controle 'Corbeille de l''annuaire' {
    $c = @(Find-AD '(cn=Recycle Bin Feature)' @('msDS-EnabledFeatureBL') "CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$DnConfig" 'OneLevel')
    if ($c -and -not $c[0]['msds-enabledfeaturebl']) { Add-Constat 'Faible' 10 'Corbeille de l''annuaire désactivée' "Un compte ou un groupe supprimé par erreur ne peut pas être récupéré simplement." }
}

Invoke-Controle 'Niveau du domaine' {
    $nv = [int]$dom['msds-behavior-version']
    if ($nv -lt 7) { Add-Constat 'Faible' 11 'Niveau fonctionnel du domaine ancien' "Le domaine fonctionne au niveau d'une ancienne version de Windows Server : certaines protections récentes ne sont pas disponibles." }
}

Invoke-Controle 'Mots de passe dans les stratégies de groupe' {
    $pol = "\\$NomDomaine\SYSVOL\$NomDomaine\Policies"
    $n = 0
    if (Test-Path -LiteralPath $pol) {
        foreach ($f in Get-ChildItem -LiteralPath $pol -Recurse -Include 'Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'DataSources.xml', 'Drives.xml', 'Printers.xml' -File -ErrorAction SilentlyContinue) {
            $t = [IO.File]::ReadAllText($f.FullName)
            if ($t -match 'cpassword="[^"]+"') { $n++ }
        }
    } else { throw 'SYSVOL illisible' }
    if ($n -gt 0) { Add-Constat 'Critique' 98 'Mot de passe lisible par tous dans les stratégies de groupe' "$(NP $n 'stratégie de groupe contient' 'stratégies de groupe contiennent') un mot de passe que n'importe quel utilisateur du domaine peut déchiffrer en quelques secondes (la clé est publique)." }
}

# ---------------------------------------------------------------- Note et 5 points
$retire = 0
foreach ($c in $Constats) { $retire += $Retrait[$c.Gravite] }
$Note = [Math]::Max(0, 100 - $retire)
if ($NonVerifies.Count -gt 0 -and $Note -eq 100) { $Note = 95 }
$Top = @($Constats | Sort-Object @{ e = { $Rang[$_.Gravite] }; Descending = $true }, @{ e = { $_.Poids }; Descending = $true } | Select-Object -First 5)
$Autres = $Constats.Count - $Top.Count
$niveau = if ($Note -ge 80) { 'Annuaire bien protégé' } elseif ($Note -ge 60) { 'Des failles à corriger' } elseif ($Note -ge 40) { 'Annuaire exposé' } else { 'Annuaire très exposé' }
if ($NonVerifies.Count -gt 0 -and $Note -ge 80) { $niveau = 'Bon dans l''ensemble, à confirmer' }

# ---------------------------------------------------------------- Rapport HTML
function Enc([string]$t) { [Net.WebUtility]::HtmlEncode($t) }
$couleur = if ($Note -ge 80) { '#127A70' } elseif ($Note -ge 60) { '#E0A030' } else { '#C8553D' }
$r = 54; $plein = [Math]::Round(2 * [Math]::PI * $r * $Note / 100, 1)
$anneau = "<svg viewBox=""0 0 130 130"" style=""width:150px;height:150px""><circle cx=""65"" cy=""65"" r=""$r"" fill=""none"" stroke=""#E8ECEC"" stroke-width=""12""/><circle cx=""65"" cy=""65"" r=""$r"" fill=""none"" stroke=""$couleur"" stroke-width=""12"" stroke-linecap=""round"" stroke-dasharray=""$plein 999"" transform=""rotate(-90 65 65)""/><text x=""65"" y=""74"" text-anchor=""middle"" class=""pc"">$Note</text></svg>"
$classe = @{ Critique = 'r'; Important = 'o'; Moyen = 'j'; Faible = 'g' }
$lignes = if ($Top.Count -eq 0) { '<p>Aucune faille grave relevée par ce bilan express.</p>' } else {
    ($Top | ForEach-Object { $i = [array]::IndexOf($Top, $_) + 1; "<div class=""f""><div class=""num"">$i</div><div><span class=""b $($classe[$_.Gravite])"">$($_.Gravite)</span> <b>$(Enc $_.Titre)</b><p>$(Enc $_.Phrase)</p></div></div>" }) -join "`n"
}
$phraseAutres = if ($Autres -gt 0) { "<p class=""muted"">$(NP $Autres 'autre point relevé n''est pas détaillé' 'autres points relevés ne sont pas détaillés') dans ce bilan gratuit.</p>" } else { '' }
$phraseNV = if ($NonVerifies.Count -gt 0) { "<p class=""muted"">Non vérifié (droits ou accès insuffisants) : $(Enc ($NonVerifies -join ', ')).</p>" } else { '' }
$html = @"
<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bilan express de l'annuaire — $(Enc $Client)</title>
<style>
:root{--c:#127A70;--ink:#1D2A30;--muted:#5D6B70;--line:#E3E7E8}
*{box-sizing:border-box}body{margin:0;background:#F4F6F6;color:var(--ink);font-family:"Segoe UI",Roboto,Arial,sans-serif;font-size:15px;line-height:1.5}
.page{max-width:860px;margin:24px auto;background:#fff;padding:40px 48px;border-radius:12px;box-shadow:0 4px 24px rgba(0,0,0,.06)}
header{border-bottom:4px solid var(--c);padding-bottom:18px;margin-bottom:28px}h1{margin:0;font-size:26px;color:var(--c)}.sub{color:var(--muted)}
.hero{display:flex;align-items:center;gap:28px;margin-bottom:26px}.hero b.n{font-size:24px;display:block}.pc{font-size:30px;font-weight:700;fill:var(--ink)}
.tuiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:30px}.t{border:1px solid var(--line);border-radius:10px;padding:14px}.t .v{font-size:24px;font-weight:700;color:var(--c)}
h2{font-size:18px;margin:0 0 12px}.f{display:flex;gap:16px;border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:12px}.f p{margin:4px 0 0}
.num{flex:0 0 34px;height:34px;border-radius:50%;background:var(--c);color:#fff;font-weight:700;display:flex;align-items:center;justify-content:center}
.b{display:inline-block;font-size:12px;font-weight:600;padding:2px 9px;border-radius:99px}.b.r{background:#FBE3DE;color:#9E3A27}.b.o{background:#FCEFD6;color:#8A5A00}.b.j{background:#FFF6D6;color:#7A6200}.b.g{background:#EEF1F2;color:#46555B}
.muted{color:var(--muted);font-size:13px}.cta{margin:30px 0;padding:20px;border-radius:10px;background:#E2F3EF;text-align:center;font-size:17px}.cta a{color:var(--c);font-weight:700}
footer{color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
@media (max-width:700px){.page{padding:24px 18px;margin:0;border-radius:0}.hero{flex-direction:column;align-items:flex-start}}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.f{break-inside:avoid}}
</style></head><body><div class="page">
<header><h1>Bilan express de l'annuaire (Active Directory)</h1><div class="sub">$(Enc $Client) · domaine $(Enc $NomDomaine) · $($Maintenant.ToString('d MMMM yyyy', $fr))</div></header>
<div class="hero">$anneau<div><b class="n">$(Enc $niveau)</b><span class="muted">Note sur 100. $(NP @($Constats | Where-Object Gravite -eq 'Critique').Count 'point critique' 'points critiques'), $(NP @($Constats | Where-Object Gravite -eq 'Important').Count 'important' 'importants').</span></div></div>
<div class="tuiles"><div class="t"><div class="v">$(Nb $Actifs.Count)</div>$(P $Actifs.Count 'compte actif' 'comptes actifs')</div><div class="t"><div class="v">$(Nb $UsersAdmins.Count)</div>$(P $UsersAdmins.Count 'compte à privilèges' 'comptes à privilèges')</div><div class="t"><div class="v">$(Nb $PCsActifs.Count)</div>$(P $PCsActifs.Count 'ordinateur ou serveur' 'ordinateurs et serveurs')</div><div class="t"><div class="v">$(Nb $DCs.Count)</div>$(P $DCs.Count 'contrôleur de domaine' 'contrôleurs de domaine')</div></div>
<section><h2>Les $([Math]::Min(5, [Math]::Max(1, $Top.Count))) points les plus graves</h2>
$lignes
$phraseAutres$phraseNV</section>
<div class="cta">Pour tout voir et corriger : <b>Pactio</b> — <a href="$SitePactio">$SitePactio</a></div>
<footer>Bilan réalisé en lecture seule : rien n'a été modifié dans l'annuaire. Bilan express AD Pactio v$Version, version gratuite (note et 5 points les plus graves).</footer>
</div><p style="text-align:center"><small>&copy; 2026 S&eacute;bastien Mastain</small></p></body></html>
"@
New-Item -ItemType Directory -Force -Path $Dossier | Out-Null
$chemin = Join-Path $Dossier 'Rapport_Bilan_AD.html'
[IO.File]::WriteAllText($chemin, $html, (New-Object Text.UTF8Encoding $true))

Write-Host ''
Write-Host ("  Note de l'annuaire : {0}/100 — {1}" -f $Note, $niveau) -ForegroundColor $(if ($Note -ge 80) { 'Green' } elseif ($Note -ge 60) { 'Yellow' } else { 'Red' })
foreach ($c in $Top) { Write-Host ("   [{0}] {1}" -f $c.Gravite, $c.Titre) }
if ($NonVerifies.Count -gt 0) { Write-Host ("  Non vérifié : " + ($NonVerifies -join ', ')) -ForegroundColor Yellow }
Write-Host ''
Write-Host "  Rapport : $chemin" -ForegroundColor Green
Write-Host "  Pour tout voir et corriger : Pactio — $SitePactio"
Write-Host ''

# SIG # Begin signature block
# MIInXgYJKoZIhvcNAQcCoIInTzCCJ0sCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCCtYPSPHJLQu6p
# IULcRj/itupMTHszbqXA9iRf9cuURKCCIBIwggXJMIIEsaADAgECAhAbtY8lKt8j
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
# AQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIEUCNfruJxC1ONuE+PpkrJIX11M62XBC
# TgzOUnDJYBb3MA0GCSqGSIb3DQEBAQUABIIBgCutL4aVTYvBu1dTCKH5T8hLWtYr
# wZpq15QV7wUUYxjXt6s18BXewTmukHF19N/5Fb8VPu1d/swIIIMsBgz3Pod1dcYS
# UdecvP/UCmlsRrsZjTE3CBd2vfYO/FqlUN7mCLsC/jT9H8GHrfE2e4DVlT5ThzoM
# cRNHc5Q6ftYt5gzU+L1KdF/h3r6/P586uLitd4dhxQ7PSyQoEIiH7ATQRysHWzNA
# Ou/WOTSA+Js+eHrDeHH1MxGiS5LsxIItBWRZPU8/f5Ei+eXI7HrcmWhpAkYPGpYc
# MzYHM+3li6RbDc0UB+TN/YSioXUyw5iaX9aqG75cv5d7f+uZgK2FfSeGdoTUMbOm
# x6nHnhGLSW5+DOjtt2pd9GCdh7bPqaq4L2jl+9GTcJjFLQYzC/JWe/5WPXT51Xwl
# q1PkFtMfRQqa/oO8mLrI1xJkCQX2nHypnGWI/xceguBie3SJmJld5aXrPyPPzxmi
# 2BKIIi7zG9A9OVReTtdaZsWBC/HxEo1p8xlTraGCBAIwggP+BgkqhkiG9w0BCQYx
# ggPvMIID6wIBATBqMFYxCzAJBgNVBAYTAlBMMSEwHwYDVQQKExhBc3NlY28gRGF0
# YSBTeXN0ZW1zIFMuQS4xJDAiBgNVBAMTG0NlcnR1bSBUaW1lc3RhbXBpbmcgMjAy
# MSBDQQIQKPB3wRw2vf5fdDJHcCcuAzANBglghkgBZQMEAgIFAKCCAVYwGgYJKoZI
# hvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjEyMTkxODA1
# MjNaMDcGCyqGSIb3DQEJEAIvMSgwJjAkMCIEIIW+kOEK0kONfMkotq9IsJqyCBd8
# 7PiwEmxY05EFJcQ8MD8GCSqGSIb3DQEJBDEyBDCNqdLLmSZSI8movv2859BGobTZ
# XK1r/1rd+Qm9KvDLWFbkLDmojYLNnY6Er1vHRQ8wgZ8GCyqGSIb3DQEJEAIMMYGP
# MIGMMIGJMIGGBBRXFGhBDKha80JO+RZKUTYQ9NONmDBuMFqkWDBWMQswCQYDVQQG
# EwJQTDEhMB8GA1UEChMYQXNzZWNvIERhdGEgU3lzdGVtcyBTLkEuMSQwIgYDVQQD
# ExtDZXJ0dW0gVGltZXN0YW1waW5nIDIwMjEgQ0ECECjwd8EcNr3+X3QyR3AnLgMw
# DQYJKoZIhvcNAQEBBQAEggIApyhkOMo/U1FX3VvWzXxO3j0J4RLQdNNimP1iPAXH
# bqUTxYQGs8OOEb78apsgWpA/3rhhaaG+qyW/0PlMnODgdfSmLo24gY5/wSjbUqah
# h8EWQIEl6mAliohXL0wUUAPP7YSGQjA9L58+O7m701M9/pu82n3viYsc1mtA4vls
# gmf+WMsdGSQvvWbMk8FSmiJdv9Xirb5jIIbUELxZQp/yqbzaih0gi35HBXjCd4hE
# IgBPQGFookAGjySJw6mZKvY0AoN997GCEeXXtld1FMe0hNzREKuYDWjT8UU3hKr3
# z1htEVTduLxQWKMAxVB/hU3pa0P0vGKqXy/73O93OGJXlxnlS10+DgE+6GVMIUmr
# 1yijcsPTsFjzvvRoooe6M0wFoheb7U/zjXlRbhi4Qy7bvnUih9kUWcgEbKq3mZBM
# 54ta6qzNQnbd7X6eAsV3XL4VXhNhiT224fwcduZPiS6tJ06llGF553OpewbfNWMD
# nyOEisp+SJqfkxTu5zUjmw6Q5knnDvv4kj5U0QtTh/rvKNuIWkGG/CxAW1OTp+bp
# NNiKMGs3x2LKS87f1XkYfnX/acs6TGhZoLzf33qMg1tm2XBAZyadB/CQYE5fxH2o
# +QTj/9ZHiFYXYF4But4hbxxSNINt7ekEONbQKIAIMqARraQDZmDLqarIFWu+NwFe
# Bs8=
# SIG # End signature block
