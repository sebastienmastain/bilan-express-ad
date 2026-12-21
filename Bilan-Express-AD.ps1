<#PSScriptInfo
.VERSION 0.1.2
.GUID 72b775f9-1ba4-4fa2-911c-cf941640d773
.AUTHOR Sébastien Mastain
.COMPANYNAME Pactio
.COPYRIGHT (c) 2026 Sebastien Mastain - Tous droits reserves (Pactio). Gratuit, usage libre y compris chez vos clients. Revente et redistribution interdites.
.TAGS ActiveDirectory AD Audit Security Bilan French Sysadmin MSP ReadOnly
.LICENSEURI https://github.com/sebastienmastain/bilan-express-ad/blob/main/LICENCE.txt
.PROJECTURI https://github.com/sebastienmastain/bilan-express-ad
.RELEASENOTES 0.1.2 - code plus lisible (plus aucune variable d'une seule lettre, chaque contrôle dans sa propre fonction) ; mots de passe de moins de 12 caractères classés « Important » (12 caractères minimum avec complexité, recommandation ANSSI) ; nouveau contrôle « authentification forte des administrateurs » (Protected Users, carte à puce exigée, politique d'authentification) ; message clair si le poste n'est pas joint au domaine ou si l'annuaire ne répond pas ; tests Pester. Merci à dClauzel (r/Sysadmin_Fr) pour sa relecture. 0.1.1 - accords selon le nombre (plus de « (s) »), phrase « mot de passe vide » précisée. 0.1.0 - première version : note sur 100 de l'annuaire Active Directory et les 5 points les plus graves, en lecture seule, avec un simple compte du domaine.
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
    Pactio · Bilan express AD — v0.1.2 (gratuit)
      0.1.2 (21/12/2026) — retours publics de r/Sysadmin_Fr : noms de variables clairs, chaque contrôle dans une fonction
                           testable (dossier tests\, Pester), mots de passe < 12 caractères = « Important » (ANSSI),
                           contrôle « authentification forte des administrateurs », messages clairs si le poste n'est pas
                           dans le domaine ou si l'annuaire ne répond pas.
      0.1.1 (19/12/2026) — accords selon le nombre partout (plus de « (s) »), phrase « mot de passe vide » précisée.
      0.1.0 (19/12/2026) — première version. Contrôles écrits par Pactio.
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

$Version = '0.1.2'
$SitePactio = 'https://www.pactio-it.fr'
$ErrorActionPreference = 'Stop'
$CultureFr = [Globalization.CultureInfo]::GetCultureInfo('fr-FR')
$Maintenant = Get-Date

function Write-Etape([string]$Texte) { Write-Host "  > $Texte" -ForegroundColor Cyan }

# ---------------------------------------------------------------- Lecture de l'annuaire (LDAP, lecture seule)
Add-Type -AssemblyName System.DirectoryServices

function Get-Racine {
    # Hors domaine, Windows ne lève pas toujours d'erreur : le nom du domaine revient simplement vide.
    try { $RootDse = [ADSI]'LDAP://RootDSE'; if (-not [string]$RootDse.defaultNamingContext.Value) { return $null }; return $RootDse } catch { return $null }
}

# Recherche paginée : renvoie des tables (nom d'attribut en minuscules -> valeur ou tableau)
function Find-AD([string]$Filtre, [string[]]$Attributs, [string]$Base = $script:DnDomaine, [string]$Portee = 'Subtree') {
    $Chercheur = New-Object System.DirectoryServices.DirectorySearcher
    $Chercheur.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$script:Serveur/$Base")
    $Chercheur.Filter = $Filtre
    $Chercheur.PageSize = 500
    $Chercheur.SearchScope = $Portee
    $Chercheur.ServerTimeLimit = [TimeSpan]::FromSeconds(60)
    foreach ($Attribut in $Attributs) { [void]$Chercheur.PropertiesToLoad.Add($Attribut) }
    $Resultats = $Chercheur.FindAll()
    try {
        foreach ($Resultat in $Resultats) {
            $ObjetLu = @{}
            foreach ($Attribut in $Attributs) {
                $Cle = $Attribut.ToLowerInvariant()
                $Valeurs = $Resultat.Properties[$Cle]
                if ($null -eq $Valeurs -or $Valeurs.Count -eq 0) { $ObjetLu[$Cle] = $null }
                elseif ($Valeurs.Count -eq 1) { $ObjetLu[$Cle] = $Valeurs[0] }
                else { $ObjetLu[$Cle] = @($Valeurs) }
            }
            $ObjetLu
        }
    } finally { $Resultats.Dispose(); $Chercheur.Dispose() }
}

# Membres directs ou indirects (comptes utilisateurs) du groupe qui porte ce SID
function Get-MembresGroupe([string]$SidGroupe) {
    $Groupe = @(Find-AD "(objectSid=$SidGroupe)" @('distinguishedName'))
    if (-not $Groupe) { return }
    $DnGroupe = [string]$Groupe[0]['distinguishedname']
    $DnEchappe = $DnGroupe -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a'
    Find-AD "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$DnEchappe))" @('sAMAccountName', 'distinguishedName')
}

function Get-DateAD($ValeurAD) {
    if ($null -eq $ValeurAD) { return $null }
    try { $Horodatage = [int64]$ValeurAD; if ($Horodatage -le 0 -or $Horodatage -eq [int64]::MaxValue) { return $null }; return [DateTime]::FromFileTime($Horodatage) } catch { return $null }
}
function Test-Drapeau($UserAccountControl, [int]$Drapeau) { return (([int64]$UserAccountControl) -band $Drapeau) -ne 0 }
function Get-Sid($Octets) { try { return (New-Object Security.Principal.SecurityIdentifier([byte[]]$Octets, 0)).Value } catch { return $null } }

# ---------------------------------------------------------------- Constats et note
$Constats = New-Object System.Collections.Generic.List[object]
$NonVerifies = New-Object System.Collections.Generic.List[string]
$Rang = @{ Critique = 4; Important = 3; Moyen = 2; Faible = 1 }
$Retrait = @{ Critique = 20; Important = 10; Moyen = 5; Faible = 2 }

function Add-Constat([string]$Gravite, [int]$Poids, [string]$Titre, [string]$Phrase) {
    $Constats.Add([pscustomobject]@{ Gravite = $Gravite; Poids = $Poids; Titre = $Titre; Phrase = $Phrase })
}
# Chaque contrôle tourne seul : s'il échoue, il est « non vérifié », jamais compté comme bon.
function Invoke-Controle([string]$Nom, [scriptblock]$Controle) {
    try { & $Controle } catch { $NonVerifies.Add($Nom); Write-Verbose "$Nom : $($_.Exception.Message)" }
}
# Note sur 100 : chaque constat retire des points selon sa gravité ; un contrôle non vérifié empêche le 100.
function Get-NoteBilan($ListeConstats, [int]$NombreNonVerifies) {
    $PointsRetires = 0
    foreach ($Constat in $ListeConstats) { $PointsRetires += $Retrait[$Constat.Gravite] }
    $NoteSur100 = [Math]::Max(0, 100 - $PointsRetires)
    if ($NombreNonVerifies -gt 0 -and $NoteSur100 -eq 100) { $NoteSur100 = 95 }
    return $NoteSur100
}
function Format-Nombre($Nombre) { ([int]$Nombre).ToString('N0', $CultureFr) }
# Accord selon le nombre (0 et 1 : singulier), jamais de « (s) »
function Get-Accord($Nombre, [string]$Singulier, [string]$Pluriel) { if ([Math]::Abs([int]$Nombre) -le 1) { $Singulier } else { $Pluriel } }
function Format-NombreAccorde($Nombre, [string]$Singulier, [string]$Pluriel) { "$(Format-Nombre $Nombre) $(Get-Accord $Nombre $Singulier $Pluriel)" }

function Test-Inactif($Compte, [int]$Jours) {
    $DerniereConnexion = Get-DateAD $Compte['lastlogontimestamp']
    $DateCreation = $Compte['whencreated']
    if ($DerniereConnexion) { return ($Maintenant - $DerniereConnexion).TotalDays -gt $Jours }
    return ($DateCreation -and ($Maintenant - [DateTime]$DateCreation).TotalDays -gt $Jours)
}
function Test-Obsolete([string]$Systeme) {
    if (-not $Systeme) { return $false }
    if ($Systeme -match 'XP|Vista|Windows 7|Windows 8|2000|2003|2008|2012') { return $true }
    if ($Systeme -match 'Windows 10') { return $true }   # fin de support le 14/10/2025 (hors abonnement de sécurité étendu)
    return $false
}

# ---------------------------------------------------------------- Les contrôles (un par fonction, lecture seule)
# Chacun reçoit les objets déjà lus dans l'annuaire et ajoute ses constats : c'est ce que testent les tests Pester.

function Test-ControleKrbtgt($CompteKrbtgt) {
    $DateMotDePasse = Get-DateAD $CompteKrbtgt['pwdlastset']
    if (-not $DateMotDePasse) { return }
    $Jours = [int]($Maintenant - $DateMotDePasse).TotalDays
    if ($Jours -gt 365) { Add-Constat 'Critique' 95 'Clé maîtresse du domaine jamais changée' "Le mot de passe du compte krbtgt, qui signe toutes les connexions du domaine, n'a pas changé depuis $(Format-Nombre $Jours) jours : un attaquant qui l'a volé un jour peut encore se fabriquer des accès d'administrateur." }
    elseif ($Jours -gt 180) { Add-Constat 'Moyen' 40 'Clé maîtresse du domaine ancienne' "Le mot de passe du compte krbtgt a $(Format-Nombre $Jours) jours : il devrait être changé au moins deux fois par an." }
}

function Test-ControleNombreAdmins([int]$NombreAdminsDomaine) {
    if ($NombreAdminsDomaine -gt 5) { Add-Constat 'Important' 70 'Trop d''administrateurs du domaine' "$(Format-Nombre $NombreAdminsDomaine) comptes ont les pleins pouvoirs sur tout le domaine : chacun est une porte d'entrée pour un attaquant ; deux ou trois suffisent." }
}

function Test-ControleAdminsInactifs($ComptesAdmins) {
    $Nombre = @($ComptesAdmins | Where-Object { Test-Inactif $_ 90 }).Count
    if ($Nombre -gt 0) { Add-Constat 'Important' 75 'Comptes administrateurs inutilisés mais actifs' "$(Format-NombreAccorde $Nombre 'compte à privilèges ne s''est pas connecté' 'comptes à privilèges ne se sont pas connectés') depuis plus de 90 jours mais $(Get-Accord $Nombre 'reste actif : c''est un accès puissant' 'restent actifs : ce sont des accès puissants') que personne ne surveille." }
}

function Test-ControleAdminsSansExpiration($ComptesAdmins) {
    $Nombre = @($ComptesAdmins | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x10000 }).Count
    if ($Nombre -gt 0) { Add-Constat 'Important' 65 'Mots de passe d''administrateurs qui n''expirent jamais' "$(Format-NombreAccorde $Nombre 'compte à privilèges a' 'comptes à privilèges ont') un mot de passe qui n'expire jamais : un mot de passe volé il y a des années peut encore ouvrir tout le domaine." }
}

function Test-ControleKerberoast($ComptesAdmins, $ComptesActifs) {
    $NombreAdmins = @($ComptesAdmins | Where-Object { $_['serviceprincipalname'] }).Count
    $NombreTous = @($ComptesActifs | Where-Object { $_['serviceprincipalname'] -and [string]$_['samaccountname'] -ne 'krbtgt' }).Count
    if ($NombreAdmins -gt 0) { Add-Constat 'Critique' 90 'Comptes administrateurs dont le mot de passe peut être cassé hors ligne' "$(Format-NombreAccorde $NombreAdmins 'compte à privilèges porte' 'comptes à privilèges portent') un nom de service : n'importe quel utilisateur du domaine peut récupérer de quoi deviner $(Get-Accord $NombreAdmins 'son' 'leur') mot de passe sur son propre PC, sans limite d'essais." }
    elseif ($NombreTous -gt 0) { Add-Constat 'Moyen' 35 'Comptes de service dont le mot de passe peut être cassé hors ligne' "$(Format-NombreAccorde $NombreTous 'compte de service peut voir son' 'comptes de service peuvent voir leur') mot de passe deviné hors ligne par n'importe quel utilisateur : il faut des mots de passe très longs." }
}

# Authentification forte des administrateurs (0.1.2). L'annuaire ne voit que ce qui est posé dans l'AD :
# groupe « Protected Users », « carte à puce exigée » (userAccountControl 0x40000), politique ou silo d'authentification.
# Une double authentification faite ailleurs (Entra ID, Duo…) n'y est pas visible : on ne dit jamais « pas de MFA ».
function Test-ControleAuthentificationForte($ComptesAdminsSensibles, [hashtable]$DnProtectedUsers) {
    if ($null -eq $DnProtectedUsers) { $DnProtectedUsers = @{} }
    $SansProtection = @($ComptesAdminsSensibles | Where-Object {
            -not $DnProtectedUsers.ContainsKey([string]$_['distinguishedname']) -and
            -not (Test-Drapeau $_['useraccountcontrol'] 0x40000) -and
            -not $_['msds-assignedauthnpolicy'] -and
            -not $_['msds-assignedauthnpolicysilo']
        })
    $Nombre = $SansProtection.Count
    if ($Nombre -gt 0) { Add-Constat 'Moyen' 45 'Administrateurs sans authentification forte visible dans l''annuaire' "$(Format-NombreAccorde $Nombre 'compte administrateur actif n''a' 'comptes administrateurs actifs n''ont') aucune protection forte visible depuis l'annuaire (groupe « Protected Users », carte à puce exigée ou politique d'authentification). Une double authentification faite ailleurs (Entra ID, Duo…) n'est pas visible depuis l'AD : si elle n'existe pas, un mot de passe volé suffit pour $(Get-Accord $Nombre 'l''utiliser' 'les utiliser')." }
}

function Test-ControlePreAuthentification($ComptesActifs) {
    $Nombre = @($ComptesActifs | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x400000 }).Count
    if ($Nombre -gt 0) { Add-Constat 'Important' 72 'Comptes sans pré-authentification Kerberos' "$(Format-NombreAccorde $Nombre 'compte accepte qu''on demande son' 'comptes acceptent qu''on demande leur') ticket sans prouver qui on est : $(Get-Accord $Nombre 'son' 'leur') mot de passe peut être deviné hors ligne par n'importe qui sur le réseau." }
}

function Test-ControleMotDePasseFacultatif($ComptesActifs) {
    $Nombre = @($ComptesActifs | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x20 }).Count
    if ($Nombre -gt 0) { Add-Constat 'Important' 60 'Comptes autorisés à ne pas avoir de mot de passe' "$(Format-NombreAccorde $Nombre 'compte actif peut' 'comptes actifs peuvent') avoir un mot de passe vide : si c'est le cas, il suffit de connaître $(Get-Accord $Nombre 'son' 'leur') nom pour entrer." }
}

function Test-ControleSansExpiration($ComptesActifs, [hashtable]$Admins) {
    $Nombre = @($ComptesActifs | Where-Object { (Test-Drapeau $_['useraccountcontrol'] 0x10000) -and -not $Admins.ContainsKey([string]$_['distinguishedname']) }).Count
    $Total = @($ComptesActifs).Count
    if ($Total -gt 0 -and $Nombre -ge [Math]::Max(5, $Total * 0.2)) { Add-Constat 'Moyen' 30 'Beaucoup de mots de passe qui n''expirent jamais' "$(Format-Nombre $Nombre) comptes sur $(Format-Nombre $Total) gardent le même mot de passe à vie : une fuite ancienne reste utilisable." }
}

function Test-ControleUtilisateursInactifs($ComptesActifs, [hashtable]$Admins) {
    $Nombre = @($ComptesActifs | Where-Object { -not $Admins.ContainsKey([string]$_['distinguishedname']) -and (Test-Inactif $_ 180) }).Count
    if ($Nombre -ge 10) { Add-Constat 'Moyen' 28 'Comptes d''anciens utilisateurs encore actifs' "$(Format-Nombre $Nombre) comptes ne servent plus depuis plus de 6 mois mais restent ouverts : un ancien salarié ou un attaquant peut s'en servir sans que personne ne le remarque." }
    elseif ($Nombre -gt 0) { Add-Constat 'Faible' 15 'Quelques comptes inutilisés encore actifs' "$(Format-NombreAccorde $Nombre 'compte ne sert plus depuis plus de 6 mois mais reste ouvert' 'comptes ne servent plus depuis plus de 6 mois mais restent ouverts')." }
}

function Test-ControleInvite($Comptes, [string]$SidDomaine) {
    $CompteInvite = @($Comptes | Where-Object { (Get-Sid $_['objectsid']) -eq "$SidDomaine-501" })
    if ($CompteInvite -and -not (Test-Drapeau $CompteInvite[0]['useraccountcontrol'] 0x2)) { Add-Constat 'Important' 62 'Compte Invité activé' "Le compte Invité du domaine est ouvert : n'importe qui peut entrer sans compte personnel." }
}

function Test-ControlePolitiqueMotDePasse($ObjetDomaine) {
    $LongueurMinimale = [int]$ObjetDomaine['minpwdlength']
    if ($LongueurMinimale -lt 8) { Add-Constat 'Critique' 85 'Mots de passe beaucoup trop courts autorisés' "Le domaine accepte $(if ($LongueurMinimale -le 0) { 'des mots de passe vides' } else { "des mots de passe de $(Format-NombreAccorde $LongueurMinimale 'caractère' 'caractères')" }) : ils se devinent en quelques secondes. Recommandation ANSSI : 12 caractères minimum avec complexité." }
    elseif ($LongueurMinimale -lt 12) { Add-Constat 'Important' 56 'Mots de passe trop courts autorisés' "Le domaine accepte des mots de passe de $LongueurMinimale caractères. Recommandation ANSSI : 12 caractères minimum avec complexité." }
    if (([int]$ObjetDomaine['pwdproperties'] -band 1) -eq 0) { Add-Constat 'Important' 58 'Mots de passe simples autorisés' "Le domaine n'exige pas de mélanger lettres, chiffres et signes : « azerty123 » est accepté." }
    if ([int]$ObjetDomaine['lockoutthreshold'] -eq 0) { Add-Constat 'Important' 55 'Aucun verrouillage après des erreurs de mot de passe' "Un attaquant peut essayer des milliers de mots de passe sur un compte sans jamais le bloquer." }
    $QuotaMachines = $ObjetDomaine['ms-ds-machineaccountquota']
    if ($null -ne $QuotaMachines -and [int]$QuotaMachines -gt 0) { Add-Constat 'Faible' 12 'Tout utilisateur peut ajouter des PC au domaine' "Chaque utilisateur peut inscrire jusqu'à $([int]$QuotaMachines) ordinateurs dans le domaine sans l'accord de l'informaticien." }
}

function Test-ControleDelegation($MachinesMembres, $ComptesActifs) {
    $NombreMachines = @($MachinesMembres | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x80000 }).Count
    $NombreComptes = @($ComptesActifs | Where-Object { Test-Drapeau $_['useraccountcontrol'] 0x80000 }).Count
    $Nombre = $NombreMachines + $NombreComptes
    if ($Nombre -gt 0) { Add-Constat 'Critique' 88 'Délégation sans limite sur des machines ou comptes ordinaires' "$(Format-NombreAccorde $Nombre 'machine ou compte, qui n''est pas un contrôleur de domaine, peut' 'machines ou comptes, qui ne sont pas des contrôleurs de domaine, peuvent') se faire passer pour n'importe qui, administrateurs compris : en prendre le contrôle suffit pour prendre tout le domaine." }
}

function Test-ControleSystemesObsoletes($ControleursDomaine, $MachinesMembres) {
    $NombreDcObsoletes = @($ControleursDomaine | Where-Object { Test-Obsolete ([string]$_['operatingsystem']) }).Count
    $NombreMachinesObsoletes = @($MachinesMembres | Where-Object { -not (Test-Inactif $_ 90) -and (Test-Obsolete ([string]$_['operatingsystem'])) }).Count
    if ($NombreDcObsoletes -gt 0) { Add-Constat 'Critique' 92 'Contrôleur de domaine sur un Windows sans mises à jour' "$(Format-NombreAccorde $NombreDcObsoletes 'contrôleur de domaine tourne' 'contrôleurs de domaine tournent') sur une version de Windows Server qui ne reçoit plus de correctifs de sécurité : c'est le cœur du réseau." }
    if ($NombreMachinesObsoletes -gt 0) {
        $Beaucoup = $NombreMachinesObsoletes -ge 5
        Add-Constat $(if ($Beaucoup) { 'Important' } else { 'Moyen' }) $(if ($Beaucoup) { 68 } else { 38 }) 'Ordinateurs sur un Windows sans mises à jour' "$(Format-NombreAccorde $NombreMachinesObsoletes 'ordinateur ou serveur en service tourne' 'ordinateurs ou serveurs en service tournent') sur une version de Windows qui ne reçoit plus de correctifs de sécurité."
    }
}

function Test-ControleLaps([bool]$SchemaLaps, $MachinesMembres) {
    $Total = @($MachinesMembres).Count
    if ($Total -eq 0) { return }
    $NombreAvecLaps = @($MachinesMembres | Where-Object { $_['ms-mcs-admpwdexpirationtime'] -or $_['mslaps-passwordexpirationtime'] }).Count
    if (-not $SchemaLaps -or $NombreAvecLaps -eq 0) { Add-Constat 'Important' 74 'Même mot de passe administrateur local partout (pas de LAPS)' "Aucun ordinateur ne change automatiquement le mot de passe de son compte administrateur local : si c'est le même partout, un seul PC piraté ouvre tous les autres." }
    elseif ($NombreAvecLaps -lt $Total * 0.8) { Add-Constat 'Moyen' 36 'Mot de passe administrateur local géré sur une partie des PC seulement' "$(Get-Accord $NombreAvecLaps 'Seul' 'Seuls') $(Format-NombreAccorde $NombreAvecLaps 'ordinateur' 'ordinateurs') sur $(Format-Nombre $Total) $(Get-Accord $NombreAvecLaps 'change' 'changent') automatiquement le mot de passe de $(Get-Accord $NombreAvecLaps 'son' 'leur') administrateur local." }
}

function Test-ControleOrdinateursInactifs($MachinesMembres) {
    $Nombre = @($MachinesMembres | Where-Object { Test-Inactif $_ 180 }).Count
    if ($Nombre -ge 10) { Add-Constat 'Faible' 14 'Anciens ordinateurs encore inscrits' "$(Format-Nombre $Nombre) ordinateurs ne se sont pas connectés depuis plus de 6 mois mais sont toujours inscrits dans le domaine." }
}

function Test-ControleAccesAnonyme($GroupePreWindows2000) {
    if (-not $GroupePreWindows2000) { return }
    $ListeMembres = @($GroupePreWindows2000['member']) -join ';'
    if ($ListeMembres -match 'CN=S-1-1-0,|CN=S-1-5-7,') { Add-Constat 'Important' 64 'Annuaire lisible sans compte' "Le groupe de compatibilité « pré-Windows 2000 » contient « Tout le monde » ou « Anonyme » : une personne sans compte peut lire la liste des utilisateurs et des groupes." }
}

function Test-ControleCorbeille($FonctionCorbeille) {
    if ($FonctionCorbeille -and -not $FonctionCorbeille['msds-enabledfeaturebl']) { Add-Constat 'Faible' 10 'Corbeille de l''annuaire désactivée' "Un compte ou un groupe supprimé par erreur ne peut pas être récupéré simplement." }
}

function Test-ControleNiveauDomaine($ObjetDomaine) {
    $NiveauFonctionnel = [int]$ObjetDomaine['msds-behavior-version']
    if ($NiveauFonctionnel -lt 7) { Add-Constat 'Faible' 11 'Niveau fonctionnel du domaine ancien' "Le domaine fonctionne au niveau d'une ancienne version de Windows Server : certaines protections récentes ne sont pas disponibles." }
}

function Test-ControleMotsDePasseGpo([string]$DossierPolitiques) {
    if (-not (Test-Path -LiteralPath $DossierPolitiques)) { throw 'SYSVOL illisible' }
    $Nombre = 0
    foreach ($Fichier in Get-ChildItem -LiteralPath $DossierPolitiques -Recurse -Include 'Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'DataSources.xml', 'Drives.xml', 'Printers.xml' -File -ErrorAction SilentlyContinue) {
        $Contenu = [IO.File]::ReadAllText($Fichier.FullName)
        if ($Contenu -match 'cpassword="[^"]+"') { $Nombre++ }
    }
    if ($Nombre -gt 0) { Add-Constat 'Critique' 98 'Mot de passe lisible par tous dans les stratégies de groupe' "$(Format-NombreAccorde $Nombre 'stratégie de groupe contient' 'stratégies de groupe contiennent') un mot de passe que n'importe quel utilisateur du domaine peut déchiffrer en quelques secondes (la clé est publique)." }
}

# Chargé par les tests (« . .\Bilan-Express-AD.ps1 ») : seules les fonctions ci-dessus sont lues, rien n'est lancé.
if ($MyInvocation.InvocationName -eq '.') { return }

# ---------------------------------------------------------------- Programme
$DossierScript = Split-Path -Parent $PSCommandPath
$Client = ($Client -replace '[\\/:*?"<>|]', '').Trim(); if (-not $Client) { $Client = 'Client' }
if (-not $Dossier) { $Dossier = Join-Path $DossierScript ('Bilan_AD_' + $Client) }

Write-Host ''
Write-Host '  Pactio · Bilan express AD (lecture seule)' -ForegroundColor Green
Write-Host ''

$Racine = Get-Racine
if (-not $Racine) {
    $PosteDansUnDomaine = $true
    try { $PosteDansUnDomaine = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain } catch { }
    if (-not $PosteDansUnDomaine) {
        Write-Host '  Ce poste n''est pas joint à un domaine Active Directory : il n''y a pas d''annuaire à lire.' -ForegroundColor Red
        Write-Host '  Lancez le bilan sur un PC ou un serveur MEMBRE du domaine, avec un compte du domaine.' -ForegroundColor Red
    } else {
        Write-Host '  Ce poste est bien dans un domaine, mais l''annuaire ne répond pas : aucun contrôleur de domaine joignable.' -ForegroundColor Red
        Write-Host '  Vérifiez le réseau (ou le VPN) et ouvrez la session avec un compte du domaine (pas un compte local), puis relancez.' -ForegroundColor Red
    }
    Write-Host '  Aucun rapport n''a été créé.' -ForegroundColor Red
    exit 2
}
$script:DnDomaine = [string]$Racine.defaultNamingContext.Value
$DnConfiguration = [string]$Racine.configurationNamingContext.Value
$DnSchema = [string]$Racine.schemaNamingContext.Value
$script:Serveur = [string]$Racine.dnsHostName.Value
$NomDomaine = ($script:DnDomaine -split ',' | ForEach-Object { $_ -replace '^DC=', '' }) -join '.'
Write-Etape "Domaine $NomDomaine (contrôleur interrogé : $script:Serveur)"

# Lectures de base : si l'annuaire décroche ici, on s'arrête avec un message clair plutôt qu'un rapport vide.
try {
    $ObjetDomaine = @(Find-AD '(objectClass=domainDNS)' @('objectSid', 'minPwdLength', 'lockoutThreshold', 'pwdProperties', 'maxPwdAge', 'ms-DS-MachineAccountQuota', 'msDS-Behavior-Version') $script:DnDomaine 'Base')[0]
    if (-not $ObjetDomaine) { throw 'objet domaine introuvable' }
    $SidDomaine = Get-Sid $ObjetDomaine['objectsid']

    Write-Etape 'Comptes utilisateurs'
    $Comptes = @(Find-AD '(&(objectCategory=person)(objectClass=user))' @('sAMAccountName', 'distinguishedName', 'userAccountControl', 'pwdLastSet', 'lastLogonTimestamp', 'whenCreated', 'servicePrincipalName', 'objectSid', 'msDS-AssignedAuthNPolicy', 'msDS-AssignedAuthNPolicySilo'))

    Write-Etape 'Ordinateurs et serveurs'
    $Machines = @(Find-AD '(objectCategory=computer)' @('name', 'operatingSystem', 'operatingSystemVersion', 'userAccountControl', 'lastLogonTimestamp', 'whenCreated', 'primaryGroupID', 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime'))
} catch {
    Write-Host "  L'annuaire $NomDomaine a été trouvé mais n'a pas pu être lu ($($_.Exception.Message))." -ForegroundColor Red
    Write-Host '  Vérifiez que le contrôleur de domaine répond et que la session est ouverte avec un compte du domaine, puis relancez. Aucun rapport n''a été créé.' -ForegroundColor Red
    exit 3
}
$ComptesActifs = @($Comptes | Where-Object { -not (Test-Drapeau $_['useraccountcontrol'] 0x2) })
$MachinesActives = @($Machines | Where-Object { -not (Test-Drapeau $_['useraccountcontrol'] 0x2) })
$ControleursDomaine = @($MachinesActives | Where-Object { [int]$_['primarygroupid'] -eq 516 -or [int]$_['primarygroupid'] -eq 521 })
$MachinesMembres = @($MachinesActives | Where-Object { [int]$_['primarygroupid'] -ne 516 -and [int]$_['primarygroupid'] -ne 521 })

# --- Comptes et groupes à privilèges (appartenance directe ou indirecte)
Write-Etape 'Comptes à privilèges'
$Admins = @{}            # tous les groupes à privilèges
$AdminsSensibles = @{}   # Admins du domaine, Administrateurs de l'entreprise, Administrateurs
$script:NombreAdminsDomaine = 0
Invoke-Controle 'Comptes à privilèges' {
    $SidsSensibles = @("$SidDomaine-512", "$SidDomaine-519", 'S-1-5-32-544')
    $SidsPrivileges = @("$SidDomaine-512", "$SidDomaine-518", "$SidDomaine-519", 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
    foreach ($SidGroupe in $SidsPrivileges) {
        $MembresGroupe = @(Get-MembresGroupe $SidGroupe)
        if ($SidGroupe -eq "$SidDomaine-512") { $script:NombreAdminsDomaine = $MembresGroupe.Count }
        foreach ($Membre in $MembresGroupe) {
            $Admins[[string]$Membre['distinguishedname']] = [string]$Membre['samaccountname']
            if ($SidsSensibles -contains $SidGroupe) { $AdminsSensibles[[string]$Membre['distinguishedname']] = [string]$Membre['samaccountname'] }
        }
    }
}
$ComptesAdmins = @($ComptesActifs | Where-Object { $Admins.ContainsKey([string]$_['distinguishedname']) })
$ComptesAdminsSensibles = @($ComptesActifs | Where-Object { $AdminsSensibles.ContainsKey([string]$_['distinguishedname']) })

Invoke-Controle 'Compte krbtgt' { Test-ControleKrbtgt (@(Find-AD '(sAMAccountName=krbtgt)' @('pwdLastSet'))[0]) }
Invoke-Controle 'Nombre d''administrateurs' { Test-ControleNombreAdmins $script:NombreAdminsDomaine }
Invoke-Controle 'Administrateurs inactifs' { Test-ControleAdminsInactifs $ComptesAdmins }
Invoke-Controle 'Mots de passe administrateurs sans expiration' { Test-ControleAdminsSansExpiration $ComptesAdmins }
Invoke-Controle 'Administrateurs attaquables par Kerberos' { Test-ControleKerberoast $ComptesAdmins $ComptesActifs }
Invoke-Controle 'Authentification forte des administrateurs' {
    $DnProtectedUsers = @{}
    foreach ($Membre in @(Get-MembresGroupe "$SidDomaine-525")) { $DnProtectedUsers[[string]$Membre['distinguishedname']] = $true }
    Test-ControleAuthentificationForte $ComptesAdminsSensibles $DnProtectedUsers
}
Invoke-Controle 'Pré-authentification Kerberos' { Test-ControlePreAuthentification $ComptesActifs }
Invoke-Controle 'Mot de passe facultatif' { Test-ControleMotDePasseFacultatif $ComptesActifs }
Invoke-Controle 'Mots de passe sans expiration' { Test-ControleSansExpiration $ComptesActifs $Admins }
Invoke-Controle 'Comptes utilisateurs inactifs' { Test-ControleUtilisateursInactifs $ComptesActifs $Admins }
Invoke-Controle 'Compte Invité' { Test-ControleInvite $Comptes $SidDomaine }

Write-Etape 'Règles de mot de passe'
Invoke-Controle 'Politique de mot de passe' { Test-ControlePolitiqueMotDePasse $ObjetDomaine }

Write-Etape 'Ordinateurs : délégation, systèmes, LAPS'
Invoke-Controle 'Délégation non contrainte' { Test-ControleDelegation $MachinesMembres $ComptesActifs }
Invoke-Controle 'Systèmes obsolètes' { Test-ControleSystemesObsoletes $ControleursDomaine $MachinesMembres }
Invoke-Controle 'LAPS' {
    $SchemaLaps = @(Find-AD '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password))' @('lDAPDisplayName') $DnSchema 'OneLevel').Count -gt 0
    Test-ControleLaps $SchemaLaps $MachinesMembres
}
Invoke-Controle 'Ordinateurs inactifs' { Test-ControleOrdinateursInactifs $MachinesMembres }

Write-Etape 'Configuration du domaine'
Invoke-Controle 'Accès anonyme (compatibilité pré-Windows 2000)' { Test-ControleAccesAnonyme (@(Find-AD '(objectSid=S-1-5-32-554)' @('member'))[0]) }
Invoke-Controle 'Corbeille de l''annuaire' { Test-ControleCorbeille (@(Find-AD '(cn=Recycle Bin Feature)' @('msDS-EnabledFeatureBL') "CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$DnConfiguration" 'OneLevel')[0]) }
Invoke-Controle 'Niveau du domaine' { Test-ControleNiveauDomaine $ObjetDomaine }
Invoke-Controle 'Mots de passe dans les stratégies de groupe' { Test-ControleMotsDePasseGpo "\\$NomDomaine\SYSVOL\$NomDomaine\Policies" }

# ---------------------------------------------------------------- Note et 5 points
$Note = Get-NoteBilan $Constats $NonVerifies.Count
$Top = @($Constats | Sort-Object @{ Expression = { $Rang[$_.Gravite] }; Descending = $true }, @{ Expression = { $_.Poids }; Descending = $true } | Select-Object -First 5)
$NombreAutres = $Constats.Count - $Top.Count
$Niveau = if ($Note -ge 80) { 'Annuaire bien protégé' } elseif ($Note -ge 60) { 'Des failles à corriger' } elseif ($Note -ge 40) { 'Annuaire exposé' } else { 'Annuaire très exposé' }
if ($NonVerifies.Count -gt 0 -and $Note -ge 80) { $Niveau = 'Bon dans l''ensemble, à confirmer' }

# ---------------------------------------------------------------- Rapport HTML
function Protect-Html([string]$Texte) { [Net.WebUtility]::HtmlEncode($Texte) }
$Couleur = if ($Note -ge 80) { '#127A70' } elseif ($Note -ge 60) { '#E0A030' } else { '#C8553D' }
$Rayon = 54; $LongueurArc = [Math]::Round(2 * [Math]::PI * $Rayon * $Note / 100, 1)
$Anneau = "<svg viewBox=""0 0 130 130"" style=""width:150px;height:150px""><circle cx=""65"" cy=""65"" r=""$Rayon"" fill=""none"" stroke=""#E8ECEC"" stroke-width=""12""/><circle cx=""65"" cy=""65"" r=""$Rayon"" fill=""none"" stroke=""$Couleur"" stroke-width=""12"" stroke-linecap=""round"" stroke-dasharray=""$LongueurArc 999"" transform=""rotate(-90 65 65)""/><text x=""65"" y=""74"" text-anchor=""middle"" class=""pc"">$Note</text></svg>"
$ClasseGravite = @{ Critique = 'r'; Important = 'o'; Moyen = 'j'; Faible = 'g' }
$LignesHtml = if ($Top.Count -eq 0) { '<p>Aucune faille grave relevée par ce bilan express.</p>' } else {
    ($Top | ForEach-Object { $Position = [array]::IndexOf($Top, $_) + 1; "<div class=""f""><div class=""num"">$Position</div><div><span class=""b $($ClasseGravite[$_.Gravite])"">$($_.Gravite)</span> <b>$(Protect-Html $_.Titre)</b><p>$(Protect-Html $_.Phrase)</p></div></div>" }) -join "`n"
}
$PhraseAutres = if ($NombreAutres -gt 0) { "<p class=""muted"">$(Format-NombreAccorde $NombreAutres 'autre point relevé n''est pas détaillé' 'autres points relevés ne sont pas détaillés') dans ce bilan gratuit.</p>" } else { '' }
$PhraseNonVerifies = if ($NonVerifies.Count -gt 0) { "<p class=""muted"">Non vérifié (droits ou accès insuffisants) : $(Protect-Html ($NonVerifies -join ', ')).</p>" } else { '' }
$Html = @"
<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bilan express de l'annuaire — $(Protect-Html $Client)</title>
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
<header><h1>Bilan express de l'annuaire (Active Directory)</h1><div class="sub">$(Protect-Html $Client) · domaine $(Protect-Html $NomDomaine) · $($Maintenant.ToString('d MMMM yyyy', $CultureFr))</div></header>
<div class="hero">$Anneau<div><b class="n">$(Protect-Html $Niveau)</b><span class="muted">Note sur 100. $(Format-NombreAccorde @($Constats | Where-Object Gravite -eq 'Critique').Count 'point critique' 'points critiques'), $(Format-NombreAccorde @($Constats | Where-Object Gravite -eq 'Important').Count 'important' 'importants').</span></div></div>
<div class="tuiles"><div class="t"><div class="v">$(Format-Nombre $ComptesActifs.Count)</div>$(Get-Accord $ComptesActifs.Count 'compte actif' 'comptes actifs')</div><div class="t"><div class="v">$(Format-Nombre $ComptesAdmins.Count)</div>$(Get-Accord $ComptesAdmins.Count 'compte à privilèges' 'comptes à privilèges')</div><div class="t"><div class="v">$(Format-Nombre $MachinesActives.Count)</div>$(Get-Accord $MachinesActives.Count 'ordinateur ou serveur' 'ordinateurs et serveurs')</div><div class="t"><div class="v">$(Format-Nombre $ControleursDomaine.Count)</div>$(Get-Accord $ControleursDomaine.Count 'contrôleur de domaine' 'contrôleurs de domaine')</div></div>
<section><h2>Les $([Math]::Min(5, [Math]::Max(1, $Top.Count))) points les plus graves</h2>
$LignesHtml
$PhraseAutres$PhraseNonVerifies</section>
<div class="cta">Pour tout voir et corriger : <b>Pactio</b> — <a href="$SitePactio">$SitePactio</a></div>
<footer>Bilan réalisé en lecture seule : rien n'a été modifié dans l'annuaire. Bilan express AD Pactio v$Version, version gratuite (note et 5 points les plus graves).</footer>
</div><p style="text-align:center"><small>&copy; 2026 S&eacute;bastien Mastain</small></p></body></html>
"@
New-Item -ItemType Directory -Force -Path $Dossier | Out-Null
$CheminRapport = Join-Path $Dossier 'Rapport_Bilan_AD.html'
[IO.File]::WriteAllText($CheminRapport, $Html, (New-Object Text.UTF8Encoding $true))

Write-Host ''
Write-Host ("  Note de l'annuaire : {0}/100 — {1}" -f $Note, $Niveau) -ForegroundColor $(if ($Note -ge 80) { 'Green' } elseif ($Note -ge 60) { 'Yellow' } else { 'Red' })
foreach ($Constat in $Top) { Write-Host ("   [{0}] {1}" -f $Constat.Gravite, $Constat.Titre) }
if ($NonVerifies.Count -gt 0) { Write-Host ("  Non vérifié : " + ($NonVerifies -join ', ')) -ForegroundColor Yellow }
Write-Host ''
Write-Host "  Rapport : $CheminRapport" -ForegroundColor Green
Write-Host "  Pour tout voir et corriger : Pactio — $SitePactio"
Write-Host ''

# SIG # Begin signature block
# MIInXgYJKoZIhvcNAQcCoIInTzCCJ0sCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCnOy1ve019KOu4
# 9iQO8jRbCeaUGWTRvK0AHU34iwL/s6CCIBIwggXJMIIEsaADAgECAhAbtY8lKt8j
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
# AQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIAGvH2UsEVXuAHdn3gcIh5pxmrglyjn0
# P1Hsr1QxjPs0MA0GCSqGSIb3DQEBAQUABIIBgF9Hydgg6SLcbgbxmlZVc2NOWSXO
# yPXzWRvfGxJTPi5dUoQbDYpWzHZsvLa09NckC2/1RqmA+1vkG5/sTiLDqjBcC+1u
# nK/BBZeN+ajkrDqH7FGqmp2I8uU+a4iEJEOvVS2geZL4RshpKO2k5NLhhHFXqhtr
# dVE/eKJJLqmErqC3czfYg/+Sza14qSgQ9uTjDYSG+Sl0CdDCUesHx7SaIbEK/km5
# yede/oAw/iYLhUy6hfNAewi47VgN4rRh4W2timVlrk0vdAQk4nU09EYvvqGRyPUz
# BOMUOi07oVUu/UL2WxVAB+eZ0g8unyzCrSiSU2Uk2TbGBwrM4Hlg/cAWLgXy5LoW
# GX1kKvwuL5/f+m5bkWHOW8jtQkp4ZbFxIInJAYSu/Rtarvm+cC0zKGC93nWKJJEN
# ca88O60F75j6Cx0SXM8NaxAsFMasOJTzTn9Tn8PsfkH1lufBNPmO84sIZwsakMMj
# /KgU3GkyOtfZseTxG7nkqLudJfiGJHNlLKe5g6GCBAIwggP+BgkqhkiG9w0BCQYx
# ggPvMIID6wIBATBqMFYxCzAJBgNVBAYTAlBMMSEwHwYDVQQKExhBc3NlY28gRGF0
# YSBTeXN0ZW1zIFMuQS4xJDAiBgNVBAMTG0NlcnR1bSBUaW1lc3RhbXBpbmcgMjAy
# MSBDQQIQKPB3wRw2vf5fdDJHcCcuAzANBglghkgBZQMEAgIFAKCCAVYwGgYJKoZI
# hvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjEyMjExMjAz
# NDFaMDcGCyqGSIb3DQEJEAIvMSgwJjAkMCIEIIW+kOEK0kONfMkotq9IsJqyCBd8
# 7PiwEmxY05EFJcQ8MD8GCSqGSIb3DQEJBDEyBDDr7AJ1pmL4yZ+hDQxZX8Kr+06C
# LwQ6V8qcfUxFmILPySsYugypO/qzVrMynBEnsqowgZ8GCyqGSIb3DQEJEAIMMYGP
# MIGMMIGJMIGGBBRXFGhBDKha80JO+RZKUTYQ9NONmDBuMFqkWDBWMQswCQYDVQQG
# EwJQTDEhMB8GA1UEChMYQXNzZWNvIERhdGEgU3lzdGVtcyBTLkEuMSQwIgYDVQQD
# ExtDZXJ0dW0gVGltZXN0YW1waW5nIDIwMjEgQ0ECECjwd8EcNr3+X3QyR3AnLgMw
# DQYJKoZIhvcNAQEBBQAEggIAl6yVho6kKe41VtQjXlq4/+y/+3+MBHW5TeOC4AKk
# Wqm7Kg15hT100V32eBHTMWhIX9MrMGHB6hS8AlvpXS6LRb/QCzbO7UYiUT1Gc+CM
# 5qDk0GmrqLna5ACQ+HENn+3tFxVW2cYiB9CsO0WobrGs0V/KTSRp1jbYYoGEa4iq
# liZXETUoktpqatY/nn6nx4GmwB33E03OZLYjRhl7e7XzMqA9zUFNmvHF+d3R3lsy
# 9WGwrMPUmd7/3mZW+V+Lix0q1I6yFmrQbOPpCK8fvGvTVgha5V/EsIO3Yq/JxFWb
# RJ2fPl0VGpoGcVPb3r0/CBjkv4AEpakAOP4+cyXnFMufvyG/CGbnI/NJIQQMelFp
# nfGri7s4IcNNsKJE55hdPvNINxX8sFb8qEAj1dGZZDD/cmuLWXkWcME3rbIZzVQp
# MKQm31uOHszPXt776C+tdSoalrq7Cr17HQWrAxNziFwcJuummv6u4Cv0sipy5wcj
# EN4zOyXFpwb3DdsDc565WDC4RweSWcopeQCmyFX+tD5LTwPuaGb9OO9JakXQvSgd
# 7ioF5fpCjE5Y8yG7QoHh4a+GkD/OHP0/xvHpSoQm1uWeQVkRLAO2BlAJYCor6OkL
# L3hxKuu/gtukWkvpn95kRwlfoVPbdAPBz03rJDuCDV69ch6UO18LauCxASJkEQgZ
# FN4=
# SIG # End signature block
