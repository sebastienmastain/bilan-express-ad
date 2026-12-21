# Bilan express AD — la note de sécurité d'un annuaire Active Directory en 2 minutes

![Aperçu du rapport](apercu.png)

Script PowerShell **gratuit**, en français, pour les informaticiens qui gèrent des TPE/PME avec un domaine Active Directory.
Il donne une **note sur 100** et les **5 points les plus graves** de l'annuaire, chacun expliqué en une phrase simple, dans un rapport HTML lisible par le client.

**Lecture seule stricte : rien n'est modifié dans l'annuaire ni sur le PC.** Le script fait seulement des recherches LDAP et lit les stratégies de groupe (dossier SYSVOL), puis il écrit son rapport à côté de lui. Aucun module à installer. **Un simple compte utilisateur du domaine suffit** : pas besoin d'être administrateur.

## Ce qui est regardé

| Thème | Exemples de points |
|---|---|
| Comptes à privilèges | trop d'administrateurs du domaine, administrateurs inutilisés mais actifs, mots de passe d'administrateurs qui n'expirent jamais, administrateurs dont le mot de passe peut être cassé hors ligne, administrateurs sans authentification forte visible dans l'annuaire (« Protected Users », carte à puce exigée, politique d'authentification) |
| Comptes | comptes sans pré-authentification Kerberos, comptes autorisés à ne pas avoir de mot de passe, compte Invité activé, comptes d'anciens utilisateurs encore actifs |
| Mots de passe | longueur minimale (12 caractères minimum avec complexité, recommandation ANSSI), complexité, verrouillage après des erreurs, mots de passe lisibles dans les stratégies de groupe |
| Ordinateurs | Windows sans mises à jour (contrôleurs de domaine compris), mot de passe administrateur local (LAPS), délégation sans limite, tout utilisateur peut ajouter des PC |
| Domaine | annuaire lisible sans compte, corbeille de l'annuaire, niveau fonctionnel |

Seuls les **5 points les plus graves** sont détaillés dans cette version gratuite. Pas de liste complète ni de correction : pour tout voir et corriger, il y a **[Pactio](https://www.pactio-it.fr)**.

Un contrôle qui ne peut pas être fait (droit manquant, contrôleur injoignable) n'est jamais compté comme bon : la note reste prudente.
Une double authentification faite hors de l'annuaire (Entra ID, Duo…) n'est pas visible depuis l'AD : le bilan le dit, il n'affirme jamais qu'elle manque.
Si le poste n'est pas dans un domaine, ou si aucun contrôleur ne répond, le bilan s'arrête avec un message clair, sans rapport vide.

## Lancer le bilan

Sur un PC ou un serveur **membre du domaine**, avec un compte du domaine :

1. Téléchargez le ZIP, faites un clic droit > « Extraire tout… ».
2. Double-cliquez sur **« Lancer le bilan AD »**.  
   Si Windows affiche « Windows a protégé votre ordinateur » (le fichier vient d'Internet) : **Informations complémentaires** > **Exécuter quand même**.
3. Tapez le nom du client et cliquez « Lancer le bilan ». Le rapport s'ouvre tout seul à la fin (Ctrl+P pour en faire un PDF).

**Ou en une commande**, depuis la [PowerShell Gallery](https://www.powershellgallery.com/packages/Bilan-Express-AD) :

```powershell
Install-Script -Name Bilan-Express-AD -Scope CurrentUser
Set-ExecutionPolicy -Scope Process Bypass -Force
Bilan-Express-AD.ps1 -Client "Cabinet Martin"
```

Windows peut poser une ou deux questions (installer « NuGet », faire confiance à « PSGallery ») : répondez **O** (Oui).

Prérequis : Windows 10 / 11 ou Windows Server, PowerShell 5.1, PC membre du domaine.

## Tests

Chaque contrôle est une fonction testée avec des objets AD simulés (dossier `tests`, Pester 3.4 livré avec Windows ou plus récent) :

```powershell
Invoke-Pester .\tests
```

## Aller plus loin

**[Pactio](https://www.pactio-it.fr)** fait tout le reste : la liste complète des points, les corrections pas à pas, et la gestion au quotidien de l'annuaire et de Microsoft 365 pour les TPE.

Deux autres bilans gratuits : **[Bilan express](https://github.com/sebastienmastain/bilan-express)** (un PC Windows) et **[Bilan 365](https://github.com/sebastienmastain/bilan-365)** (un tenant Microsoft 365).

---
(c) 2026 Sébastien Mastain — Pactio. Gratuit, utilisable chez vous et chez vos clients, adaptable pour vos besoins. Revente et redistribution hors des pages officielles interdites (voir LICENCE.txt).
