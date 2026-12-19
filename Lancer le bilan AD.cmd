@echo off
rem (c) 2026 Sebastien Mastain - Tous droits reserves. Diffuse sous la marque Pactio.
rem Gratuit. Revente et redistribution hors pages officielles interdites. Voir LICENCE.txt.
rem Pactio - Bilan express AD : double-cliquez sur ce fichier pour lancer le bilan de l'annuaire.
rem A lancer sur un PC du domaine, avec un compte du domaine (pas besoin d'etre administrateur).
rem Lecture seule : rien n'est modifie, ni sur le PC ni dans l'annuaire.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Bilan-Express-AD_Lanceur.ps1"
