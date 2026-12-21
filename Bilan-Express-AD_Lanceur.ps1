<#
    Pactio · Bilan express AD — lanceur graphique (gratuit)
    Lancé par « Lancer le bilan AD.cmd ». Ouvre une petite fenêtre (nom du client), puis lance
    Bilan-Express-AD.ps1 (même dossier) dans une fenêtre PowerShell visible et ouvre le rapport à la fin.
    Aucun droit administrateur : un simple compte du domaine suffit.
    Rien n'est modifié, ni sur le PC ni dans l'annuaire : le blocage des scripts n'est levé que pour ce lancement.
#>
# ==============================================================================
# (c) 2026 Sebastien Mastain - Tous droits reserves. Diffuse sous la marque Pactio.
# Licence : outil gratuit, usage libre y compris chez vos clients.
# Interdit : revendre ou redistribuer ce script ailleurs que depuis ses pages officielles.
# Contact : contact@serenit38.fr
# ==============================================================================

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$Ici    = Split-Path -Parent $PSCommandPath
$Script = Join-Path $Ici 'Bilan-Express-AD.ps1'
$Titre  = 'Pactio · Bilan express AD'
$Vert   = [System.Drawing.ColorTranslator]::FromHtml('#127A70')

function Show-Message([string]$Texte, [string]$Icone = 'Information') {
    [void][System.Windows.Forms.MessageBox]::Show($Texte, $Titre, 'OK', $Icone)
}

# --- Vérifications avant d'afficher la fenêtre -------------------------------------
if (-not (Test-Path -LiteralPath $Script)) {
    Show-Message "Le fichier « Bilan-Express-AD.ps1 » est introuvable.`n`nIl doit se trouver dans le même dossier que « Lancer le bilan AD »." 'Error'
    exit 1
}
if ($Ici -match '\\AppData\\Local\\Temp\\') {
    Show-Message "Le bilan est lancé depuis l'intérieur du fichier ZIP.`n`nFaites d'abord un clic droit sur le ZIP > « Extraire tout… », puis lancez « Lancer le bilan AD » depuis le dossier extrait." 'Warning'
    exit 1
}
$domaine = $null
try { $domaine = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().Name } catch { }
if (-not $domaine) {
    Show-Message "Ce PC ne fait pas partie d'un domaine Active Directory.`n`nLancez le bilan sur un PC ou un serveur du domaine, avec un compte du domaine." 'Warning'
    exit 1
}

# --- Fenêtre -----------------------------------------------------------------------
$Police      = New-Object System.Drawing.Font('Segoe UI', 10)
$PoliceTitre = New-Object System.Drawing.Font('Segoe UI Semibold', 14)

$Fenetre = New-Object System.Windows.Forms.Form
$Fenetre.Text            = $Titre
$Fenetre.StartPosition   = 'CenterScreen'
$Fenetre.FormBorderStyle = 'FixedDialog'
$Fenetre.MaximizeBox     = $false
$Fenetre.MinimizeBox     = $false
$Fenetre.ClientSize      = New-Object System.Drawing.Size(440, 270)
$Fenetre.BackColor       = [System.Drawing.Color]::White
$Fenetre.Font            = $Police

$bandeau = New-Object System.Windows.Forms.Panel
$bandeau.Dock      = 'Top'
$bandeau.Height    = 64
$bandeau.BackColor = $Vert
$Fenetre.Controls.Add($bandeau)

$lblTitre = New-Object System.Windows.Forms.Label
$lblTitre.Text      = 'Bilan de l''annuaire (AD)'
$lblTitre.Font      = $PoliceTitre
$lblTitre.ForeColor = [System.Drawing.Color]::White
$lblTitre.AutoSize  = $true
$lblTitre.Location  = New-Object System.Drawing.Point(20, 10)
$bandeau.Controls.Add($lblTitre)

$lblSous = New-Object System.Windows.Forms.Label
$lblSous.Text      = 'Lecture seule : rien n''est modifié dans l''annuaire'
$lblSous.ForeColor = [System.Drawing.Color]::White
$lblSous.AutoSize  = $true
$lblSous.Location  = New-Object System.Drawing.Point(22, 38)
$bandeau.Controls.Add($lblSous)

$lblDom = New-Object System.Windows.Forms.Label
$lblDom.Text      = "Domaine : $domaine"
$lblDom.ForeColor = [System.Drawing.Color]::DimGray
$lblDom.AutoSize  = $true
$lblDom.Location  = New-Object System.Drawing.Point(20, 78)
$Fenetre.Controls.Add($lblDom)

$lblClient = New-Object System.Windows.Forms.Label
$lblClient.Text     = 'Nom du client (affiché sur le rapport) :'
$lblClient.AutoSize = $true
$lblClient.Location = New-Object System.Drawing.Point(20, 106)
$Fenetre.Controls.Add($lblClient)

$txtClient = New-Object System.Windows.Forms.TextBox
$txtClient.Location = New-Object System.Drawing.Point(22, 130)
$txtClient.Size     = New-Object System.Drawing.Size(396, 26)
$txtClient.Text     = 'Client'
$Fenetre.Controls.Add($txtClient)

$lblAide = New-Object System.Windows.Forms.Label
$lblAide.Text      = 'Environ 1 à 2 minutes. Un compte utilisateur du domaine suffit.'
$lblAide.ForeColor = [System.Drawing.Color]::DimGray
$lblAide.AutoSize  = $true
$lblAide.Location  = New-Object System.Drawing.Point(20, 168)
$Fenetre.Controls.Add($lblAide)

$btnLancer = New-Object System.Windows.Forms.Button
$btnLancer.Text      = 'Lancer le bilan'
$btnLancer.Size      = New-Object System.Drawing.Size(180, 38)
$btnLancer.Location  = New-Object System.Drawing.Point(238, 212)
$btnLancer.BackColor = $Vert
$btnLancer.ForeColor = [System.Drawing.Color]::White
$btnLancer.FlatStyle = 'Flat'
$btnLancer.FlatAppearance.BorderSize = 0
$btnLancer.DialogResult = 'OK'
$Fenetre.Controls.Add($btnLancer)
$Fenetre.AcceptButton = $btnLancer

$btnAnnuler = New-Object System.Windows.Forms.Button
$btnAnnuler.Text     = 'Annuler'
$btnAnnuler.Size     = New-Object System.Drawing.Size(110, 38)
$btnAnnuler.Location = New-Object System.Drawing.Point(118, 212)
$btnAnnuler.DialogResult = 'Cancel'
$Fenetre.Controls.Add($btnAnnuler)
$Fenetre.CancelButton = $btnAnnuler

if ($Fenetre.ShowDialog() -ne 'OK') { exit 0 }

# --- Lancement ---------------------------------------------------------------------
$client = ($txtClient.Text -replace '[\\/:*?"<>|]', '').Trim()
if (-not $client) { $client = 'Client' }
$rapport = Join-Path (Join-Path $Ici ('Bilan_AD_' + $client)) 'Rapport_Bilan_AD.html'

# Lancement direct et visible (rien d'encodé, rien de caché). -NoExit : la fenêtre reste
# ouverte à la fin pour lire le résumé.
$args0 = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', ('"' + $Script + '"'), '-Client', ('"' + $client + '"'))
$debut = Get-Date
Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $args0 -WorkingDirectory $Ici

# Ouvre le rapport dès qu'il est créé (attente maximale : 10 minutes).
Write-Host ''
Write-Host '  Bilan en cours dans l''autre fenêtre PowerShell.' -ForegroundColor Green
Write-Host '  Le rapport s''ouvrira tout seul à la fin. Vous pouvez laisser cette fenêtre.'
$limite = $debut.AddMinutes(10)
while ((Get-Date) -lt $limite) {
    if ((Test-Path -LiteralPath $rapport) -and ((Get-Item -LiteralPath $rapport).LastWriteTime -gt $debut)) {
        Start-Sleep -Seconds 2
        Invoke-Item -LiteralPath $rapport
        break
    }
    Start-Sleep -Seconds 2
}

# SIG # Begin signature block
# MIInXgYJKoZIhvcNAQcCoIInTzCCJ0sCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAOXJl/iaWHv/sv
# wLmDtDyqj/eYFiIA+atCjIlfqnKiXqCCIBIwggXJMIIEsaADAgECAhAbtY8lKt8j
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
# AQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEILkVNAntISqC0S8VHTu1ZLswBUzOvMRR
# nL/dGq+VnzCEMA0GCSqGSIb3DQEBAQUABIIBgHk6ZayiZ+yKjYu3/LeWbQD0qIl/
# wJ+HqC01fSrk2WdDu1ltgE61WySeaC1DqbuTVUmGCCqWRYpfKCHjeb1a58Ds5Xst
# jYs5UrfCZVQtS9vmg28AzCTDXgoqh6OHI/WfCBXDaw9vZ00qkrky56wtr8L3l9Zf
# OQbpy86mZKJ6sgEDkKNuMkoAShQPkSXD+7LHx351by5oOBpcWdq3Nn3pnxhow+aH
# 22j+tJ41rNZ5/W7blpEVyPLwL/nEwI/xmbN17jOrRGNMFyGpWMS94+5BYXFGFbp9
# 1R2IzEZlCmIgV5swX73jJegdophbYPLCeqdE2v2D6X1Q3q3whZF4SleoN0UKYFsA
# eKkIvjQKUg7DWO+IR9FJ4L6DHAflrhhH6ClGIlnHGK4g6i2QyEVj8UmCUlif1RVD
# tosJUG7iBZ+MidoE8AEEhnxp0XzqCh7+ClCDB/TQziQOMocGLrB2bFr8UVO/gFds
# TE14R2W8XWBOiLqwyznnTX0Zx3zEh2dDFMO6f6GCBAIwggP+BgkqhkiG9w0BCQYx
# ggPvMIID6wIBATBqMFYxCzAJBgNVBAYTAlBMMSEwHwYDVQQKExhBc3NlY28gRGF0
# YSBTeXN0ZW1zIFMuQS4xJDAiBgNVBAMTG0NlcnR1bSBUaW1lc3RhbXBpbmcgMjAy
# MSBDQQIQKPB3wRw2vf5fdDJHcCcuAzANBglghkgBZQMEAgIFAKCCAVYwGgYJKoZI
# hvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjEyMjExMjAz
# NDJaMDcGCyqGSIb3DQEJEAIvMSgwJjAkMCIEIIW+kOEK0kONfMkotq9IsJqyCBd8
# 7PiwEmxY05EFJcQ8MD8GCSqGSIb3DQEJBDEyBDDWrdLn7araQdLKgMm0BH5HHcBj
# /m5V8J2WmNuGq1VuF1gTjCtm3aHzYWfcbn8riLswgZ8GCyqGSIb3DQEJEAIMMYGP
# MIGMMIGJMIGGBBRXFGhBDKha80JO+RZKUTYQ9NONmDBuMFqkWDBWMQswCQYDVQQG
# EwJQTDEhMB8GA1UEChMYQXNzZWNvIERhdGEgU3lzdGVtcyBTLkEuMSQwIgYDVQQD
# ExtDZXJ0dW0gVGltZXN0YW1waW5nIDIwMjEgQ0ECECjwd8EcNr3+X3QyR3AnLgMw
# DQYJKoZIhvcNAQEBBQAEggIAT4/Muag4/NaulbBvLZYT0a26Q3zvJfEx/OaFZO+Z
# LOUfV3gb/6XYPkWb69m4afWEgtSTwApyjwL0MTxXm8cQrJMF7fyybvGRRPCB5y3F
# jW5H6ZFxL7FiGj6qo3O97tyVVmFnj617dcXF2VRVIAqU8UyN+9ODZYqUtb3jDLiW
# TIJxiWhsHQ7amw5uFe4UKHI7WI04zvsz5E4DlscIFYv3wfUjr32yaoMF4ybIwQop
# EGtTSBrJOJiWqtKNP63SsD1EQ5H3n1Tjno98vfjkURAaGJ/fLbDqVP3Dus1lnpuh
# wLxU1T2Pg5LZoxtmSxNgx5L3c+BOFZt6Xi1sKd/uyLhPen1c1agiOAtlf8W1pGZs
# 00iA40g9dBctHczoq8vvOy0Jq8XmhmT2xbhrjxdajs2LhoH1Gk4kUqhq+YEWAVYA
# IuU2c9amKfXSIlM+vrCpZ2ewSI/iKBytQ5wJt9ZL3/if0Z+rPvSxZ3IywdCbm/FZ
# 1kYtiuFn36oaPI4UAzMMusWS8QFylTT9y4yLCPI1AYOQ8xWLQ0qyv6yiEymI/8SC
# TBtRHJPcJVV2AvpQzsDcduw8noyZ4b44QZb3/XK4MfKv9UqyN9AdVRXrY54Gps07
# yK1/hG6N9YhzBKz/R7cWUJ9ID3WDGSnKNHijVfiARHVQj+I9+q3jlziO74iUB0m4
# m30=
# SIG # End signature block
