<#
.SYNOPSIS
  Sets the password the hosted test users (alice, bob, carol) sign in with. Prompts for it; never shows it.
#>
param([string] $ResourceGroup = "fido2-net-lib-mldsa-RG", [string] $Name = "myid-pqcidp")
$ErrorActionPreference = "Stop"
$secure = Read-Host "New password (12 characters or more)" -AsSecureString
$plain = (New-Object Net.NetworkCredential("", $secure)).Password
if ($plain.Length -lt 12) { throw "Use at least 12 characters." }
$file = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($file, $plain, (New-Object Text.UTF8Encoding($false)))
    & az keyvault secret set --vault-name "$Name-kv" -n test-password --file $file --encoding utf-8 -o none
    if ($LASTEXITCODE -ne 0) { throw "Could not store the password." }
}
finally { Remove-Item $file -Force }
# Saving a setting makes App Service read Key Vault references again; a plain restart may not.
& az webapp config appsettings set -g $ResourceGroup -n $Name --settings "PASSWORD_CHANGED=$([DateTime]::UtcNow.ToString('s'))" -o none
if ($LASTEXITCODE -ne 0) { throw "Password stored, but the app was not restarted." }
Write-Host "Done. The IdP is restarting."
