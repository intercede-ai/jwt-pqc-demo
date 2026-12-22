<#
.SYNOPSIS
  Deploys the IdP, TestSite and TestApi to Azure App Service. PUBLIC: anyone can reach them.

.DESCRIPTION
  Same pattern as the VirtualFido demo: images built in Azure Container Registry, run as Linux
  containers on App Service. Safe to run again; existing resources, keys and passwords are kept.
  Deploys the last COMMIT, not uncommitted changes. See docs/azure-hosting.md.

  Signing keys go into Key Vault. The TestSite has a vault of its own, holding its client secrets
  only, so it can never read a signing key (security review R1).

  Needs: az CLI signed in with Owner on the resource group, and packages/local (eng/build-rsk.ps1).

.EXAMPLE
  ./eng/azure/deploy.ps1
.EXAMPLE
  ./eng/azure/deploy.ps1 -EntraAppId <app id> -EntraTenants <test tenant id>
#>
param(
    [string] $ResourceGroup = "fido2-net-lib-mldsa-RG",
    [string] $Registry = "fido2netlibmldsalc",
    [string] $Location = "ukwest",
    [string] $Plan = "myid-pqcidp-plan",
    [string] $Sku = "B1",
    [string] $Name = "myid-pqcidp",
    [string] $EntraAppId = "",
    [string] $EntraTenants = "",
    [string] $EntraMethod = "", # method reported to Entra, e.g. otp, fido, sc, fpt (docs/entra-setup-guide.md)
    [switch] $SkipBuild
)
$ErrorActionPreference = "Stop"
$repo = (Resolve-Path "$PSScriptRoot/../..").Path

function Invoke-Az {
    $out = & az @args --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw "az $($args[0..2] -join ' ') failed (exit $LASTEXITCODE)" }
    $out
}
# True when a "show" command finds the resource.
function Test-Az {
    $previous = $ErrorActionPreference; $ErrorActionPreference = "SilentlyContinue"
    & az @args --only-show-errors -o none 2>$null
    $found = $LASTEXITCODE -eq 0; $ErrorActionPreference = $previous; $found
}
function Write-Utf8([string] $Path, [string] $Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false))) }

$tag = (& git -C $repo rev-parse --short HEAD).Trim()
if (-not (Test-Path "$repo/packages/local/*.nupkg")) { throw "No RSK packages. Run eng/build-rsk.ps1 first." }
$apps = @{
    idp  = @{ App = $Name;        Image = "pqcidp-host";     Vault = "$Name-kv" }
    site = @{ App = "$Name-site"; Image = "pqcidp-testsite"; Vault = "$Name-site-kv" }
    api  = @{ App = "$Name-api";  Image = "pqcidp-testapi";  Vault = $null }
}
$work = Join-Path ([IO.Path]::GetTempPath()) ("pqcidp-deploy-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory $work | Out-Null
try {
    if (-not $SkipBuild) {
        Write-Host "== Build images ($tag) in $Registry"
        # Send only what the build needs, from the commit: nothing uncommitted or ignored leaves this machine.
        $context = New-Item -ItemType Directory "$work/context"
        & git -C $repo archive --format=tar -o "$work/src.tar" HEAD src eng nuget.config Directory.Packages.props .dockerignore
        if ($LASTEXITCODE -ne 0) { throw "git archive failed" }
        & tar -xf "$work/src.tar" -C $context.FullName
        if ($LASTEXITCODE -ne 0) { throw "tar failed" }
        New-Item -ItemType Directory "$context/packages/local" -Force | Out-Null
        Copy-Item "$repo/packages/local/*.nupkg" "$context/packages/local/"
        Push-Location $context.FullName
        try { Invoke-Az acr run -r $Registry -f eng/azure/build.acr.yaml --set "tag=$tag" . -o none } finally { Pop-Location }
    }

    # Images are tagged with the commit, so -SkipBuild only works when this commit was built before.
    foreach ($a in $apps.Values) {
        if (-not (Test-Az acr repository show -n $Registry --image "$($a.Image):$tag")) { throw "No $($a.Image) image for commit $tag. Run again without -SkipBuild." }
    }

    Write-Host "== Plan $Plan ($Sku)"
    if (-not (Test-Az appservice plan show -g $ResourceGroup -n $Plan)) {
        Invoke-Az appservice plan create -g $ResourceGroup -n $Plan --is-linux --sku $Sku -l $Location -o none
    }

    Write-Host "== Key vaults"
    foreach ($vault in $apps.idp.Vault, $apps.site.Vault) {
        if (-not (Test-Az keyvault show -g $ResourceGroup -n $vault)) {
            Invoke-Az keyvault create -g $ResourceGroup -n $vault -l $Location --enable-rbac-authorization false -o none
        }
    }
    if (-not (Test-Az keyvault secret show --vault-name $apps.idp.Vault -n store)) {
        # New keys for this deployment; the developer's own keys are never uploaded.
        & dotnet run --project "$repo/src/PqcIdp.KeyTool" -- init --store "$work/keys" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "KeyTool failed" }
        Invoke-Az keyvault secret set --vault-name $apps.site.Vault -n store --file "$work/keys/site/secrets.json" --encoding utf-8 -o none
        Invoke-Az keyvault secret set --vault-name $apps.idp.Vault -n store --file "$work/keys/idp/secrets.json" --encoding utf-8 -o none
    }
    if (-not (Test-Az keyvault secret show --vault-name $apps.idp.Vault -n test-password)) {
        # Random until someone sets a known one with set-test-password.ps1.
        $bytes = New-Object byte[] 24
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
        Write-Utf8 "$work/password" ([Convert]::ToBase64String($bytes))
        Invoke-Az keyvault secret set --vault-name $apps.idp.Vault -n test-password --file "$work/password" --encoding utf-8 -o none
    }

    $registryId = Invoke-Az acr show -n $Registry --query id -o tsv
    $server = Invoke-Az acr show -n $Registry --query loginServer -o tsv
    $url = @{}; foreach ($k in $apps.Keys) { $url[$k] = "https://$($apps[$k].App).azurewebsites.net" }

    foreach ($key in "idp", "api", "site") {
        $app = $apps[$key].App
        $image = "$server/$($apps[$key].Image):$tag"
        Write-Host "== $app"
        if (-not (Test-Az webapp show -g $ResourceGroup -n $app)) {
            Invoke-Az webapp create -g $ResourceGroup -p $Plan -n $app --container-image-name $image --https-only true -o none
        }
        $principal = Invoke-Az webapp identity assign -g $ResourceGroup -n $app --query principalId -o tsv
        # Pull images with the app's own identity, not the registry's admin password.
        Invoke-Az role assignment create --assignee-object-id $principal --assignee-principal-type ServicePrincipal --role AcrPull --scope $registryId -o none
        if ($apps[$key].Vault) {
            Invoke-Az keyvault set-policy -g $ResourceGroup -n $apps[$key].Vault --object-id $principal --secret-permissions get -o none
        }

        $settings = [ordered]@{
            WEBSITES_PORT = "8080"; ASPNETCORE_ENVIRONMENT = "Production"; ASPNETCORE_FORWARDEDHEADERS_ENABLED = "true"
            AllowedHosts = "$app.azurewebsites.net"; Idp__Authority = $url.idp
        }
        if ($apps[$key].Vault) { $settings.PqcIdp__Store = "@Microsoft.KeyVault(VaultName=$($apps[$key].Vault);SecretName=store)" }
        if ($key -eq "idp") {
            $settings.TestSite__BaseUrl = $url.site
            $settings.TestUsers__Password = "@Microsoft.KeyVault(VaultName=$($apps.idp.Vault);SecretName=test-password)"
            # Left alone when not given, so a plain redeploy keeps Entra working.
            if ($EntraAppId) { $settings.EntraMfa__AppId = $EntraAppId }
            if ($EntraTenants) { $settings.EntraMfa__AllowedTenants = $EntraTenants }
            if ($EntraMethod) { $settings.EntraMfa__Method = $EntraMethod }
        }
        if ($key -eq "site") { $settings.Api__BaseUrl = $url.api }
        Write-Utf8 "$work/$key.json" ($settings | ConvertTo-Json)
        Invoke-Az webapp config appsettings set -g $ResourceGroup -n $app --settings "@$work/$key.json" -o none
        Write-Utf8 "$work/config.json" '{"acrUseManagedIdentityCreds": true}'
        Invoke-Az webapp config set -g $ResourceGroup -n $app --generic-configurations "@$work/config.json" --always-on true --ftps-state Disabled --min-tls-version 1.2 --http20-enabled true -o none
        Invoke-Az webapp config container set -g $ResourceGroup -n $app --container-image-name $image --container-registry-url "https://$server" -o none
        Invoke-Az webapp restart -g $ResourceGroup -n $app -o none
    }
}
finally {
    Remove-Item -Recurse -Force $work # held keys for a moment
}
Write-Host "`nIdP       $($url.idp)`nTestSite  $($url.site)`nTestApi   $($url.api)`nThe first start takes a few minutes. Set a sign-in password with eng/azure/set-test-password.ps1."
