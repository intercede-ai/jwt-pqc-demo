# Hosting on Azure

The IdP, TestSite and TestApi can run as public containers on Azure App Service, the same pattern as the VirtualFido demo. **Status: live since 22 December 2026, now on commit `77c1d82`.** Checked on the first deployment, from `b1ec328`: discovery and keys, security headers, hidden diagnostics, and the hand-off from the TestSite to the IdP login page. Entra external MFA is switched on for one test tenant, and a real sign-in through it succeeded the same day. A hosted sign-in at the TestSite has not been tried yet.

| App | Address |
|---|---|
| IdP | https://myid-pqcidp.azurewebsites.net |
| TestSite | https://myid-pqcidp-site.azurewebsites.net |
| TestApi | https://myid-pqcidp-api.azurewebsites.net |

They go in the resource group `fido2-net-lib-mldsa-RG` (UK West) and use its registry, on **their own B1 plan**, about £10 a month at list price on 22 December 2026. The existing S1 plan was at about 75% memory with three apps, one of them `fidopqc.intercede.com`, so it has no safe room for three more.

## Deploy

Commit first: the script deploys the last commit. Run it again to update; keys and passwords are kept.

```powershell
./eng/azure/deploy.ps1
```

Then choose the password that `alice`, `bob` and `carol` sign in with:

```powershell
./eng/azure/set-test-password.ps1
```

## Switch on Entra external MFA

Once the test tenant exists ([setup guide](entra-setup-guide.md)), give the script our app registration's id and the tenant id:

```powershell
./eng/azure/deploy.ps1 -EntraAppId <application id> -EntraTenants <tenant id>
```

In Entra, use:

| Field | Value |
|---|---|
| Client ID | `entra-external-mfa` |
| Discovery URL | `https://myid-pqcidp.azurewebsites.net/.well-known/openid-configuration` |
| App ID | The application id |
| Redirect URI on the app registration | `https://myid-pqcidp.azurewebsites.net/connect/authorize` |

The code is `123456`. Adding `-SkipBuild` saves a few minutes, but only works if the current commit has been built before.

## What is different from running locally (decisions D34)

- **Keys:** new ones, made for this deployment and held in Key Vault. The TestSite has its own vault without signing keys.
- **Test users:** one configured password of at least 12 characters. The IdP will not start without it.
- **Login and MFA pages:** 10 attempts a minute from one address.
- **Hidden:** version numbers, the diagnostics endpoint and developer error pages.
- **Restarts sign everyone out:** sessions are in memory, and each app runs as one instance.

## Remove it

Deleting the three web apps, the plan and the two key vaults removes everything. Nothing else in the resource group belongs to this project except the `pqcidp-*` images in the registry.
