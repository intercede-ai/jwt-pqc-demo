# How to set up Entra external MFA with this identity provider

Follow this to make a Microsoft Entra test tenant ask our identity provider for the second factor. It was written from a real setup on 22 December 2026, which worked. Allow about an hour.

To hand this to someone else, use the PDF versions: [Part 1, create the tenant](<Entra test tenant - Part 1 - Create the tenant.pdf>) and [Part 2, set up external MFA](<Entra test tenant - Part 2 - Set up external MFA.pdf>). Part 2 needs their app registration added to the IdP, which accepts only one at a time (`EntraMfa:AppId`).

**Use a test tenant only.** The second factor is a fixed code, `123456`. It proves nothing about the user.

## Before you start

| You need | Notes |
|---|---|
| The IdP running at a public address | [azure-hosting.md](azure-hosting.md). This guide uses `https://myid-pqcidp.azurewebsites.net` |
| An Entra tenant where you are Global Administrator | Not a live company tenant |
| Entra ID P1 or P2 in that tenant | Conditional Access needs it. The [P2 trial](https://signup.microsoft.com/get-started/signup?products=FAF849AB-BD30-42B2-856C-8F1EDC230CE9) creates a new tenant with 25 licences |
| Two separate browser sessions | One for the admin, one for the test user. Incognito windows of one browser share a sign-in, so use two browsers |

**About the trial:** it asks for a payment card and becomes a paid yearly plan when it ends. To stop that, go to https://admin.microsoft.com, **Billing > Your products > Microsoft Entra ID P2**, and turn off **recurring billing**. Do not cancel the subscription, which could end the trial early. Sign up in a private window, or Microsoft may attach the trial to the account you are already signed in with.

Set up Microsoft Authenticator for the admin account when asked. Do not set it up for the test user.

Everything below is at https://entra.microsoft.com unless it says otherwise.

## 1. Register the app

This represents our IdP inside Entra.

1. **App registrations > New registration**.
2. Name `PqcIdp external MFA`; this organisation only (single tenant).
3. Redirect URI: **Web**, `https://myid-pqcidp.azurewebsites.net/connect/authorize`.
4. **Register**, then note the **Application (client) ID** and **Directory (tenant) ID**.

![The app's Overview page](images/entra/01-app-registration.png)

5. **API permissions > Add a permission > Microsoft Graph > Delegated permissions**. Tick `openid` and `profile`, then **Add permissions**.

![The openid and profile permissions ticked](images/entra/02-api-permissions.png)

6. **Grant admin consent**, then **Yes**. Every permission should show a green tick.

## 2. Tell the IdP about the tenant

From this repository, with the two IDs:

```powershell
./eng/azure/deploy.ps1 -EntraAppId <application id> -EntraTenants <tenant id>
```

The IdP refuses requests from any other tenant. Allow a few minutes for it to restart.

## 3. Create the test user, group and licence

1. **Users > New user > Create new user**. Name `eamtest`, display name `EAM Test`. Set a password used nowhere else.

![The new user form](images/entra/03-create-user.png)

2. On **Properties**, set **Usage location**. A licence cannot be assigned without it. Then **Create**.

![Usage location set to United Kingdom](images/entra/04-usage-location.png)

3. **Groups > New group**: Security, name `EAM test`, with `EAM Test` as its member. Leave yourself out.

![The new group with one member selected](images/entra/05-create-group.png)

4. At https://admin.microsoft.com, **Users > Active users > EAM Test > Licences and apps**, tick **Microsoft Entra ID P2** and save.

![The licence ticked for the test user](images/entra/06-licence.png)

## 4. Add the external MFA method

1. **Authentication methods > Policies > Add external multifactor authentication**.

| Field | Value |
|---|---|
| Name | `PQC test MFA`. Users see it, and it cannot be changed later |
| Client ID | `entra-external-mfa`. Our name for Entra, not the application ID |
| Discovery Endpoint | `https://myid-pqcidp.azurewebsites.net/.well-known/openid-configuration` |
| App ID | The application ID from step 1 |

2. Check it says **Admin consent granted**.
3. Turn **Enable** on. Add the `EAM test` group as a target, and remove **All users** so nobody else is offered the test code.

![The completed external MFA form](images/entra/07-external-mfa.png)

4. **Save, and wait for the confirmation.** Then check that the method is listed under **External**. If it is not, it was not saved, and step 6 will not work.

![The method listed under External](images/entra/08-external-mfa-saved.png)

## 5. Require MFA for the test group

1. **Overview > Properties > Manage security defaults**: set **Disabled**, reason "planning to use Conditional Access", and save. If offered replacement policies, decline them for this test.

![Security defaults being disabled](images/entra/09-security-defaults.png)

2. **Conditional Access > Policies > New policy**:

| Setting | Value |
|---|---|
| Name | `EAM test - require MFA` |
| Users, Include | The `EAM test` group |
| Users, Exclude | Your admin account, so you cannot lock yourself out |
| Target resources | All resources |
| Grant | Grant access, **Require multifactor authentication** only |
| Enable policy | **On**. Report-only never asks for MFA |

![The finished policy](images/entra/10-conditional-access.png)

3. **Create**.

**Do not choose "Require authentication strength".** External MFA cannot satisfy it. You may also see a warning that **custom controls are deprecated**. That is the older mechanism which external MFA replaces, so it does not affect you.

With security defaults off, nothing in the tenant's own policies requires MFA for the admin account. Add a second policy for it, using Authenticator.

## 6. Register the method for the user

**Users > EAM Test > Authentication methods > Add authentication method**. Choose **External MFA**, tick **PQC test MFA** and click **Add**.

![The method listed for the test user](images/entra/11-user-method.png)

## 7. Try it

In the second browser:

1. Go to https://myapps.microsoft.com and sign in as the test user. Entra asks for a new password the first time.
2. Entra sends you to the IdP's page, **Enter your code**.
3. Enter `123456` and click **Confirm**. You should arrive at My Apps, signed in.

Entra gives up about five minutes after sending you to the IdP.

## Changing the method reported to Entra

Entra reads two claims in our token:

| Claim | Meaning | Value |
|---|---|---|
| `amr` | The method used. Exactly one, in an array | One from the table below |
| `acr` | The kind of factor, from the list Entra asked for | Worked out by the IdP from `amr` |

You choose `amr`. Set `Method` under `EntraMfa` in `src/PqcIdp.Host/appsettings.json`, or on the hosted IdP:

```powershell
./eng/azure/deploy.ps1 -EntraMethod fido
```

| Kind of factor | Values |
|---|---|
| Something you have (possession) | `otp` one-time password, `fido` FIDO2, `hwk` hardware key, `swk` software key, `pop` proof of possession, `sc` smart card, `sms` text message, `tel` phone call |
| Something you are (inherence) | `face`, `fpt` fingerprint, `iris`, `retina`, `vbm` voiceprint |

- After a password, both kinds should work. Only `otp` has been tried with a real tenant.
- There is no value for a second password or PIN: Entra does not accept one.
- The IdP will not start with any other value.
- **The page still asks for `123456` whatever you choose,** so anything but `otp` is a false statement. The banner on the page tells the user what will be reported. Entra may record it in the tenant's sign-in logs.

## If something goes wrong

| What you see | Likely cause |
|---|---|
| **External MFA** is not offered in step 6 | The method was not saved in step 4 |
| No MFA prompt at sign-in | The policy is Report-only, or is new. Wait five minutes and use a fresh private window |
| You are signed in as the admin | The browser shares the admin's session. Use a different browser |
| Our page says "There was an error" | The tenant or application ID given to the IdP is wrong, or it is still restarting |
| "This request has ended" | More than a few minutes passed. Start again |
| An `AADSTS` error from Microsoft | Note the code and time, then compare the IdP's log |

**Logs.** In Entra, search for **Audit logs** at the top of the page. The copy under Users shows user changes only. For the IdP:

```powershell
az webapp log tail -g fido2-net-lib-mldsa-RG -n myid-pqcidp
```

This needs container logging, switched on once with `az webapp log config -g fido2-net-lib-mldsa-RG -n myid-pqcidp --docker-container-logging filesystem`. A successful check logs `Entra external MFA: passed`.
