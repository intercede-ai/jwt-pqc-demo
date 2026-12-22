# Entra external MFA: requirements, gaps and test tenant

Researched 22 December 2026, on branch `entra-eam`. **Update, same day: built, and working with a real Entra tenant.** Setup steps with screenshots: [entra-setup-guide.md](entra-setup-guide.md). James chose a simpler shape than section 4: the step lives in the existing IdP, and the second factor is a fixed test code, `123456`, not a passkey (decisions D35). Sections 3 and 4 are kept as the research that led there; every "Yes" gap in section 3 is closed in code except the public address. To switch it on, see docs/azure-hosting.md.

Microsoft renamed the feature: **external authentication methods (EAM) are now "external MFA"**. It has been generally available since 24 March 2026, and it replaces Conditional Access custom controls, which Microsoft is retiring in 2027.

## 1. Post-quantum support: what Microsoft has said

**External MFA is RS256 only today, and Microsoft has published nothing saying when, or whether, it will accept ML-DSA.**

| Question | Finding | Source |
|---|---|---|
| What may our IdP sign with? | "Microsoft supports RS256." No other algorithm is named | Provider reference, updated 15 June 2026 |
| What does Entra sign with? | RS256 only. Its discovery document lists `["RS256"]`, and all 7 published keys are 2,048-bit RSA | Read live from `login.microsoftonline.com`, 22 December 2026 |
| Is Entra in Microsoft's PQC plan? | Named, undated: "Microsoft Entra authentication" is an example of phase 2, core infrastructure services | Microsoft Security Blog, 20 August 2025 |
| Has the timetable moved? | Yes. "Critical products and services" move to hybrid cryptography by the end of 2027, not 2029. The post does not say whether Entra is one of them | Microsoft Security Blog, 18 December 2026 |
| Does that cover signatures? | Not stated. Microsoft's guidance on hybrid cryptography for data in transit covers key exchange only | Microsoft Learn, 18 December 2026 |
| ML-DSA in tokens or external MFA? | Not mentioned in any Microsoft page read. ML-DSA appears for certificates (AD CS) and TLS pilots only | The pages listed in section 6 |

Microsoft promises an updated roadmap in **late January 2027**. That is the next place an Entra date could appear. The other route is to ask: Microsoft offers external MFA providers a support contact at https://aka.ms/EAMProviderSupport. Contacting them is James's decision (brief, section 8).

What this means for the design:

- Sign for Entra with RS256, and keep the algorithm in configuration.
- **Do not publish ML-DSA keys to Entra.** Microsoft requires `x5c` on the keys, and our ML-DSA keys have none. How Entra treats an unknown key type is unknown.
- PQC can still be used where we control both ends: the passkey between the user and our IdP (Phase 6), not the token between our IdP and Entra.

## 2. How it works

1. The user signs in to Entra with a first factor, such as a password.
2. Conditional Access requires MFA, and the user picks our method.
3. Entra makes the browser POST to our authorize endpoint, with a signed token (`id_token_hint`) saying who the user is.
4. We validate the hint, find the user, and carry out the second factor.
5. We POST an RS256 ID token back to Entra. Entra checks it and completes the sign-in. Entra gives up after about 5 minutes.

## 3. Requirements against what we have

A scratch program (not in the repository) hosted our pinned RSK build with an implicit-flow client for Entra and sent it an Entra-shaped request. "Probed" marks results from that run. Entra itself was not involved.

| Microsoft requires | Today | Gap |
|---|---|---|
| Public HTTPS addresses | `localhost`, HTTP | **Yes** |
| Issuer identical in the configuration, discovery and `iss` | Fixed issuer (D31) | Set the public address |
| Discovery sends a valid `Content-Length` | **Absent**: RSK sends it chunked (probed; key set too) | **Yes** |
| RSA keys with `x5c` | Yes (probed) | No |
| `kid` "base64-encoded" and the same in token and key set | Thumbprint in hex plus `RS256`, 45 characters (probed) | **Risk.** 45 characters is not a possible base64 length. Use the base64url thumbprint |
| `scope=openid`, `response_type=id_token`, `response_mode=form_post`, by POST | RSK handles it for an implicit client (probed) | Add the client. Every client today is code flow |
| Validate `id_token_hint`: signature, issuer, audience, tenant | **Ignored.** A hint signed with the wrong key, and the text "not-a-token", both got a valid ID token (probed) | **Yes, critical** |
| `sub` equals the hint's `sub` | Our own user's id is returned (probed) | **Yes** |
| `acr`: one of the requested values | Passed through if the sign-in sets it (probed). The `claims` parameter is not read | **Yes** |
| `amr`: an array with exactly one method | Array output works (probed). Our password login would send `pwd`, which Entra does not accept | **Yes** |
| `nonce` and `state` returned | Yes (probed) | No |
| Second factor of a different type from the first | None: password login only | **Yes** |
| Failures returned as an error such as `access_denied` | RSK returns `access_denied`; most other errors show our error page | Small |

Three further points from the probe and the code:

- **An existing session must never count as the second factor.** RSK skips the login page when the browser already has an IdP session, whoever it belongs to. The Entra route must do a fresh check every time, for the user named in the hint.
- **The hint ends up in our URLs.** RSK puts the whole request, hint included, in the query string when it redirects to login. The hint holds personal data. RSK has a hook to keep the request on the server instead (`AddAuthorizationParametersMessageStore`).
- Microsoft's table spells the response type `Id_token`; RSK accepts only `id_token` and rejects the other (probed). Microsoft's own sample metadata uses lower case, so this is probably a typing slip. Check the first real request.

## 4. Proposed design

**A separate host for Entra**, `PqcIdp.EntraHost`, not another client on the existing IdP. It has its own issuer, one RSA key, no ML-DSA keys, no test users and no other clients. That keeps `alice`/`alice` and the demo pages off the internet, and keeps ML-DSA keys out of Entra's sight. RSK source stays unmodified; its extension points cover the work:

| Piece | How |
|---|---|
| Hint validation | `ICustomAuthorizeRequestValidator`, with Microsoft.IdentityModel and Entra's published keys. Checks signature, RS256 only, audience (our app id), issuer against `tid`, and an allow-list of tenants. The hint arrives already expired, so accept a short, bounded age; every other check stays on |
| `claims` parameter | Same validator: read the requested `acr` and `amr` values, and refuse if our method satisfies none |
| Fresh second factor | Custom interaction response generator, plus a page that performs the factor for the user in the hint |
| `sub`, `acr`, `amr` | Set on the short-lived sign-in that the page creates, from the validated hint and the factor actually performed |
| User mapping | `tid` + `oid`, as Microsoft recommends |
| `Content-Length` | Small middleware that buffers the discovery and key set responses |
| Key id | Certificate thumbprint in base64url |
| Key rollover | Publish the new key at least 2 days before signing with it; Entra caches for 24 hours |

**The second factor.** The brief's acceptance test uses a passkey, through the FIDO fork of Phase 6. That is not needed to prove the Entra connection: .NET 10's ASP.NET Core Identity has passkey support built in, using classical algorithms. Using it first makes this branch independent of Phase 6, and the ML-DSA passkey can replace it later. Report `fido` only when a passkey was really used.

**Order of work:** (1) the host and hint validation, tested against a fake Entra in the integration tests; (2) the passkey step; (3) security review; (4) public hosting and the real tenant.

## 5. The test tenant

### Minimum

| Need | Detail |
|---|---|
| A **separate** workforce tenant | Not Intercede's production tenant: a wrong Conditional Access policy can lock people out |
| **Entra ID P1** or higher | Required for Conditional Access, and listed as a prerequisite for external MFA. Entra ID Free is not enough. Assign it to each test user |
| **No custom domain** | The free `<name>.onmicrosoft.com` domain is enough |
| Accounts | Your admin, a second emergency Global Administrator, and at least one test user in a test group |
| Admin roles | Authentication Policy Administrator (add the method), Privileged Role Administrator (grant consent), Conditional Access Administrator (create the policy). Global Administrator covers all three; whoever creates the tenant gets it |
| A **public HTTPS address for our IdP** | A hosting-provider name is fine: Microsoft's own example uses `azurewebsites.net`. Azure Container Apps gives a name and certificate, and runs our Linux image. A custom domain is optional |

### Ways to get one

| Route | Good | Catch |
|---|---|---|
| **Microsoft 365 Developer Program sandbox** | Free, Microsoft 365 E5 (includes Entra ID P2), 25 licences, test users ready | Needs a qualifying route: Visual Studio Professional or Enterprise subscription, ISV Success or an eligible partner tier, or Premier/Unified Support. Lasts up to 90 days at a time and may have to be rebuilt |
| New tenant from an existing paid subscription, plus a P2 trial or a few P1 licences | Lasts as long as you want | Needs the Tenant Creator role if IT has restricted tenant creation. Microsoft says only paid customers can create extra tenants |
| New Azure free account, plus a P2 trial | No dependency on IT | Needs a payment card, and the trial ends |

Recommendation: try the Developer Program first, since Intercede probably has a Visual Studio or partner route. Tell Intercede IT either way.

### Switching it on

1. **Create the app registration** that represents our IdP. Single tenant is enough for a test. Give it the delegated Microsoft Graph permissions `openid` and `profile`. Add our exact `authorization_endpoint` as a redirect URI. Note its application ID.
2. **Add the method**: Entra ID > Authentication methods > Add external MFA. It asks for:
   - a name, which users see and which cannot be changed later;
   - the client ID, which we choose for Entra on our side;
   - the discovery URL, ending in `/.well-known/openid-configuration`;
   - the application ID from step 1.
3. **Grant admin consent**, enable the method, and target the test group only.
4. **Turn security defaults off**: Entra ID > Overview > Properties. New tenants have them on, and they and your own Conditional Access policies are alternatives.
5. **Create the Conditional Access policy**: include the test group, exclude the emergency account, choose one target app, and grant access with **Require multifactor authentication**. Do not use an authentication strength: external MFA does not satisfy one, not even the built-in MFA strength.
6. **Register the test user** for the method: Users > the user > Authentication methods > Add.
7. **Sign in as the test user with a password**, then choose our method. A passkey first factor would not work with ours, because both count as possession.

On our side, register the redirect address `https://login.microsoftonline.com/common/federation/externalauthprovider` and the client ID chosen in step 2.

Microsoft also enforces MFA on its own admin portals, so give the admin accounts their own Microsoft method and do not depend on ours to get back in.

### Before anything goes public

The brief says to review the solution before exposing it. SECURITY-REVIEW.md, R5, lists what must change: production environment, TLS, no test users, and real key storage.

## 6. What is needed from James, and sources

**Decisions:** which tenant route; where to host the public address; whether to use the .NET 10 passkey first or wait for Phase 6; whether to ask Microsoft about ML-DSA.

**Not verified:** no real Entra request has been seen. The `kid` risk, Entra's strictness about `Content-Length`, and its reaction to extra claims are read from documentation or inferred. Trial lengths and prices were not checked.

Sources, all read on 22 December 2026:

- [External MFA provider reference](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-external-method-provider)
- [Manage external MFA](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-external-method-manage)
- [Migrate from custom controls](https://learn.microsoft.com/en-us/entra/identity/conditional-access/how-to-migrate-custom-controls-external-mfa) (licence prerequisite, retirement)
- [Conditional Access overview](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview), [security defaults](https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults), [create a tenant](https://learn.microsoft.com/en-us/entra/fundamentals/create-new-tenant), [Entra licensing](https://learn.microsoft.com/en-us/entra/fundamentals/licensing)
- [Microsoft 365 Developer Program FAQ](https://learn.microsoft.com/en-us/office/developer-program/microsoft-365-developer-program-faq)
- [Microsoft Security Blog, 18 December 2026](https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/), [8 October 2026](https://www.microsoft.com/en-us/security/blog/2026/10/08/post-quantum-authentication-why-organizations-should-start-testing-certificate-ecosystems-now/) and [20 August 2025](https://www.microsoft.com/en-us/security/blog/2025/08/20/quantum-safe-security-progress-towards-next-generation-cryptography/)
- [Hybrid cryptography for data in transit](https://learn.microsoft.com/en-us/security/saf/foundations/hybrid-cryptography-data-in-transit), [ML-DSA in AD CS](https://learn.microsoft.com/windows-server/identity/ad-cs/post-quantum-cryptography-overview)
