# Quickstart UI

The controllers, views and static files under `Quickstart/`, `Views/` and `wwwroot/` are adapted from
Rock Solid Knowledge's Open.IdentityServer sample `samples/Quickstarts/2_InteractiveAspNetCore/src/IdentityServer`,
at commit `ebb042a90b70e81f0636cbffd5c0a6f905f080b8` (see `external/Open.IdentityServer`). They are
licensed under the Apache License 2.0; see `external/Open.IdentityServer/LICENSE`. The original copyright
headers are kept.

Changes from the sample:

- The device flow pages (`Quickstart/Device`, `Views/Device`) were removed; the POC has no device flow.
- `AccountOptions.AutomaticRedirectAfterSignOut` is `true`, so sign-out returns straight to the TestSite.
- `Views/Shared/_Nav.cshtml`: the jQuery-dependent dropdown became a plain sign-out link, and the branding text changed.
- `Views/Shared/_Layout.cshtml`: the title changed, and the reference to jQuery, which the sample does not ship, was removed.
- `Quickstart/SecurityHeadersAttribute.cs`: `Headers.Add(...)` became indexer assignments, to satisfy the ASP0019 analyzer (the build treats warnings as errors). Behaviour is the same, because each header is only set when it is missing.
