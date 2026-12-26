---
name: nintendo
description: Nintendo eShop: Store app sign-in, virtual game cards GraphQL, what the probes returned (2026-12-26)
metadata:
  type: reference
---
As of 2026-12-26, from drzero42/nexorious (MIT, `docs/research/nintendo-eshop-library-sync.md`, tested by
its author with a real account), nintendo-go and Playnite's Nintendo plugin; used as reference only:
- Sign-in as the Nintendo Store app (client `5c38e31cd085304b`): `/connect/1.0.0/authorize` with
  `response_type=session_token_code` and a PKCE challenge; ends on "Select this person", whose link is
  `npf5c38e31cd085304b://auth#session_token_code=…`. The browser cannot open it: the user copies it.
- `POST /connect/1.0.0/api/session_token` (form) → session token: two years, never rotated.
- `POST /connect/1.0.0/api/token` (JSON) → ID token, 15 minutes, with a `country` claim.
- Cards: `POST https://wb.lp1.savanna.srv.nintendo.net/graphql`, `vgcViewsV2`, the **ID** token as a
  variable (the access token is refused), `X-Nintendo-Savanna-Client-Id` = the portal page's key.
- Errors come with HTTP 200 and message "error"; the kind is in `extensions` (`errorCode` 5202 no key,
  9710/9711 bad token, module `NAS`). Owned DLC cannot be read. No 3DS / Wii U purchases.
- Probed with bogus credentials: code → 400 `invalid_request`; session token → 400 `invalid_grant`; the
  query validates and a bogus ID token gives 9710. **Awaits a test with a real account here.**
