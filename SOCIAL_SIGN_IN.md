# HB ID Facebook and GitHub sign-in

The existing Neon users, passwords, owner role, Wallet records, OIDC clients and
issuer remain unchanged. The existing Supabase project brokers provider OAuth
only. Set `SUPABASE_SOCIAL_PROVIDERS` to an empty value until both the server
implementation and each individual provider have been verified.

## Provider configuration

1. In Supabase hb-id-auth, keep the Site URL `https://hb-id.vercel.app`. Add the
   exact redirect URL `https://hb-id.vercel.app/portal/social/callback` to the
   allowlist, preserving other existing entries.
2. The provider-side GitHub and Facebook OAuth callback is different:
   `https://bvxtrfmcgvhngeqzgzcc.supabase.co/auth/v1/callback`. Reuse existing
   registrations; store secrets only in Supabase. GitHub needs user identity
   and email access, not repository permissions. Facebook needs public_profile
   and email. Keep the existing Facebook app's separate products untouched.
3. Verify Meta's app status, app review, privacy policy and genuine data
   deletion instructions before any public Facebook login. Test accounts in
   development mode are not evidence of public availability.
4. Set Vercel's `SUPABASE_SOCIAL_PROVIDERS=github` after GitHub dashboard setup
   is verified and complete a controlled real-account test. Add `,facebook`
   only after the Facebook app has approval and a successful controlled test.
   Do not add provider secrets to Vercel or the repository.
5. If something is wrong, clear/remove the flag and redeploy. Password,
   passkey, existing email-code and Auth0 paths are not changed by the flag.

## Security and accounts

- A same-origin POST creates a server-side PKCE challenge and a random
  HttpOnly, SameSite=Lax browser binding that expires in ten minutes.
  Supabase brokers and validates the upstream OAuth state. HB ID consumes its
  pending assertion once, exchanges the code with the server-stored verifier
  and verifies the provider access token using official GitHub/Facebook APIs.
  It also checks the authoritative Supabase user, confirmed matching email,
  exact provider identity and enrollment of verified second factors.
- No bearer or refresh tokens are stored by HB ID or sent to the browser.
  Temporary Supabase refresh sessions are revoked after the exchange.
- The first link to an existing HB ID requires the current local password,
  even if Supabase automatically associated social and email identities.
  Subsequent sign-ins require the exact stored provider subject and Supabase
  user ID, not merely a matching email. New users choose a backup password
  and always receive a member account. Provider metadata never gives a role.
- Portal and OIDC interaction flows use the same safe linking rules. The
  connected website's existing consent and stable issuer/local subject remain.
- The Security page supports removing a social link with the local password.
  It invalidates pending assertions and revokes portal sessions; connected
  sites may have their own sessions. Account recovery revokes social links,
  portal/OIDC sessions, pending assertions and prior passkeys.
- The app exposes no new public admin or direct account linking endpoint.

## Test procedure

Run `npm run check`, `npm test`, and `npm run test:integration` with an
isolated empty PostgreSQL database. The provider fixture verifies PKCE,
identity/email matching, role preservation, browser binding, expiry, CSRF,
OIDC consent, link/unlink/recovery, and new member enrollment without sending
real mail or using real provider credentials.

Then test an authorized real account through the live canonical HB ID portal:
select the provider, authorize only the requested identity permissions,
confirm your existing local password once, check the same HB ID account ID
and role, sign out and repeat without the local password. Test a connected
website and the Security unlink flow. Do not publicly enable Facebook until
Meta's app is approved for external users.
