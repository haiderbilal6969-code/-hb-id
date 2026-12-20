# Optional Auth0 portal login

Use a separate Regular Web Application with Authorization Code and client_secret_post.
Allow the exact callback https://hb-id.vercel.app/portal/auth0/callback when ISSUER is https://hb-id.vercel.app.
Keep existing ChatGPT SSO settings unchanged.

Set AUTH0_DOMAIN (tenant hostname ending in .auth0.com), AUTH0_CLIENT_ID and AUTH0_CLIENT_SECRET
in server environment settings. Set AUTH0_ACCOUNT_LINKS to a private JSON object mapping
the exact tenant URL plus slash plus Auth0 subject to an existing HB ID UUID.
Example with fictional values only

    {"https://example.auth0.com/auth0|example":"abcdef00-0000-0000-0000-000000000001"}

Verify both account owners before linking. Start with a test member. Never link by email.
Set AUTH0_ENABLED=true to show the option. Disable it to stop new logins.
Revoke existing portal sessions separately when removing access. Portal logout does
not end the upstream Auth0 session. Downstream OIDC interactions remain unchanged.

Run node --test test/auth0.test.mjs for offline route tests. Before release verify
the callback and logout with a linked test member and rejection of an unlinked account.
