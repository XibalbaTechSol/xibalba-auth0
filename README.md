# xibalba-auth0

The one shared Auth0 implementation for every Xibalba UI: super-cortex,
xibalba-shield, integrity-console, and pca-os. Products import
`Auth0Verifier` from this package — **do not copy or fork it per repo**
(per-repo copies in cortex/shield drifted: PKCE in one, implicit flow in
the other).

## What it provides

- Authorization-code + PKCE authorize URLs (`get_authorization_url`) with
  required `state` / `nonce` / `code_challenge` — no implicit tokens.
- Code exchange (`exchange_code`) returning verified ID-token claims.
- RS256/JWKS token verification (`verify_token`) with issuer pinning and
  multi-audience acceptance: the client ID, the configured
  `AUTH0_AUDIENCE` API audience, and `<issuer>userinfo`.
- Social connections for **Google** (`google-oauth2`) and **GitHub**
  (`github`), plus plain Auth0 database sign-in, all on the one tenant.

## Configuration (env, per deployment)

| Var | Meaning | Default |
|---|---|---|
| `AUTH0_DOMAIN` | Tenant domain | `dev-xibalba-solutions.us.auth0.com` |
| `AUTH0_CLIENT_ID` | Shared Auth0 application client ID | built-in default |
| `AUTH0_AUDIENCE` | API audience accepted in addition to the above | unset |
| `AUTH0_CLIENT_SECRET` | Optional confidential-client secret for code exchange | unset |

Every UI origin (localhost ports, Render/hosted domains) must be listed in
the Auth0 application's Allowed Callback URLs, Allowed Logout URLs, and
Allowed Web Origins.

## Install (consumer repos)

Pin by git rev in the consumer's `pyproject.toml` `[tool.uv.sources]`,
bumped deliberately like the integrity-sdk pin:

```toml
xibalba-auth0 = { git = "https://github.com/XibalbaTechSol/xibalba-auth0", rev = "<sha>" }
```

## Develop

```bash
uv run pytest
```
