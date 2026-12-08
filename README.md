# JWT & OAuth 2.1 Guard

**Zero-Dependency IETF RFC 8725 JWT & OAuth 2.1 / OIDC Discovery Security Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/jwt-oauth21-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/jwt-oauth21-guard/releases/tag/v1.0.0

## Why JWT & OAuth 2.1 Guard?
Never paste production JWTs into third-party servers. `jwt-oauth21-guard` audits compact JWTs and `.well-known/openid-configuration` JSON documents against **IETF RFC 8725** and **OAuth 2.1** rules locally via Python CLI or 100% client-side in your browser.

## 8 RFC 8725 & OAuth 2.1 Security Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `JWT-001` | CRITICAL | Signature | `alg: "none"` or empty signature segment (Auth Bypass) |
| `JWT-002` | CRITICAL | Key Confusion / SSRF | Dangerous `jku`/`x5u`/`jwk`/`x5c` headers or unsafe `kid` |
| `JWT-003` | HIGH | Algorithm & Typing | Weak `HS*` without `kid` or missing explicit `typ` (`at+jwt`) |
| `JWT-004` | CRITICAL | Token Lifetime | Missing `exp` (immortal token) or excessive TTL (`> 24h`) |
| `JWT-005` | HIGH | Claim Validation | Missing `iss` (Issuer) or `aud` (Audience) claims |
| `JWT-006` | CRITICAL | Confidentiality | Sensitive PII/secrets leaked in unencrypted JWT payload |
| `JWT-007` | HIGH | OAuth 2.1 Policy | Deprecated Implicit/Password grants or missing `S256` PKCE |
| `JWT-008` | HIGH | Transport Security | Non-HTTPS OIDC `issuer`, `authorization_endpoint`, `token_endpoint`, or `jwks_uri` |

## Quickstart (CLI)
```bash
python cli/jwt_oauth21_guard.py samples/hardened_auth.json
python cli/jwt_oauth21_guard.py samples/vulnerable_auth.json --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
