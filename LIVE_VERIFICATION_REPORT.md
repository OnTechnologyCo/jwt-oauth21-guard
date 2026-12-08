# Live Market & Technical Verification Report — JWT & OAuth 2.1 Guard

- **Cycle:** 83 (2026-12-08 KST)
- **Domain Slug:** `jwt-oauth-oidc-security-auditor`
- **Status:** Stage 1 Scaffolding & Core Engine Verified

## 1. Live Browser Verification Sources
Verified via built-in browser (`AGENTCLIHUB_BROWSER_CLI`) on 2026-12-08:
1. **IETF RFC 8725 — JSON Web Token Best Current Practices** (`https://datatracker.ietf.org/doc/html/rfc8725`)
   - Confirmed BCP 225 requirements forbidding `alg: none`, enforcing explicit typing (`typ`), validating `iss`/`aud`/`exp`, and preventing `jku`/`x5u`/`kid` key confusion.
2. **OAuth 2.1 Official Specification Portal** (`https://oauth.net/2.1/`)
   - Confirmed OAuth 2.1 consolidation: mandatory PKCE (`S256`) for all clients, removal of Implicit (`response_type=token`) and Resource Owner Password (`grant_type=password`) grants, and strict HTTPS endpoints.

## 2. Product Positioning & 8 RFC 8725 / OAuth 2.1 Rules
**JWT & OAuth 2.1 Guard** is a zero-dependency Python CLI + 100% client-side privacy-safe auditor for compact JWTs and OIDC `.well-known/openid-configuration` JSON documents:
- `JWT-001` (CRITICAL): `alg: "none"` or empty signature segment (Auth Bypass)
- `JWT-002` (CRITICAL): Dangerous `jku`/`x5u`/`jwk`/`x5c` header injection or unsafe `kid`
- `JWT-003` (HIGH): Weak symmetric `HS*` without `kid` or missing explicit `typ`
- `JWT-004` (CRITICAL): Missing `exp` (immortal token) or excessive TTL (`> 24h`)
- `JWT-005` (HIGH): Missing `iss` (Issuer) or `aud` (Audience) claims
- `JWT-006` (CRITICAL): Sensitive PII/secrets leaked in unencrypted JWT payload
- `JWT-007` (HIGH): OAuth 2.1 violations (Implicit/Password grants or missing `S256` PKCE)
- `JWT-008` (HIGH): Non-HTTPS OIDC/OAuth 2.1 `issuer` / `token_endpoint` / `jwks_uri`

## 3. Zero-Cost Online Distribution & Monetization Path
- **Free Open-Core Distribution (Cycle 84):** GitHub Public Repo (`OnTechnologyCo/jwt-oauth21-guard`), GitHub Release ZIP, and 100% client-side GitHub Pages JWT & OAuth 2.1 Auditor (zero token uploads!).
- **Monetization:** Open-core freemium (GitHub Sponsors / Gumroad Pro Identity Pack: JWKS live key-rotation verifier, CI/CD OIDC tenant drift scanner, SARIF output, and Auth0/Okta/Keycloak hardening templates).
