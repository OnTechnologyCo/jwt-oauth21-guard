#!/usr/bin/env python3
"""JWT & OAuth 2.1 Guard — Zero-Dependency RFC 8725 JWT & OAuth 2.1 / OIDC Auditor."""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

SENSITIVE_CLAIM_RE = re.compile(
    r"(password|passwd|secret|ssn|credit_?card|card_?number|cvv|api_?key|private_?key)",
    re.IGNORECASE,
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def _b64url_decode_json(segment: str) -> Dict[str, Any]:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Decoded JWT segment is not a JSON object")
    return obj


def decode_jwt(token: str) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must contain exactly 3 dot-separated segments (header.payload.signature)")
    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])
    signature = parts[2]
    return header, payload, signature


def audit_jwt_and_oidc(jwt_token: Optional[str] = None, oidc_discovery: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    findings: List[Finding] = []
    decoded_header: Optional[Dict[str, Any]] = None
    decoded_payload: Optional[Dict[str, Any]] = None

    if jwt_token:
        header, payload, signature = decode_jwt(jwt_token)
        decoded_header = header
        decoded_payload = payload

        alg = str(header.get("alg") or "").strip()
        alg_lower = alg.lower()

        # JWT-001: alg=none or empty signature
        if not alg or alg_lower == "none" or not signature.strip():
            findings.append(
                Finding(
                    rule_id="JWT-001",
                    severity="CRITICAL",
                    category="RFC 8725 Signature",
                    message=f"Unsigned JWT detected (alg='{alg or 'missing'}', signature={'present' if signature.strip() else 'empty'}).",
                    remediation="Reject alg='none' and empty signatures; sign tokens with ES256, EdDSA, or RS256/PS256.",
                )
            )

        # JWT-002: Header injection (jku/x5u/jwk/x5c) or unsafe kid
        bad_hdrs = [k for k in ("jku", "x5u", "jwk", "x5c") if k in header]
        kid = str(header.get("kid") or "")
        unsafe_kid = bool(kid and re.search(r"(\.\.|/|\\|'|\"|;|--)", kid))
        if bad_hdrs or unsafe_kid:
            parts = []
            if bad_hdrs:
                parts.append(f"embedded/remote key header(s): {', '.join(bad_hdrs)}")
            if unsafe_kid:
                parts.append(f"unsafe kid value '{kid}'")
            findings.append(
                Finding(
                    rule_id="JWT-002",
                    severity="CRITICAL",
                    category="Key Confusion / SSRF",
                    message="Dangerous JWT header key-lookup parameter: " + " and ".join(parts) + ".",
                    remediation="Ignore untrusted jku/x5u/jwk headers and strictly allowlist alphanumeric kid values against local JWKS.",
                )
            )

        # JWT-003: Weak symmetric alg without kid or missing typ
        typ = str(header.get("typ") or "").strip()
        if (alg.upper().startswith("HS") and not kid) or not typ:
            findings.append(
                Finding(
                    rule_id="JWT-003",
                    severity="HIGH",
                    category="Algorithm & Typing",
                    message=f"Weak algorithm/typing configuration (alg='{alg}', typ='{typ or 'missing'}', kid={'set' if kid else 'missing'}).",
                    remediation="Prefer asymmetric ES256/RS256 with key rotation (kid) and set explicit typ (e.g., 'at+jwt').",
                )
            )

        # JWT-004: Missing exp or excessive TTL (> 24h)
        exp = payload.get("exp")
        iat = payload.get("iat")
        if not isinstance(exp, (int, float)):
            findings.append(
                Finding(
                    rule_id="JWT-004",
                    severity="CRITICAL",
                    category="Token Lifetime",
                    message="JWT is missing a numeric 'exp' (expiration) claim, creating an immortal token.",
                    remediation="Always set a short-lived 'exp' claim (e.g., 5–60 minutes for access tokens).",
                )
            )
        elif isinstance(iat, (int, float)) and (exp - iat) > 86400:
            hours = round((exp - iat) / 3600, 1)
            findings.append(
                Finding(
                    rule_id="JWT-004",
                    severity="CRITICAL",
                    category="Token Lifetime",
                    message=f"Excessive JWT access-token TTL ({hours} hours; exceeds 24h maximum baseline).",
                    remediation="Reduce access-token lifetime to <= 1 hour and use rotating refresh tokens.",
                )
            )

        # JWT-005: Missing iss or aud
        missing_claims = []
        if not payload.get("iss"):
            missing_claims.append("iss")
        if not payload.get("aud"):
            missing_claims.append("aud")
        if missing_claims:
            findings.append(
                Finding(
                    rule_id="JWT-005",
                    severity="HIGH",
                    category="Claim Validation",
                    message=f"Missing mandatory RFC 8725 context claim(s): {', '.join(missing_claims)}.",
                    remediation="Include and strictly validate both 'iss' (issuer) and 'aud' (audience) on every API.",
                )
            )

        # JWT-006: Sensitive PII/secrets in unencrypted JWT payload
        leaked_keys = [k for k in payload.keys() if SENSITIVE_CLAIM_RE.search(str(k))]
        if leaked_keys:
            findings.append(
                Finding(
                    rule_id="JWT-006",
                    severity="CRITICAL",
                    category="Payload Confidentiality",
                    message=f"Sensitive claim(s) stored in base64url-encoded (unencrypted) JWT payload: {', '.join(leaked_keys[:5])}.",
                    remediation="Never place secrets or sensitive PII in JWS payloads; use opaque references or JWE encryption.",
                )
            )

    if isinstance(oidc_discovery, dict) and oidc_discovery:
        # JWT-007: OAuth 2.1 deprecated grants & mandatory PKCE S256
        resp_types = [str(r).lower() for r in (oidc_discovery.get("response_types_supported") or [])]
        grant_types = [str(g).lower() for g in (oidc_discovery.get("grant_types_supported") or [])]
        pkce_methods = [str(m) for m in (oidc_discovery.get("code_challenge_methods_supported") or [])]

        oauth21_issues = []
        if any("token" in rt.split() for rt in resp_types):
            oauth21_issues.append("deprecated Implicit Grant (response_type=token)")
        if "password" in grant_types:
            oauth21_issues.append("deprecated Password Grant (grant_type=password)")
        if "S256" not in pkce_methods:
            oauth21_issues.append("missing mandatory PKCE 'S256'")
        if oauth21_issues:
            findings.append(
                Finding(
                    rule_id="JWT-007",
                    severity="HIGH",
                    category="OAuth 2.1 Compliance",
                    message="OAuth 2.1 policy violation: " + "; ".join(oauth21_issues) + ".",
                    remediation="Disable Implicit/Password grants and enforce Authorization Code + PKCE (S256).",
                )
            )

        # JWT-008: Non-HTTPS OIDC endpoints
        insecure_eps = []
        for ep_key in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
            val = str(oidc_discovery.get(ep_key) or "").strip()
            if val and not val.lower().startswith("https://"):
                insecure_eps.append(f"{ep_key}={val}")
        if insecure_eps:
            findings.append(
                Finding(
                    rule_id="JWT-008",
                    severity="HIGH",
                    category="Transport Security",
                    message=f"Non-HTTPS OAuth 2.1 / OIDC endpoint(s): {', '.join(insecure_eps[:4])}.",
                    remediation="Serve issuer, authorization, token, and JWKS endpoints exclusively over HTTPS.",
                )
            )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "VULNERABLE"

    return {
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "header": decoded_header,
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="JWT & OAuth 2.1 Guard — RFC 8725 JWT & OAuth 2.1 / OIDC Discovery Auditor"
    )
    parser.add_argument("input_file", help="Path to JSON bundle ({jwt, oidcDiscovery}) or raw compact JWT file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.input_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    raw = path.read_text(encoding="utf-8-sig").strip()
    if raw.startswith("{"):
        doc = json.loads(raw)
        report = audit_jwt_and_oidc(doc.get("jwt"), doc.get("oidcDiscovery"))
    else:
        report = audit_jwt_and_oidc(jwt_token=raw)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"JWT & OAuth 2.1 Guard — {path.name}")
        print(f"Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: All RFC 8725 JWT & OAuth 2.1 security checks satisfied.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
