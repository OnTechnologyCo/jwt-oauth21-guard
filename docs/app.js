(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };
  const SENSITIVE_CLAIM_RE = /(password|passwd|secret|ssn|credit_?card|card_?number|cvv|api_?key|private_?key)/i;

  const SAMPLE_VULNERABLE = {
    jwt: "eyJhbGciOiJub25lIiwiamt1IjoiaHR0cDovL2V2aWwuZXhhbXBsZS9qd2tzLmpzb24iLCJraWQiOiIuLi8uLi9ldGMvcGFzc3dkIn0.eyJzdWIiOiJ1c3JfMTAxIiwiaWF0IjoxNzk2NzAwMDAwLCJleHAiOjE3OTkzMDAwMDAsInBhc3N3b3JkIjoic3VwZXJzZWNyZXQiLCJzc24iOiIxMjMtNDUtNjc4OSJ9.",
    oidcDiscovery: {
      issuer: "http://auth.legacy.example",
      authorization_endpoint: "http://auth.legacy.example/authorize",
      token_endpoint: "https://auth.legacy.example/token",
      jwks_uri: "http://auth.legacy.example/jwks.json",
      response_types_supported: ["code", "token"],
      grant_types_supported: ["authorization_code", "password"],
      code_challenge_methods_supported: ["plain"]
    }
  };

  const SAMPLE_HARDENED = {
    jwt: "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6ImtleS0yMDI2LTEyIn0.eyJpc3MiOiJodHRwczovL2F1dGguYWNtZS5leGFtcGxlIiwiYXVkIjoiaHR0cHM6Ly9hcGkuYWNtZS5leGFtcGxlIiwic3ViIjoidXNyXzEwMSIsImlhdCI6MTc5NjczMDAwMCwiZXhwIjoxNzk2NzMzNjAwLCJqdGkiOiJ0b2tfOTk5In0.MEUCIQExampleValidSignatureSegmentPlaceholder",
    oidcDiscovery: {
      issuer: "https://auth.acme.example",
      authorization_endpoint: "https://auth.acme.example/oauth2/authorize",
      token_endpoint: "https://auth.acme.example/oauth2/token",
      jwks_uri: "https://auth.acme.example/.well-known/jwks.json",
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"]
    }
  };

  function b64UrlDecodeJson(seg) {
    const norm = seg.replace(/-/g, "+").replace(/_/g, "/");
    const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const decoded = atob(padded);
    return JSON.parse(decoded);
  }

  function decodeJwt(token) {
    const parts = String(token || "").trim().split(".");
    if (parts.length !== 3) {
      throw new Error("JWT must have 3 dot-separated segments (header.payload.signature)");
    }
    return {
      header: b64UrlDecodeJson(parts[0]),
      payload: b64UrlDecodeJson(parts[1]),
      signature: parts[2]
    };
  }

  function auditBundle(jwtToken, oidc) {
    const findings = [];
    let algLabel = "—";

    if (jwtToken) {
      const dec = decodeJwt(jwtToken);
      const header = dec.header || {};
      const payload = dec.payload || {};
      const sig = dec.signature || "";

      const alg = String(header.alg || "").trim();
      algLabel = alg || "MISSING";

      if (!alg || alg.toLowerCase() === "none" || !sig.trim()) {
        findings.push({
          rule_id: "JWT-001",
          severity: "CRITICAL",
          category: "RFC 8725 Signature",
          message: "Unsigned JWT detected (alg='" + (alg || "missing") + "', signature=" + (sig.trim() ? "present" : "empty") + ").",
          remediation: "Reject alg='none' and empty signatures; sign tokens with ES256, EdDSA, or RS256/PS256."
        });
      }

      const badHdrs = ["jku", "x5u", "jwk", "x5c"].filter(function (k) {
        return Object.prototype.hasOwnProperty.call(header, k);
      });
      const kid = String(header.kid || "");
      const unsafeKid = Boolean(kid && /(\.\.|\/|\\|'|"|;|--)/.test(kid));
      if (badHdrs.length > 0 || unsafeKid) {
        const parts = [];
        if (badHdrs.length > 0) parts.push("embedded/remote key header(s): " + badHdrs.join(", "));
        if (unsafeKid) parts.push("unsafe kid value '" + kid + "'");
        findings.push({
          rule_id: "JWT-002",
          severity: "CRITICAL",
          category: "Key Confusion / SSRF",
          message: "Dangerous JWT header key-lookup parameter: " + parts.join(" and ") + ".",
          remediation: "Ignore untrusted jku/x5u/jwk headers and allowlist alphanumeric kid values against local JWKS."
        });
      }

      const typ = String(header.typ || "").trim();
      if ((alg.toUpperCase().startsWith("HS") && !kid) || !typ) {
        findings.push({
          rule_id: "JWT-003",
          severity: "HIGH",
          category: "Algorithm & Typing",
          message: "Weak algorithm/typing configuration (alg='" + alg + "', typ='" + (typ || "missing") + "', kid=" + (kid ? "set" : "missing") + ").",
          remediation: "Prefer asymmetric ES256/RS256 with key rotation (kid) and set explicit typ (e.g., 'at+jwt')."
        });
      }

      if (typeof payload.exp !== "number") {
        findings.push({
          rule_id: "JWT-004",
          severity: "CRITICAL",
          category: "Token Lifetime",
          message: "JWT is missing a numeric 'exp' (expiration) claim, creating an immortal token.",
          remediation: "Always set a short-lived 'exp' claim (5-60 minutes for access tokens)."
        });
      } else if (typeof payload.iat === "number" && (payload.exp - payload.iat) > 86400) {
        const hours = Math.round(((payload.exp - payload.iat) / 3600) * 10) / 10;
        findings.push({
          rule_id: "JWT-004",
          severity: "CRITICAL",
          category: "Token Lifetime",
          message: "Excessive JWT access-token TTL (" + hours + " hours; exceeds 24h maximum baseline).",
          remediation: "Reduce access-token lifetime to <= 1 hour and use rotating refresh tokens."
        });
      }

      const missingClaims = [];
      if (!payload.iss) missingClaims.push("iss");
      if (!payload.aud) missingClaims.push("aud");
      if (missingClaims.length > 0) {
        findings.push({
          rule_id: "JWT-005",
          severity: "HIGH",
          category: "Claim Validation",
          message: "Missing mandatory RFC 8725 context claim(s): " + missingClaims.join(", ") + ".",
          remediation: "Include and strictly validate both 'iss' (issuer) and 'aud' (audience)."
        });
      }

      const leakedKeys = Object.keys(payload).filter(function (k) {
        return SENSITIVE_CLAIM_RE.test(k);
      });
      if (leakedKeys.length > 0) {
        findings.push({
          rule_id: "JWT-006",
          severity: "CRITICAL",
          category: "Payload Confidentiality",
          message: "Sensitive claim(s) stored in unencrypted JWT payload: " + leakedKeys.slice(0, 5).join(", ") + ".",
          remediation: "Never place secrets or sensitive PII in JWS payloads; use opaque references or JWE."
        });
      }
    }

    if (oidc && typeof oidc === "object") {
      const respTypes = Array.isArray(oidc.response_types_supported)
        ? oidc.response_types_supported.map(function (r) { return String(r).toLowerCase(); })
        : [];
      const grantTypes = Array.isArray(oidc.grant_types_supported)
        ? oidc.grant_types_supported.map(function (g) { return String(g).toLowerCase(); })
        : [];
      const pkce = Array.isArray(oidc.code_challenge_methods_supported)
        ? oidc.code_challenge_methods_supported.map(String)
        : [];

      const issues = [];
      if (respTypes.some(function (rt) { return rt.split(/\s+/).includes("token"); })) {
        issues.push("deprecated Implicit Grant (response_type=token)");
      }
      if (grantTypes.includes("password")) {
        issues.push("deprecated Password Grant (grant_type=password)");
      }
      if (!pkce.includes("S256")) {
        issues.push("missing mandatory PKCE 'S256'");
      }
      if (issues.length > 0) {
        findings.push({
          rule_id: "JWT-007",
          severity: "HIGH",
          category: "OAuth 2.1 Compliance",
          message: "OAuth 2.1 policy violation: " + issues.join("; ") + ".",
          remediation: "Disable Implicit/Password grants and enforce Authorization Code + PKCE (S256)."
        });
      }

      const insecureEps = [];
      ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"].forEach(function (k) {
        const v = String(oidc[k] || "").trim();
        if (v && !v.toLowerCase().startsWith("https://")) {
          insecureEps.push(k + "=" + v);
        }
      });
      if (insecureEps.length > 0) {
        findings.push({
          rule_id: "JWT-008",
          severity: "HIGH",
          category: "Transport Security",
          message: "Non-HTTPS OAuth 2.1 / OIDC endpoint(s): " + insecureEps.slice(0, 4).join(", ") + ".",
          remediation: "Serve issuer, authorization, token, and JWKS endpoints exclusively over HTTPS."
        });
      }
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "HARDENED" : score >= 50 ? "NEEDS_HARDENING" : "VULNERABLE";

    return { alg: algLabel, score: score, grade: grade, findings: findings };
  }

  function renderAudit(rawText) {
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    let report;
    try {
      const trimmed = String(rawText || "").trim();
      if (trimmed.startsWith("{")) {
        const doc = JSON.parse(trimmed);
        report = auditBundle(doc.jwt, doc.oidcDiscovery);
      } else {
        report = auditBundle(trimmed, null);
      }
    } catch (err) {
      meta.textContent = "Algorithm: ERROR";
      banner.className = "score-banner fail";
      banner.textContent = "Parse Error: " + err.message;
      return;
    }

    meta.textContent = "Algorithm: " + report.alg;
    banner.className = "score-banner " + (report.grade === "HARDENED" ? "pass" : report.grade === "NEEDS_HARDENING" ? "warn" : "fail");
    banner.textContent = "JWT & OAuth 2.1 Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 IETF RFC 8725 JWT & OAuth 2.1 security checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const input = document.getElementById("authInput");
    document.getElementById("auditBtn").addEventListener("click", function () {
      renderAudit(input.value);
    });
    document.getElementById("loadVulnerableBtn").addEventListener("click", function () {
      input.value = JSON.stringify(SAMPLE_VULNERABLE, null, 2);
      renderAudit(input.value);
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      input.value = JSON.stringify(SAMPLE_HARDENED, null, 2);
      renderAudit(input.value);
    });
    document.getElementById("fileInput").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        input.value = String(reader.result || "");
        renderAudit(input.value);
      };
      reader.readAsText(file);
    });

    input.value = JSON.stringify(SAMPLE_VULNERABLE, null, 2);
    renderAudit(input.value);
  });
})();
