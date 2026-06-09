# Shopify Security Audit — Lumière des Palmiers

A practical security audit toolkit for Shopify e-commerce platforms.  
Built during a real-world security posture review for an e-commerce client.

The audit covered four areas: **access management**, **MFA enforcement**, **third-party app permissions**, and **GDPR compliance**.

---

## Context

This project was carried out as a freelance IT/Cybersecurity consulting engagement.  
The client was a Shopify-based e-commerce store. The objective was to identify the most visible security risks on the platform without requiring admin API access — working instead from manual exports and platform-level reviews.

**Scope of the audit:**
- Staff account review (privileges, MFA, inactive accounts)
- Third-party app permission analysis (OAuth scopes)
- GDPR risk identification (apps processing customer PII)
- Security recommendations and governance plan

---

## Tools

### 1. `shopify_app_auditor.py` — App Permission Analyzer

Analyzes Shopify app OAuth scopes and flags excessive or risky permissions.

**What it detects:**
- Apps with critical scopes (`write_themes`, `write_script_tags`, `write_checkouts`...)
- Apps with GDPR-sensitive access (`read_customers`, `read_orders`...)
- Inactive apps that still hold permissions
- Apps with more permissions than their function requires
- Severity scoring: CRITICAL / HIGH / MEDIUM / LOW

**Usage:**
```bash
# Run with built-in demo data
python3 shopify_app_auditor.py --demo

# Run with your own app inventory
python3 shopify_app_auditor.py --input apps.json

# Save reports
python3 shopify_app_auditor.py --input apps.json --output reports/
```

**Input format (`apps.json`):**
```json
[
  {
    "name": "Klaviyo Email Marketing",
    "category": "Marketing",
    "active": true,
    "last_used": "2026-01-10",
    "scopes": ["read_customers", "read_orders", "write_pixels"]
  }
]
```

**Example output:**
```
══════════════════════════════════════════════════════════════
      SHOPIFY APP PERMISSION AUDIT REPORT
      2026-05-15 10:22:44
══════════════════════════════════════════════════════════════

  Apps analyzed    : 6
  Critical risk    : 3
  High risk        : 2
  GDPR exposure    : 5
  Inactive apps    : 2

─────────────────────────────────────────────────────
  Unknown Analytics Tool
  🔴 CRITICAL  |  INACTIVE  |  Last used: 2024-06-15  |  ⚠ GDPR
  Category: Analytics  |  7 scopes

  Top risks:
    [CRITICAL] write_script_tags → Can inject JavaScript — XSS risk
    [CRITICAL] write_webhooks → Can register webhooks to exfiltrate data
    [HIGH] read_customers → Access to full customer PII

  ➤ REMOVE — Inactive for 694 days. Uninstall to revoke all permissions.
```

---

### 2. `access_auditor.py` — Staff Access & MFA Reviewer

Reviews Shopify staff accounts for missing MFA, excessive privileges, inactive users, and external accounts with high access.

**What it detects:**
- Admin accounts without MFA enabled
- Accounts inactive for 90+ days
- External email addresses with high-level permissions
- Over-privileged accounts (Least Privilege violations)
- GDPR-sensitive permission assignments

**Usage:**
```bash
# Run with built-in demo data
python3 access_auditor.py --demo

# Run with your own user list
python3 access_auditor.py --input users.json

# Save reports
python3 access_auditor.py --input users.json --output reports/
```

**Input format (`users.json`):**
```json
[
  {
    "name": "Thomas Dupont",
    "email": "thomas@mystore.com",
    "role": "Admin",
    "permissions": ["full"],
    "mfa_enabled": false,
    "last_login": "2026-04-15",
    "active": true
  }
]
```

**Example output:**
```
  Thomas Dupont  <thomas@mystore.com>
  🔴 CRITICAL  |  ✗ NO MFA  |  Role: Admin
  Last login: 2026-04-15  |  1 permissions

  High-risk permissions:
    [CRITICAL] full — Full admin access — highest privilege

  Risks flagged:
    ⚠ [CRITICAL] Missing MFA: Account has elevated privileges but no MFA enabled

  ➤ URGENT — Admin without MFA. Enable MFA immediately or reduce privileges.
```

---

### 3. `SECURITY_CHECKLIST.md` — Audit Checklist

A structured checklist covering all areas of a Shopify security review:
- Access management and Least Privilege
- MFA enforcement by role
- Third-party app audit
- GDPR and data privacy
- Integrations and tracking pixels
- Governance and periodic review process
- Quick wins (30-minute actions)

---

## Project Structure

```
shopify-security-audit/
├── shopify_app_auditor.py    # OAuth scope analyzer for installed apps
├── access_auditor.py         # Staff account and MFA reviewer
├── SECURITY_CHECKLIST.md     # Full audit checklist
├── requirements.txt          # No external dependencies needed
└── reports/                  # Auto-generated CSV/JSON reports
```

---

## Key Security Concepts Applied

**Least Privilege Principle**  
Every user and application should only have the minimum permissions required to perform their function. Applied during both the staff account review and the app permission analysis.

**Defense in Depth**  
MFA adds a second layer of protection even if a password is compromised. Removing inactive apps and accounts reduces the attack surface.

**GDPR Compliance**  
Any app or user with access to customer personal data (name, email, address, purchase history) was flagged for review. Data minimization and processing agreements were part of the recommendations.

**OAuth Scope Risk**  
Shopify apps request permissions via OAuth scopes. Some scopes — like `write_script_tags`, `write_themes`, or `write_webhooks` — can be abused for code injection or data exfiltration if the app is compromised.

---

## Skills Demonstrated

- Security posture review for SaaS platforms (Shopify)
- Access management and Least Privilege application
- OAuth permission risk analysis
- GDPR risk identification
- Security recommendations and reporting
- Python scripting for audit automation (CSV/JSON export)

---

## Legal Notice

> These tools are designed for use on stores you own or have explicit written authorization to audit.  
> Do not use these tools on stores without permission.

---

## Author

**Houcine Akozdem** — Network & Cybersecurity Engineer  
[LinkedIn](https://www.linkedin.com/in/el-houcine-akozdem-677452214) | [GitHub](https://github.com/yourusername)
