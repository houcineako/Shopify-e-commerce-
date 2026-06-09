#!/usr/bin/env python3
"""
Shopify Access & MFA Auditor
Author: Houcine Akozdem
Description: Reviews Shopify staff accounts for excessive privileges,
             missing MFA, shared accounts, and inactive users.
             Applies the Least Privilege principle.
Usage: python3 access_auditor.py --input users.json
       python3 access_auditor.py --demo
"""

import json
import argparse
import datetime
import csv
import os


# ─────────────────────────────────────────────
#  SHOPIFY PERMISSION DEFINITIONS
# ─────────────────────────────────────────────

# Risk level for each Shopify staff permission
PERMISSION_RISK = {
    "full":                  ("CRITICAL", "Full admin access — highest privilege"),
    "orders":                ("HIGH",     "Can view/edit all customer orders"),
    "draft_orders":          ("HIGH",     "Can create orders on behalf of customers"),
    "products":              ("MEDIUM",   "Can modify product catalog and pricing"),
    "customers":             ("HIGH",     "Access to customer PII — GDPR sensitive"),
    "reports":               ("MEDIUM",   "Access to financial and sales reports"),
    "marketing":             ("LOW",      "Can manage marketing campaigns"),
    "discounts":             ("HIGH",     "Can create discount codes — revenue risk"),
    "themes":                ("CRITICAL", "Can modify storefront code — injection risk"),
    "blog_posts":            ("LOW",      "Can manage blog content"),
    "pages":                 ("LOW",      "Can manage store pages"),
    "navigation":            ("LOW",      "Can modify site navigation"),
    "preferences":           ("HIGH",     "Can modify store settings"),
    "edit_orders":           ("HIGH",     "Can edit existing orders post-purchase"),
    "third_party_fulfillment_services": ("MEDIUM", "Access to fulfillment integrations"),
    "gift_cards":            ("HIGH",     "Can issue/modify gift cards — financial risk"),
    "pay_with_shopify":      ("CRITICAL", "Access to Shopify Pay — payment data"),
    "staff":                 ("CRITICAL", "Can manage other staff accounts"),
    "apps":                  ("CRITICAL", "Can install/remove applications"),
    "billing":               ("CRITICAL", "Access to billing and subscription data"),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

GDPR_PERMISSIONS = {"customers", "orders", "draft_orders", "reports"}


# ─────────────────────────────────────────────
#  DEMO DATA
# ─────────────────────────────────────────────

DEMO_USERS = [
    {
        "name": "Sarah Martin",
        "email": "sarah@lumieresdespalmiers.fr",
        "role": "Owner",
        "permissions": ["full"],
        "mfa_enabled": True,
        "last_login": "2026-04-28",
        "active": True,
    },
    {
        "name": "Thomas Dupont",
        "email": "thomas@lumieresdespalmiers.fr",
        "role": "Admin",
        "permissions": ["full"],
        "mfa_enabled": False,
        "last_login": "2026-04-15",
        "active": True,
    },
    {
        "name": "Marie Lefebvre",
        "email": "contact@agence-marketing.fr",
        "role": "Staff",
        "permissions": ["products", "marketing", "themes", "reports", "discounts"],
        "mfa_enabled": False,
        "last_login": "2026-02-10",
        "active": True,
    },
    {
        "name": "Julie Bernard",
        "email": "julie@lumieresdespalmiers.fr",
        "role": "Staff",
        "permissions": ["orders", "customers", "draft_orders"],
        "mfa_enabled": True,
        "last_login": "2026-04-27",
        "active": True,
    },
    {
        "name": "ancien_prestataire",
        "email": "prestataire2024@gmail.com",
        "role": "Staff",
        "permissions": ["products", "themes", "apps", "staff"],
        "mfa_enabled": False,
        "last_login": "2024-12-05",
        "active": True,
    },
    {
        "name": "Comptable Externe",
        "email": "compta@cabinet-xyz.fr",
        "role": "Staff",
        "permissions": ["reports", "billing", "orders", "customers"],
        "mfa_enabled": False,
        "last_login": "2026-03-31",
        "active": True,
    },
]


# ─────────────────────────────────────────────
#  ANALYSIS
# ─────────────────────────────────────────────

def analyze_users(users: list) -> list:
    """Analyze each user account and flag risks."""
    results = []

    for user in users:
        perms = user.get("permissions", [])
        risks = []
        max_severity = "LOW"
        gdpr_perms = []

        # Analyze permissions
        perm_details = []
        for perm in perms:
            if perm in PERMISSION_RISK:
                sev, reason = PERMISSION_RISK[perm]
                perm_details.append({"permission": perm, "severity": sev, "reason": reason})
                if SEVERITY_ORDER[sev] < SEVERITY_ORDER[max_severity]:
                    max_severity = sev
                if perm in GDPR_PERMISSIONS:
                    gdpr_perms.append(perm)
            else:
                perm_details.append({"permission": perm, "severity": "UNKNOWN", "reason": "Review manually"})

        # Check MFA
        if not user.get("mfa_enabled") and max_severity in ("CRITICAL", "HIGH"):
            risks.append({
                "type": "Missing MFA",
                "severity": "CRITICAL" if max_severity == "CRITICAL" else "HIGH",
                "detail": "Account has elevated privileges but no MFA enabled",
            })

        # Check inactivity
        last_login_str = user.get("last_login", "")
        days_inactive = None
        if last_login_str:
            try:
                last_login = datetime.datetime.strptime(last_login_str, "%Y-%m-%d")
                days_inactive = (datetime.datetime.now() - last_login).days
                if days_inactive > 90:
                    risks.append({
                        "type": "Inactive account",
                        "severity": "HIGH",
                        "detail": f"No login in {days_inactive} days — account should be reviewed or removed",
                    })
            except ValueError:
                pass

        # Check external email
        internal_domain = _guess_internal_domain(users)
        email = user.get("email", "")
        if internal_domain and not email.endswith(f"@{internal_domain}"):
            risks.append({
                "type": "External account",
                "severity": "MEDIUM",
                "detail": f"Email {email} is not on the company domain (@{internal_domain})",
            })

        # Check overprivileged external
        if "full" in perms and not email.endswith(f"@{internal_domain}") if internal_domain else False:
            risks.append({
                "type": "Overprivileged external",
                "severity": "CRITICAL",
                "detail": "External user has full admin access",
            })

        result = {
            "name": user.get("name", "Unknown"),
            "email": email,
            "role": user.get("role", "N/A"),
            "active": user.get("active", True),
            "mfa_enabled": user.get("mfa_enabled", False),
            "last_login": last_login_str,
            "days_inactive": days_inactive,
            "permissions": perms,
            "permission_count": len(perms),
            "overall_risk": max_severity,
            "gdpr_exposure": len(gdpr_perms) > 0,
            "gdpr_permissions": gdpr_perms,
            "perm_details": sorted(perm_details, key=lambda x: SEVERITY_ORDER.get(x["severity"], 4)),
            "risks": sorted(risks, key=lambda x: SEVERITY_ORDER.get(x["severity"], 4)),
            "recommendation": _get_recommendation(user, max_severity, risks, days_inactive),
        }
        results.append(result)

    results.sort(key=lambda x: SEVERITY_ORDER.get(x["overall_risk"], 4))
    return results


def _guess_internal_domain(users: list) -> str:
    """Try to identify the company's internal email domain."""
    from collections import Counter
    domains = []
    for u in users:
        email = u.get("email", "")
        if "@" in email:
            domain = email.split("@")[1]
            if not any(g in domain for g in ["gmail", "yahoo", "hotmail", "outlook"]):
                domains.append(domain)
    if domains:
        return Counter(domains).most_common(1)[0][0]
    return ""


def _get_recommendation(user: dict, severity: str, risks: list, days_inactive) -> str:
    """Generate a prioritized recommendation."""
    risk_types = [r["type"] for r in risks]

    if days_inactive and days_inactive > 180:
        return "REMOVE ACCOUNT — Inactive for 6+ months. Revoke access immediately."
    if days_inactive and days_inactive > 90:
        return "REVIEW & DISABLE — Inactive 90+ days. Confirm if still needed."
    if "full" in user.get("permissions", []) and not user.get("mfa_enabled"):
        return "URGENT — Admin without MFA. Enable MFA immediately or reduce privileges."
    if "Missing MFA" in risk_types and severity == "CRITICAL":
        return "Enable MFA immediately — critical permissions without 2FA is unacceptable."
    if "Missing MFA" in risk_types:
        return "Enable MFA — account has sensitive access without 2-factor authentication."
    if "External account" in risk_types and severity in ("CRITICAL", "HIGH"):
        return "REVIEW — External user with high privileges. Apply least privilege principle."
    if severity == "CRITICAL":
        return "Review permissions — apply least privilege. Remove unnecessary admin rights."
    if severity == "HIGH":
        return "Verify that all permissions are still needed for this user's current role."
    return "Low risk. Monitor periodically and ensure MFA is enabled."


# ─────────────────────────────────────────────
#  REPORTING
# ─────────────────────────────────────────────

def print_report(results: list) -> None:
    """Print formatted report to terminal."""
    print("=" * 65)
    print("     SHOPIFY ACCESS & MFA AUDIT REPORT")
    print(f"     {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)

    total = len(results)
    no_mfa = sum(1 for r in results if not r["mfa_enabled"])
    critical = sum(1 for r in results if r["overall_risk"] == "CRITICAL")
    inactive = sum(1 for r in results if r.get("days_inactive") and r["days_inactive"] > 90)
    gdpr = sum(1 for r in results if r["gdpr_exposure"])

    print(f"\n  Accounts reviewed : {total}")
    print(f"  No MFA            : {no_mfa}  ← priority to fix")
    print(f"  Critical risk     : {critical}")
    print(f"  Inactive (90d+)   : {inactive}")
    print(f"  GDPR exposure     : {gdpr}")

    for user in results:
        risk_label = {
            "CRITICAL": "🔴 CRITICAL",
            "HIGH":     "🟠 HIGH",
            "MEDIUM":   "🟡 MEDIUM",
            "LOW":      "🟢 LOW",
        }.get(user["overall_risk"], "⚪ UNKNOWN")

        mfa_status = "✓ MFA" if user["mfa_enabled"] else "✗ NO MFA"
        inactive_note = f"  ⚠ {user['days_inactive']}d inactive" if user.get("days_inactive") and user["days_inactive"] > 90 else ""

        print(f"\n{'─' * 55}")
        print(f"  {user['name']}  <{user['email']}>")
        print(f"  {risk_label}  |  {mfa_status}  |  Role: {user['role']}{inactive_note}")
        print(f"  Last login: {user['last_login']}  |  {user['permission_count']} permissions")

        # Show critical/high permissions
        top_perms = [p for p in user["perm_details"] if p["severity"] in ("CRITICAL", "HIGH")]
        if top_perms:
            print(f"\n  High-risk permissions:")
            for p in top_perms[:3]:
                print(f"    [{p['severity']}] {p['permission']} — {p['reason']}")

        if user["gdpr_exposure"]:
            print(f"\n  GDPR-sensitive: {', '.join(user['gdpr_permissions'])}")

        if user["risks"]:
            print(f"\n  Risks flagged:")
            for r in user["risks"]:
                print(f"    ⚠ [{r['severity']}] {r['type']}: {r['detail']}")

        print(f"\n  ➤ {user['recommendation']}")

    print(f"\n{'=' * 65}\n")


def export_csv(results: list, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"access_audit_{timestamp}.csv")

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Name", "Email", "Role", "MFA Enabled", "Last Login", "Days Inactive",
            "Permissions", "Overall Risk", "GDPR Exposure", "Recommendation"
        ])
        for r in results:
            writer.writerow([
                r["name"], r["email"], r["role"], r["mfa_enabled"],
                r["last_login"], r.get("days_inactive", ""),
                ", ".join(r["permissions"]), r["overall_risk"],
                r["gdpr_exposure"], r["recommendation"]
            ])

    print(f"[+] CSV saved → {filepath}")
    return filepath


def export_json(results: list, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"access_audit_{timestamp}.json")

    report = {
        "audit_date": datetime.datetime.now().isoformat(),
        "summary": {
            "total_accounts": len(results),
            "no_mfa": sum(1 for r in results if not r["mfa_enabled"]),
            "critical_risk": sum(1 for r in results if r["overall_risk"] == "CRITICAL"),
            "inactive_90d": sum(1 for r in results if r.get("days_inactive") and r["days_inactive"] > 90),
            "gdpr_exposure": sum(1 for r in results if r["gdpr_exposure"]),
        },
        "accounts": results,
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"[+] JSON saved → {filepath}")
    return filepath


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="Shopify Access & MFA Auditor — Houcine Akozdem",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 access_auditor.py --demo
  python3 access_auditor.py --input users.json
  python3 access_auditor.py --input users.json --output reports/

users.json format:
  [
    {
      "name": "Sarah Martin",
      "email": "sarah@mystore.com",
      "role": "Admin",
      "permissions": ["full"],
      "mfa_enabled": true,
      "last_login": "2026-04-01",
      "active": true
    }
  ]
        """,
    )
    parser.add_argument("--input", help="Path to users JSON file")
    parser.add_argument("--demo", action="store_true", help="Run with demo data")
    parser.add_argument("--output", default="reports", help="Output directory")
    parser.add_argument("--format", choices=["csv", "json", "both"], default="both")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.demo:
        print("[*] Running with demo data (Lumière des Palmiers scenario)...")
        users = DEMO_USERS
    elif args.input:
        if not os.path.exists(args.input):
            print(f"[!] File not found: {args.input}")
            return
        with open(args.input, encoding="utf-8") as f:
            users = json.load(f)
    else:
        print("[!] Provide --input <file.json> or use --demo")
        return

    results = analyze_users(users)
    print_report(results)

    if args.format in ("csv", "both"):
        export_csv(results, args.output)
    if args.format in ("json", "both"):
        export_json(results, args.output)

    print("[✓] Audit complete.\n")


if __name__ == "__main__":
    main()
