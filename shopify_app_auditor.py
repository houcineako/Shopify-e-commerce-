#!/usr/bin/env python3
"""
Shopify App Permission Auditor
Author: Houcine Akozdem
Description: Analyzes Shopify app OAuth scopes and flags excessive permissions.
             Helps identify apps with access to sensitive data (customers, orders, financials).
Usage: python3 shopify_app_auditor.py --input apps.json
       python3 shopify_app_auditor.py --demo
"""

import json
import argparse
import datetime
import csv
import os


# ─────────────────────────────────────────────
#  RISK CLASSIFICATION
# ─────────────────────────────────────────────

# Shopify OAuth scopes classified by sensitivity
SCOPE_RISK = {
    # CRITICAL — financial or full access
    "write_orders":          ("CRITICAL", "Can create/modify/delete orders"),
    "read_orders":           ("HIGH",     "Access to all customer orders and purchase history"),
    "write_customers":       ("CRITICAL", "Can create/modify/delete customer records (GDPR risk)"),
    "read_customers":        ("HIGH",     "Access to full customer PII (name, email, address, phone)"),
    "write_products":        ("MEDIUM",   "Can modify product catalog and pricing"),
    "read_products":         ("LOW",      "Read-only access to products"),
    "write_inventory":       ("MEDIUM",   "Can modify stock levels"),
    "read_inventory":        ("LOW",      "Read-only access to inventory"),
    "write_draft_orders":    ("HIGH",     "Can create orders on behalf of customers"),
    "read_draft_orders":     ("MEDIUM",   "Access to pending/draft orders"),
    "write_checkouts":       ("CRITICAL", "Can modify checkout flow — payment risk"),
    "read_checkouts":        ("HIGH",     "Access to checkout data including payment intent"),
    "write_price_rules":     ("HIGH",     "Can create unlimited discount codes"),
    "read_price_rules":      ("LOW",      "Read-only access to discount rules"),
    "write_marketing_events": ("MEDIUM",  "Can push marketing data"),
    "read_analytics":        ("MEDIUM",   "Access to store analytics and revenue data"),
    "write_script_tags":     ("CRITICAL", "Can inject JavaScript into storefront — XSS risk"),
    "read_script_tags":      ("MEDIUM",   "Can read injected scripts"),
    "write_themes":          ("CRITICAL", "Full storefront code access — code injection risk"),
    "read_themes":           ("MEDIUM",   "Can read theme source code"),
    "write_files":           ("HIGH",     "Can upload/modify store files"),
    "read_files":            ("MEDIUM",   "Can read store files"),
    "read_reports":          ("MEDIUM",   "Access to financial and sales reports"),
    "write_pixels":          ("HIGH",     "Can add tracking pixels — data exfiltration risk"),
    "read_pixels":           ("MEDIUM",   "Can read tracking pixel configurations"),
    "write_payment_gateways": ("CRITICAL","Can modify payment processing — severe financial risk"),
    "read_payment_gateways": ("HIGH",     "Access to payment gateway configurations"),
    "write_fulfillments":    ("HIGH",     "Can modify order fulfillment"),
    "read_fulfillments":     ("MEDIUM",   "Access to fulfillment data"),
    "write_shipping":        ("MEDIUM",   "Can modify shipping rates"),
    "read_shipping":         ("LOW",      "Read-only shipping access"),
    "write_metafields":      ("MEDIUM",   "Can modify store metadata"),
    "read_metafields":       ("LOW",      "Read-only metadata access"),
    "write_webhooks":        ("HIGH",     "Can register webhooks to exfiltrate data"),
    "read_webhooks":         ("MEDIUM",   "Can read webhook configurations"),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}

GDPR_SCOPES = {
    "read_customers", "write_customers",
    "read_orders", "write_orders",
    "read_checkouts", "write_checkouts",
    "read_draft_orders",
}


# ─────────────────────────────────────────────
#  DEMO DATA
# ─────────────────────────────────────────────

DEMO_APPS = [
    {
        "name": "Klaviyo Email Marketing",
        "category": "Marketing",
        "last_used": "2026-01-10",
        "active": True,
        "scopes": [
            "read_customers", "read_orders", "read_products",
            "write_marketing_events", "write_pixels"
        ]
    },
    {
        "name": "PageFly Landing Page Builder",
        "category": "Page Builder",
        "last_used": "2025-09-01",
        "active": False,
        "scopes": [
            "write_themes", "write_script_tags", "read_products",
            "write_metafields", "read_metafields"
        ]
    },
    {
        "name": "ReConvert Upsell",
        "category": "Conversion",
        "last_used": "2026-02-14",
        "active": True,
        "scopes": [
            "read_orders", "write_checkouts", "read_customers",
            "write_script_tags", "write_draft_orders"
        ]
    },
    {
        "name": "Abandoned Cart Recovery",
        "category": "Marketing",
        "last_used": "2024-11-20",
        "active": False,
        "scopes": [
            "read_customers", "read_checkouts", "read_orders",
            "write_marketing_events"
        ]
    },
    {
        "name": "DSers AliExpress Dropshipping",
        "category": "Fulfillment",
        "last_used": "2026-03-01",
        "active": True,
        "scopes": [
            "read_products", "write_products", "read_orders",
            "write_fulfillments", "read_inventory", "write_inventory"
        ]
    },
    {
        "name": "Unknown Analytics Tool",
        "category": "Analytics",
        "last_used": "2024-06-15",
        "active": False,
        "scopes": [
            "read_customers", "read_orders", "read_analytics",
            "write_webhooks", "write_pixels", "write_script_tags",
            "read_reports"
        ]
    },
]


# ─────────────────────────────────────────────
#  ANALYSIS
# ─────────────────────────────────────────────

def analyze_apps(apps: list) -> list:
    """Analyze each app's scopes and compute risk profile."""
    results = []

    for app in apps:
        scopes = app.get("scopes", [])
        findings = []
        gdpr_risks = []
        max_severity = "LOW"

        for scope in scopes:
            if scope in SCOPE_RISK:
                severity, reason = SCOPE_RISK[scope]
                findings.append({
                    "scope": scope,
                    "severity": severity,
                    "reason": reason,
                })
                if SEVERITY_ORDER[severity] < SEVERITY_ORDER[max_severity]:
                    max_severity = severity
            else:
                findings.append({
                    "scope": scope,
                    "severity": "UNKNOWN",
                    "reason": "Unrecognized scope — review manually",
                })

            if scope in GDPR_SCOPES:
                gdpr_risks.append(scope)

        # Sort findings by severity
        findings.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 4))

        result = {
            "name": app.get("name", "Unknown App"),
            "category": app.get("category", "N/A"),
            "active": app.get("active", True),
            "last_used": app.get("last_used", "Unknown"),
            "total_scopes": len(scopes),
            "overall_risk": max_severity,
            "gdpr_exposure": len(gdpr_risks) > 0,
            "gdpr_scopes": gdpr_risks,
            "findings": findings,
            "recommendation": _get_recommendation(app, max_severity, gdpr_risks),
        }
        results.append(result)

    # Sort by risk level
    results.sort(key=lambda x: SEVERITY_ORDER.get(x["overall_risk"], 4))
    return results


def _get_recommendation(app: dict, severity: str, gdpr_scopes: list) -> str:
    """Generate a recommendation based on app profile."""
    if not app.get("active") and app.get("last_used"):
        try:
            last = datetime.datetime.strptime(app["last_used"], "%Y-%m-%d")
            days_inactive = (datetime.datetime.now() - last).days
            if days_inactive > 90:
                return f"REMOVE — Inactive for {days_inactive} days. Uninstall to revoke all permissions."
        except ValueError:
            pass

    if severity == "CRITICAL":
        return "REVIEW URGENTLY — Has critical permissions. Verify business justification."
    elif severity == "HIGH" and gdpr_scopes:
        return "REVIEW — Has high-risk + GDPR-sensitive scopes. Confirm data processing agreement."
    elif severity == "HIGH":
        return "REVIEW — Elevated permissions. Confirm they are necessary for app function."
    elif gdpr_scopes:
        return "MONITOR — Processes personal data. Ensure GDPR compliance and DPA in place."
    return "OK — Low risk profile. Monitor periodically."


# ─────────────────────────────────────────────
#  REPORTING
# ─────────────────────────────────────────────

def print_report(results: list) -> None:
    """Print formatted audit report to terminal."""
    print("=" * 65)
    print("      SHOPIFY APP PERMISSION AUDIT REPORT")
    print(f"      {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)

    total = len(results)
    critical = sum(1 for r in results if r["overall_risk"] == "CRITICAL")
    high = sum(1 for r in results if r["overall_risk"] == "HIGH")
    gdpr = sum(1 for r in results if r["gdpr_exposure"])
    inactive = sum(1 for r in results if not r["active"])

    print(f"\n  Apps analyzed    : {total}")
    print(f"  Critical risk    : {critical}")
    print(f"  High risk        : {high}")
    print(f"  GDPR exposure    : {gdpr}")
    print(f"  Inactive apps    : {inactive}")

    for app in results:
        risk_label = {
            "CRITICAL": "🔴 CRITICAL",
            "HIGH":     "🟠 HIGH",
            "MEDIUM":   "🟡 MEDIUM",
            "LOW":      "🟢 LOW",
        }.get(app["overall_risk"], "⚪ UNKNOWN")

        status = "ACTIVE" if app["active"] else "INACTIVE"
        gdpr_flag = " | ⚠ GDPR" if app["gdpr_exposure"] else ""

        print(f"\n{'─' * 55}")
        print(f"  {app['name']}")
        print(f"  {risk_label}  |  {status}  |  Last used: {app['last_used']}{gdpr_flag}")
        print(f"  Category: {app['category']}  |  {app['total_scopes']} scopes")

        # Show top findings
        critical_findings = [f for f in app["findings"] if f["severity"] in ("CRITICAL", "HIGH")]
        if critical_findings:
            print(f"\n  Top risks:")
            for f in critical_findings[:3]:
                print(f"    [{f['severity']}] {f['scope']}")
                print(f"             → {f['reason']}")

        if app["gdpr_scopes"]:
            print(f"\n  GDPR-sensitive scopes: {', '.join(app['gdpr_scopes'])}")

        print(f"\n  ➤ {app['recommendation']}")

    print(f"\n{'=' * 65}\n")


def export_csv(results: list, output_dir: str) -> str:
    """Export audit results to CSV."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"shopify_audit_{timestamp}.csv")

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "App Name", "Category", "Active", "Last Used",
            "Overall Risk", "Total Scopes", "GDPR Exposure",
            "GDPR Scopes", "Recommendation"
        ])
        for r in results:
            writer.writerow([
                r["name"], r["category"], r["active"], r["last_used"],
                r["overall_risk"], r["total_scopes"], r["gdpr_exposure"],
                ", ".join(r["gdpr_scopes"]), r["recommendation"]
            ])

    print(f"[+] CSV saved → {filepath}")
    return filepath


def export_json(results: list, output_dir: str) -> str:
    """Export full audit results to JSON."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"shopify_audit_{timestamp}.json")

    report = {
        "audit_date": datetime.datetime.now().isoformat(),
        "summary": {
            "total_apps": len(results),
            "critical": sum(1 for r in results if r["overall_risk"] == "CRITICAL"),
            "high": sum(1 for r in results if r["overall_risk"] == "HIGH"),
            "gdpr_exposure": sum(1 for r in results if r["gdpr_exposure"]),
            "inactive": sum(1 for r in results if not r["active"]),
        },
        "apps": results,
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
        description="Shopify App Permission Auditor — Houcine Akozdem",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 shopify_app_auditor.py --demo
  python3 shopify_app_auditor.py --input apps.json
  python3 shopify_app_auditor.py --input apps.json --output reports/

apps.json format:
  [
    {
      "name": "Klaviyo",
      "category": "Marketing",
      "active": true,
      "last_used": "2026-01-10",
      "scopes": ["read_customers", "read_orders"]
    }
  ]
        """,
    )
    parser.add_argument("--input", help="Path to apps JSON file")
    parser.add_argument("--demo", action="store_true", help="Run with demo data")
    parser.add_argument("--output", default="reports", help="Output directory")
    parser.add_argument("--format", choices=["csv", "json", "both"], default="both")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.demo:
        print("[*] Running with demo data...")
        apps = DEMO_APPS
    elif args.input:
        if not os.path.exists(args.input):
            print(f"[!] File not found: {args.input}")
            return
        with open(args.input, encoding="utf-8") as f:
            apps = json.load(f)
    else:
        print("[!] Provide --input <file.json> or use --demo")
        return

    results = analyze_apps(apps)
    print_report(results)

    if args.format in ("csv", "both"):
        export_csv(results, args.output)
    if args.format in ("json", "both"):
        export_json(results, args.output)

    print("[✓] Audit complete.\n")


if __name__ == "__main__":
    main()
