# Shopify Security Checklist

A practical security checklist for Shopify e-commerce stores, based on real-world audit findings.  
Covers access management, MFA, third-party apps, GDPR compliance, and governance.

---

## 1. Access Management & Least Privilege

### Staff Accounts

- [ ] List all staff accounts and verify each one is still active and necessary
- [ ] Remove accounts for employees who have left the company
- [ ] Remove accounts for external contractors whose work is completed
- [ ] Ensure every account uses a unique email address (no shared accounts)
- [ ] Apply the **Least Privilege principle**: each user should only have the permissions required for their current role

### Permission Review

| Role | Recommended permissions |
|------|------------------------|
| Owner | Full access |
| Store Manager | Orders, Products, Customers, Reports |
| Customer Support | Orders, Customers (read-only) |
| Marketing Agency | Products, Marketing, Blog |
| Accountant/Finance | Reports, Billing (read-only) |
| Developer/Freelancer | Themes only — time-limited |

> ⚠ Never grant `full` access to external contractors. Use role-based, time-limited access instead.

---

## 2. Authentication & MFA

- [ ] Enable MFA (Multi-Factor Authentication) on **all** staff accounts
- [ ] Enable MFA on the Owner account — this is the highest priority
- [ ] Verify that each account uses a strong, unique password
- [ ] Do not allow password sharing between staff members
- [ ] Review session timeout settings for admin access

### MFA Priority by Role

| Account type | MFA priority |
|---|---|
| Owner / Full admin | 🔴 CRITICAL — enable immediately |
| Staff with order/customer access | 🟠 HIGH — enable urgently |
| Marketing / content staff | 🟡 MEDIUM — enable soon |
| Read-only accounts | 🟢 LOW — recommended |

---

## 3. Third-Party App Audit

### App Inventory

- [ ] List all installed Shopify apps
- [ ] Identify which apps are active vs inactive
- [ ] Check the last time each inactive app was used
- [ ] Uninstall apps that have not been used in the last 90 days

### Permission Review

- [ ] Review the OAuth scopes requested by each app
- [ ] Verify that each requested scope is justified by the app's function
- [ ] Flag apps requesting `write_script_tags` or `write_themes` (code injection risk)
- [ ] Flag apps requesting `read_customers` or `write_customers` (GDPR risk)
- [ ] Flag apps requesting `write_checkouts` or `write_payment_gateways` (financial risk)

### High-risk OAuth scopes to watch

| Scope | Risk |
|---|---|
| `write_themes` | Can inject malicious code into the storefront |
| `write_script_tags` | Can inject JavaScript — XSS risk |
| `write_customers` | Can modify/export customer PII |
| `write_checkouts` | Can modify the payment flow |
| `write_payment_gateways` | Can alter payment processing |
| `write_webhooks` | Can exfiltrate data to external servers |
| `write_price_rules` | Can create unlimited discount codes |

---

## 4. GDPR & Data Privacy

- [ ] Identify which apps have access to customer personal data (name, email, address, phone)
- [ ] Verify that a Data Processing Agreement (DPA) exists for each app handling personal data
- [ ] Ensure customer data is not transferred outside the EU without appropriate safeguards
- [ ] Check that the store's privacy policy is up to date
- [ ] Verify the cookie consent banner is compliant
- [ ] Check that customers can request data deletion (right to erasure)
- [ ] Review data retention settings — do not keep customer data longer than necessary

### Personal data processed by Shopify stores

| Data type | Where it lives | Risk if exposed |
|---|---|---|
| Name, email, address | Customer profiles, orders | Identity theft |
| Phone number | Customer profiles | Phishing, fraud |
| Purchase history | Orders | Profiling |
| Payment info | Handled by Shopify/payment gateway | Financial fraud |
| Browsing behavior | Analytics apps, pixels | Behavioral profiling |

---

## 5. Integrations & Tracking

- [ ] Review all marketing pixels installed (Facebook Pixel, Google Tag, TikTok Pixel...)
- [ ] Verify that each pixel is still active and necessary
- [ ] Remove pixels from discontinued campaigns
- [ ] Check that tracking is covered in the privacy policy and cookie consent
- [ ] Verify that third-party CRM tools only receive the data they need

---

## 6. Governance & Periodic Review

- [ ] Schedule a **quarterly access review** (who has access, is it still justified?)
- [ ] Document a process for revoking access when someone leaves
- [ ] Keep an inventory of installed apps and their permissions
- [ ] Set up Shopify notification alerts for new staff logins and app installations
- [ ] Define a process for onboarding and offboarding external contractors

---

## 7. Quick Wins — Do These First

These actions take less than 30 minutes and significantly reduce risk:

1. **Enable MFA on the owner and all admin accounts**
2. **Remove all inactive staff accounts**
3. **Uninstall apps not used in the last 90 days**
4. **Revoke access for any external contractors who are no longer working with you**
5. **Review which apps have `write_script_tags` or `write_themes` access**

---

## Risk Summary Template

Use this template to document findings during an audit:

| Finding | Severity | Affected asset | Recommendation | Status |
|---|---|---|---|---|
| Admin account without MFA | CRITICAL | Thomas D. account | Enable MFA immediately | Open |
| Inactive app with customer access | HIGH | Abandoned Cart app | Uninstall | Open |
| External contractor with full access | CRITICAL | Freelancer account | Reduce to Themes only | Open |
| App with write_script_tags | HIGH | PageFly | Verify business need | In review |

---

*Checklist prepared as part of a Shopify security posture review.*  
*Author: Houcine Akozdem — Network & Cybersecurity Engineer*
