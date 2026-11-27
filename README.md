# Threat Model and Secure Configuration

![Threat Model Architecture](threat-model-diagram.png)

[![Cybersecurity Internship](https://img.shields.io/badge/Internship-EdVyro%20Cyber%20Security-blue.svg)](https://edvyro.com/)
[![Methodology](https://img.shields.io/badge/Methodology-STRIDE%20%26%20OWASP-orange.svg)](https://owasp.org/)
[![Status](https://img.shields.io/badge/Status-Documentation%20Complete-success.svg)](#)

A professional, beginner-friendly cybersecurity threat model and secure configuration guide designed for the **EdVyro Cyber Security Internship**.

This project analyzes the architecture of a representative **Flask Secure Login System**, decomposes the application into components and trust boundaries, models realistic abuse cases using the **STRIDE** methodology, prioritizes vulnerabilities with a quantitative risk register, and provides a recommended security hardening checklist with proposed verification procedures.

---

## Table of Contents
1. [Project Overview](#1-project-overview)
2. [Application Architecture](#2-application-architecture)
3. [Scope & Assumptions](#3-scope--assumptions)
4. [Threat Modeling Methodology (STRIDE)](#4-threat-modeling-methodology-stride)
5. [Risk Scoring Methodology](#5-risk-scoring-methodology)
6. [Summary of Major Risks](#6-summary-of-major-risks)
7. [Security Hardening Recommendations](#7-security-hardening-recommendations)
8. [Project File Structure & Deliverables](#8-project-file-structure--deliverables)
9. [Instructions to Review the Project](#9-instructions-to-review-the-project)
10. [GitHub Submission & Portfolio Preparation](#10-github-submission--portfolio-preparation)

---

## 1. Project Overview

Modern web applications are constantly subjected to automated attacks, credential stuffing, injection attempts, and unauthorized privilege escalation. Security cannot simply be added as an afterthought after deployment—it must be architected into the system from the beginning.

### Project Goals
- **Decompose** a standard authentication system to identify critical assets and trust boundaries.
- **Model Threats** systematically using the Microsoft STRIDE framework.
- **Quantify Risk** using a standardized $5 \times 5$ likelihood vs. impact scoring matrix.
- **Recommend Hardening Controls** through concrete configuration patterns, code snippets, and non-destructive verification procedures.
- **Portfolio-Ready Deliverables** showcasing structured cybersecurity analysis for prospective employers and internship evaluators.

---

## 2. Application Architecture

The target application is a multi-tier Flask authentication system with user registration, login, role-based administration, database persistence, and external email notification capabilities:

```
[ Web Browser Client ]
          │  HTTPS / Encrypted TLS 1.3
          ▼
( TB-1: Public Internet / Untrusted Client to Flask Application )
          ▼
[ Flask Application Server (WSGI Runtime) ]
    ├── Authentication Controller (/register, /login)
    ├── Session Manager (Flask Signed Session Cookies)
    ├── Role-Based Access Control (@admin_required)
    ├── Password Hasher & Validator (Argon2id / bcrypt / scrypt)
    └── ORM Query Sanitizer (SQLAlchemy)
          │                                                  │
 ( TB-2: Flask App to User Database )    ( TB-3: Flask App to External Email Service )
          │                                                  │
          ▼                                                  ▼
[ User Database (SQLite/PostgreSQL) ]         [ Email Service (SendGrid/SMTP API) ]
    ├── Users Table                               ├── Activation Tokens
    ├── Salted Hashes                             └── Password Reset Links
    └── Role & Profile Metadata
```

### Key Components:
1. **Client / Browser:** Untrusted client environment where users submit credentials; Flask's signed session cookie is stored in the browser's cookie store.
2. **Flask Application Server:** Core backend handling business logic, session validation, authentication, and routing.
3. **User Database:** Persistent storage for user records, password hashes, and authorization roles.
4. **Email Verification Service:** External SaaS or SMTP relay for transactional emails.

### Trust Boundary Crossings:
- **Trust Boundary 1 (TB-1):** Client Browser $\longleftrightarrow$ Flask Application Server (Public Internet / Untrusted Client Boundary).
- **Trust Boundary 2 (TB-2):** Flask Application Server $\longleftrightarrow$ User Database (Backend Persistence Boundary).
- **Trust Boundary 3 (TB-3):** Flask Application Server $\longleftrightarrow$ External Email Service (Third-Party Cloud API Boundary).

---

## 3. Scope & Assumptions

### In-Scope
- Web application authentication workflows (Registration, Login, Logout, Password Reset).
- Session lifecycle and cookie security configurations.
- Database access patterns and protection against SQL injection.
- Role-based access control protecting the administrative dashboard (`/admin`).
- Secrets management, configuration handling, and environment isolation.
- Defensive HTTP security headers and CSRF defenses.

### Out-of-Scope & Assumptions
- **Fictional Representative Application:** This threat model is formulated for a reference application architecture. No live external production systems or real third-party websites were scanned or attacked.
- **Infrastructure Scope:** Cloud provider infrastructure (AWS/GCP IAM policies, VPC networking, Kubernetes orchestrators) is considered out-of-scope; analysis focuses strictly on the application and runtime layer.
- **Important Compliance Statement:** In accordance with the internship task requirements, **no security controls are claimed to have been implemented, tested, or verified**. This project focuses on threat modeling and documentation. All recommended controls represent architectural guidance, and all verification steps provide structured testing procedures designed for developers to execute during future implementation.

---

## 4. Threat Modeling Methodology (STRIDE)

We employ the **STRIDE** methodology (developed by Praerit Garg and Loren Kohnfelder at Microsoft), which evaluates threats across six distinct security dimensions:

| STRIDE Category | Security Property Violated | Definition | Example in Web Applications |
| :--- | :--- | :--- | :--- |
| **S — Spoofing** | **Authentication** | Pretending to be someone or something other than oneself. | Credential stuffing, stealing a session cookie. |
| **T — Tampering** | **Integrity** | Illicitly modifying code, database records, or network traffic. | SQL Injection, modifying unvalidated cookie parameters. |
| **R — Repudiation** | **Non-Repudiation** | Claiming you did not perform an action without logs to prove otherwise. | Admin deletes records without an audit trail. |
| **I — Information Disclosure** | **Confidentiality** | Exposing private information to unauthorized parties. | Plaintext password leaks, verbose debug error pages. |
| **D — Denial of Service** | **Availability** | Degrading or denying system availability to legitimate users. | Flooding compute-heavy password hashing endpoints. |
| **E — Elevation of Privilege** | **Authorization** | Gaining unauthorized permissions or higher administrative roles. | Bypassing `@admin_required` decorators via direct URL access. |

---

## 5. Risk Scoring Methodology

To ensure objective risk assessment, we apply a qualitative **$5 \times 5$ Risk Matrix**:

$$\text{Risk Score} = \text{Likelihood} \times \text{Impact}$$

### Likelihood Scale (1 to 5)
1. **Rare:** Highly complex, requires zero-day exploits or physical access.
2. **Unlikely:** Requires insider access or specific preconditions.
3. **Possible:** Common vulnerability, requires modest technical effort.
4. **Likely:** Widely known vulnerability, automated exploit scripts readily available.
5. **Almost Certain:** Trivial to exploit with no protective controls in place.

### Impact Scale (1 to 5)
1. **Negligible:** Minor informational disclosure, no operational disruption.
2. **Minor:** Low-impact disruption, no sensitive data exposed.
3. **Moderate:** Partial service impairment or localized data disclosure.
4. **Major:** Significant compromise of user accounts or operational downtime.
5. **Catastrophic:** Full database compromise, administrative takeover, or severe legal penalties.

### Priority Level Classification
- **Critical (20–25):** Immediate remediation required before any public deployment.
- **High (15–19):** High-priority remediation required during pre-release sprints.
- **Medium (8–14):** Important defense-in-depth hardening to be implemented.
- **Low (1–7):** Low-risk issues addressed through routine maintenance.

---

## 6. Summary of Major Risks

From our comprehensive analysis in [risk-register.csv](risk-register.csv), the top risks facing the application are:

```
[CRITICAL] (Score 20) Privilege Escalation to Admin Dashboard (THR-04)
└── Impact: Standard users gain administrative access by typing /admin/dashboard.
└── Mitigation: Server-side @admin_required RBAC decorator returning HTTP 403 Forbidden.

[CRITICAL] (Score 20) Weak or Plaintext Password Storage (THR-09)
└── Impact: Full credential breach across user accounts if database backup is accessed.
└── Mitigation: Salted Argon2id, bcrypt (work factor >= 12), or Werkzeug scrypt (N=32768, r=8, p=1).

[HIGH] (Score 16) Credential Stuffing & Automated Brute Force (THR-01)
└── Impact: Automated account takeover via dark-web leaked credential lists.
└── Mitigation: Apply request rate limiting on /login (Flask-Limiter) and recommend separate failed-login lockout logic.

[HIGH] (Score 15) Session Hijacking via Insecure Cookie Flags (THR-02)
└── Impact: Session theft via stored XSS or plaintext Wi-Fi packet sniffing.
└── Mitigation: HttpOnly, Secure, SameSite=Lax flags on all session cookies & session rotation.

[HIGH] (Score 15) SQL Injection via Concatenated Queries (THR-03)
└── Impact: Database exfiltration or authentication bypass (' OR '1'='1).
└── Mitigation: SQLAlchemy ORM parameterized queries exclusively; no raw SQL formatting.
```

---

## 7. Security Hardening Recommendations

The complete technical implementation guide is detailed in [hardening-checklist.md](hardening-checklist.md). Below is the recommended implementation roadmap:

1. **Step 1: Cryptographic Password Storage (P1 - SEC-01):**
   - Store all passwords using salted Argon2id, bcrypt (work factor $\ge 12$), or Werkzeug scrypt (`scrypt:32768:8:1` with $N=32768, r=8, p=1$).
2. **Step 2: Database Query Sanitization (P1 - SEC-02):**
   - Eliminate raw SQL string formatting; adopt parameterized queries via SQLAlchemy models.
3. **Step 3: Server-Side Access Control (P1 - SEC-03):**
   - Wrap all administrative routes in custom `@admin_required` decorators that check `current_user.is_admin`.
4. **Step 4: Brute-Force Rate Limiting (P2 - SEC-04):**
   - Configure Flask-Limiter to throttle endpoint requests (e.g., 5 requests per minute per IP on `/login`), and recommend separate application logic for failed-login tracking and account lockout.
5. **Step 5: Hardened Cookie Flags (P2 - SEC-05):**
   - Configure `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SECURE=True`, and `SESSION_COOKIE_SAMESITE='Lax'`.
6. **Step 6: Secrets Management (P3 - SEC-07):**
   - Store 256-bit high-entropy `SECRET_KEY` in `.env`, ensuring `.env` is listed in `.gitignore`.
7. **Step 7: Defensive Headers & CSRF (P3 - SEC-08 & SEC-09):**
   - Apply `Flask-Talisman` for CSP / HSTS / X-Frame-Options, and `Flask-WTF` for synchronizer CSRF tokens.

---

## 8. Project File Structure & Deliverables

```
Threat-Model-Secure-Configuration/
│
├── README.md                  # Project overview, methodology, summary & instructions (this file)
├── threat-model-diagram.png   # High-resolution architecture & STRIDE threat model diagram
├── threat-model.md            # Comprehensive STRIDE threat model & abuse cases
├── risk-register.csv          # Quantitative risk register (10 threats, scores, priorities)
└── hardening-checklist.md     # Prioritized security controls, code snippets & verification
```

### Detailed Deliverable Guide:
- **[threat-model-diagram.png](threat-model-diagram.png):** Visual representation of the application, delineating Trust Boundary 1 (Client $\longleftrightarrow$ Flask Application), Trust Boundary 2 (Flask Application $\longleftrightarrow$ User Database), and Trust Boundary 3 (Flask Application $\longleftrightarrow$ External Email Service), showing data flows and threat vectors.
- **[threat-model.md](threat-model.md):** Deep-dive document containing asset classification (AST-01 to AST-07), trust boundary descriptions, external dependency analysis, and detailed abuse scenarios for all 10 identified threats.
- **[risk-register.csv](risk-register.csv):** Industry-standard CSV format table with 10 realistic threats, STRIDE categories, $1-5$ likelihood/impact ratings, mathematical risk scores, priority bands, and mitigations.
- **[hardening-checklist.md](hardening-checklist.md):** Recommended hardening guide providing Python/Flask code examples and non-destructive verification procedures for future implementation phases.

---

## 9. Instructions to Review the Project

To thoroughly review this submission or present it to an internship mentor:

1. **Review the Visual Architecture:**
   - Open [threat-model-diagram.png](threat-model-diagram.png).
   - Check that all three trust boundaries (TB-1, TB-2, TB-3) are clearly identified and that data flows between the client, Flask, database, and email service are traced.
2. **Review the Threat Model:**
   - Open [threat-model.md](threat-model.md).
   - Inspect Section 3 (Asset Inventory) and Section 6 (STRIDE Analysis) to see how realistic attack scenarios (abuse cases) correspond to the components.
3. **Verify the Risk Register:**
   - Open [risk-register.csv](risk-register.csv) in VS Code, Excel, or GitHub's table viewer.
   - Verify that $\text{Risk Score} = \text{Likelihood} \times \text{Impact}$ matches across all rows and that Priority levels reflect the calculated scores.
4. **Audit the Hardening Checklist:**
   - Open [hardening-checklist.md](hardening-checklist.md).
   - Inspect the prioritized technical controls (SEC-01 through SEC-10) and verify that each control includes both a code implementation snippet and a concrete non-destructive verification test.

---

## 10. GitHub Submission & Portfolio Preparation

Follow these steps to submit this completed project to your GitHub account for your EdVyro internship review:

### Step 1: Initialize Git Repository
Open PowerShell or your terminal in the project directory:
```bash
cd "d:\Threat-Model-Secure-Configuration"
git init
```

### Step 2: Configure `.gitignore` (Best Practice)
Create a `.gitignore` file to ensure no OS-generated or temporary cache files are committed:
```bash
echo "__pycache__/" >> .gitignore
echo "*.pyc" >> .gitignore
echo ".DS_Store" >> .gitignore
echo "Thumbs.db" >> .gitignore
```

### Step 3: Stage and Commit the Deliverables
```bash
git add README.md threat-model-diagram.png threat-model.md risk-register.csv hardening-checklist.md .gitignore
git commit -m "feat: complete threat model and secure configuration project for EdVyro internship"
```

### Step 4: Create a GitHub Repository & Push
1. Go to [GitHub](https://github.com/) and click **New Repository**.
2. Name the repository `Threat-Model-Secure-Configuration`.
3. Set visibility to **Public** (recommended for portfolio evaluation).
4. Do *not* initialize with a README, .gitignore, or license (we already created them).
5. Link your local repository and push:
```bash
git branch -M main
git remote add origin https://github.com/<your-username>/Threat-Model-Secure-Configuration.git
git push -u origin main
```

### Step 5: Submit Link to EdVyro
1. Copy your public GitHub repository URL (`https://github.com/<your-username>/Threat-Model-Secure-Configuration`).
2. Log into your **EdVyro Internship Portal**.
3. Locate the **Threat Model and Secure Configuration** task submission form.
4. Paste your GitHub repository link and submit manually.

> [!NOTE]
> In accordance with internship guidelines, this repository is prepared locally for your review. No automated submissions to EdVyro are performed by this system.

---

*Authored by Cybersecurity Intern for the EdVyro Cyber Security Internship.*
