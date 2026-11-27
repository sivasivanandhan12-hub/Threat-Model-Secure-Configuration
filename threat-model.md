# Threat Model: Flask Secure Login System

**Document Version:** 1.2  
**Project:** EdVyro Cyber Security Internship — Threat Model and Secure Configuration  
**Application Scope:** Simple Flask Secure Login & Authentication Web Application  
**Author:** Cybersecurity Intern / Mentee  
**Methodology:** Microsoft STRIDE Model & OWASP Top 10 Web Application Security Risks  

---

## 1. Executive Summary & Purpose

Threat modeling is an essential proactive engineering practice used to identify, analyze, and mitigate potential security vulnerabilities before systems are deployed to production. Rather than reacting to security breaches after they occur, threat modeling helps developers and security engineers understand:
1. What system assets need protection.
2. Where attackers could potentially cross trust boundaries.
3. What threats exist and what consequences they carry.
4. What prioritized security countermeasures must be recommended.

This document details the threat model for a standard **Flask Secure Login System**, a reference web application incorporating user registration, authentication, session state management, database storage, role-based administration, and an optional email verification service.

> [!NOTE]
> **Internship Compliance Note:** In accordance with task guidelines, this document analyzes a representative reference application for threat modeling and documentation purposes. **No security controls are claimed to have been implemented or tested**, and no live attacks or unauthorized testing have been performed. All controls represent proposed architectural guidance, and all verification steps are non-destructive inspection procedures provided for future engineering phases.

---

## 2. System Architecture & Component Decomposition

The application is structured as a multi-tier client-server architecture:

```
[ Web Browser / Client ]
           │
     (TB-1: Public Internet / Untrusted Client to Flask Application)
           ▼
[ Flask Application Server (WSGI / App Logic) ]
     ├── Auth & Registration Controller (/register, /login)
     ├── Session Manager (Signed Session Cookies)
     ├── Role-Based Access Control (@admin_required)
     └── Password Hasher & Validator (Argon2id / bcrypt / scrypt)
           │                                                       │
     (TB-2: Flask App to User Database)      (TB-3: Flask App to External Email Service)
           ▼                                                       ▼
[ User Database (SQLite/PostgreSQL) ]         [ External Email Service (SMTP/SendGrid) ]
```

### Component Details
1. **Web Browser (Client Side):** Runs HTML5, CSS, and minimal client-side JavaScript. Users interact with registration, login, profile, and admin screens. Flask's signed session cookie is stored in the browser's cookie store.
2. **Flask Application Server (Backend):** Python-based micro-framework handling HTTP/S routing, input validation, authentication workflows, session lifecycle management, and business logic.
3. **User Database (Persistence Layer):** Relational database (such as SQLite for local development or PostgreSQL for production) storing user records, salted password hashes, user roles, account activation flags, and password-reset tokens.
4. **Email Verification Service (External Third-Party Service):** External SMTP server or cloud email API (e.g., SendGrid, Mailgun) used to transmit one-time verification links and password reset tokens.

---

## 3. Asset Identification & Classification

An **asset** is any piece of data, service, or component within an application that holds value to an organization or its users, and would cause harm if compromised.

| Asset ID | Asset Name | Description & Storage Location | Security Objective (CIA Triad) | Sensitivity Level |
| :--- | :--- | :--- | :--- | :--- |
| **AST-01** | **User Credentials & Passwords** | User credentials submitted during login/registration and stored as salted hashes in the database. | **Confidentiality & Integrity** | **Critical** |
| **AST-02** | **Session Tokens & Cookies** | Cryptographic session tokens stored in the browser's cookie store and validated by Flask to authenticate subsequent requests. | **Confidentiality & Integrity** | **High** |
| **AST-03** | **Personally Identifiable Information (PII)** | Usernames, email addresses, registration timestamps, and profile metadata stored in the database. | **Confidentiality** | **High** |
| **AST-04** | **Admin Dashboard & Privileged Routes** | Privileged administrative endpoints, user management controls, and system audit logs accessible only to administrators. | **Integrity & Availability** | **Critical** |
| **AST-05** | **Application Secrets & Configuration** | Secret cryptographic keys (`SECRET_KEY`) used to sign Flask session cookies, database connection strings, and debug settings. | **Confidentiality & Integrity** | **Critical** |
| **AST-06** | **Email Verification Service & Tokens** | Third-party SMTP credentials, API tokens, and temporary account activation/password reset tokens. | **Confidentiality & Integrity** | **Medium** |
| **AST-07** | **Server Compute & Availability** | Server CPU, memory, and thread resources required to calculate cryptographic hashes, process requests, and maintain uptime. | **Availability** | **Medium** |

---

## 4. Trust Boundaries Analysis

A **trust boundary** marks the perimeter where data transitions between different levels of trust or security privileges. Crossing a trust boundary requires strict validation, authentication, and sanitization.

### Trust Boundary 1 (TB-1): Public Internet / Untrusted Client to Flask Application
- **Boundary Endpoints:** Client Browser $\longleftrightarrow$ Flask Application Server.
- **Description:** Separates the public, untrusted client network (web browsers, mobile devices, automated bots, and network attackers) from the Flask web application server.
- **Trust Level Shift:** Completely Untrusted $\rightarrow$ Trusted Application Zone.
- **Exposure:** Public HTTP/HTTPS endpoints (`/register`, `/login`, `/dashboard`, `/admin`).
- **Required Controls:** Transport Layer Security (TLS 1.3), Strict HTTP request validation, CSRF token validation, request rate limiting, and secure cookie attributes (`HttpOnly`, `Secure`, `SameSite='Lax'`).

### Trust Boundary 2 (TB-2): Flask Application to User Database
- **Boundary Endpoints:** Flask Application Server $\longleftrightarrow$ User Database.
- **Description:** Separates the Flask application process from the database server storing user records and authentication data.
- **Trust Level Shift:** Application Runtime $\rightarrow$ High-Security Persistence Layer.
- **Exposure:** SQL query execution channel (TCP socket or local Unix socket).
- **Required Controls:** Parameterized SQL queries (via SQLAlchemy ORM), least-privilege database user credentials, encrypted data-at-rest, and restricted network access.

### Trust Boundary 3 (TB-3): Flask Application to External Email Service
- **Boundary Endpoints:** Flask Application Server $\longleftrightarrow$ External Email Service.
- **Description:** Separates the internal Flask application environment from external third-party communication providers (Email Delivery Service / SMTP Gateway).
- **Trust Level Shift:** Internal Application Zone $\rightarrow$ Third-Party Cloud Infrastructure.
- **Exposure:** External REST API calls (over HTTPS) or SMTP connections (over STARTTLS / Port 587).
- **Required Controls:** API key protection, outbound TLS verification, strict token expiration (15 minutes), and single-use token invalidation.

---

## 5. External Dependencies Analysis

The Flask application relies on several external libraries and runtime components that represent potential attack surfaces:
1. **Python Runtime & Flask Core (`Werkzeug`, `Jinja2`, `itsdangerous`):**
   - *Risk:* Known CVEs or unpatched remote code execution vulnerabilities in outdated dependency versions.
2. **Database Engine (SQLite / PostgreSQL):**
   - *Risk:* Database misconfiguration, default administrative credentials, or unauthenticated open network ports.
3. **Cryptography & Hashing Libraries (`bcrypt`, `argon2-cffi`, `hashlib`, `werkzeug.security`):**
   - *Risk:* Implementation bugs, improper work factor (cost parameter) selection, or timing attack vulnerabilities during string comparison.
4. **Third-Party Email Delivery API (SendGrid / AWS SES / SMTP):**
   - *Risk:* Service outages leading to registration denial of service, or compromised API tokens leading to email spoofing and domain reputation damage.

---

## 6. STRIDE Threat Analysis

The **STRIDE** model classifies security threats into six distinct categories:
- **S**poofing (Impersonating an identity)
- **T**ampering (Modifying data or code maliciously)
- **R**epudiation (Denying performed actions)
- **I**nformation Disclosure (Exposing private data)
- **D**enial of Service (Disrupting availability)
- **E**levation of Privilege (Gaining unauthorized administrative power)

```
+----------------------------------------------------------------------------------------------------+
|                                    STRIDE THREAT MAPPING OVERVIEW                                  |
+--------------------------+-----------------------+-------------------------+-----------------------+
| STRIDE Category          | Threat ID             | Target Component        | Primary Impact        |
+--------------------------+-----------------------+-------------------------+-----------------------+
| Spoofing                 | THR-01, THR-02, THR-10| /login, Session, Tokens | Account Impersonation |
| Tampering                | THR-03, THR-05        | SQL Query, Admin Forms  | Data / State Alteration|
| Repudiation              | THR-08                | Audit & Security Logs   | Untraceable Fraud     |
| Information Disclosure   | THR-06, THR-09        | Debug Mode, DB Hashes   | Credential / Info Leak|
| Denial of Service        | THR-07                | Password Hasher / CPU   | Service Unavailability|
| Elevation of Privilege   | THR-04                | /admin Route Handler    | Unauthorized Admin    |
+--------------------------+-----------------------+-------------------------+-----------------------+
```

---

### Detailed Threat Analysis & Abuse Cases

#### Threat 1: Credential Stuffing & Automated Brute-Force Attacks (Spoofing)
- **Threat ID:** `THR-01`
- **STRIDE Category:** Spoofing
- **Target Asset:** `AST-01` (User Credentials & Accounts)
- **Abuse Case:** An attacker loads a list of previously leaked username/password combinations obtained from third-party breach compilations. Using an automated script (e.g., Hydra or custom Python scripts), the attacker sends rapid sequential `POST /login` requests against the Flask login endpoint. If the endpoint lacks request rate limiting and does not track repeated failed login attempts, the script can test thousands of credentials without restriction to discover valid accounts.
- **Consequences:** Unauthorized account takeover, identity theft, unauthorized access to user profile data, and loss of user trust.
- **Mitigation:** Recommend a two-layer defense:
  1. *Request-Based Endpoint Rate Limiting:* Configure Flask-Limiter on the `/login` route to throttle overall request volume from a given IP address (e.g., a burst limit of 5 requests per minute).
  2. *Failed-Login Tracking & Account Lockout:* Recommend implementing separate application logic (or a dedicated caching layer such as Redis) to record consecutive authentication failures per username and apply exponential backoff or temporary account lockout after 5 failed attempts.

#### Threat 2: Session Hijacking via Insecure Cookie Flags (Spoofing)
- **Threat ID:** `THR-02`
- **STRIDE Category:** Spoofing
- **Target Asset:** `AST-02` (Session Tokens & Cookies)
- **Abuse Case:** A developer configures Flask session cookies without setting the `HttpOnly` and `Secure` flags. If an attacker identifies a stored Cross-Site Scripting (XSS) vulnerability in a user profile field, or intercepts unencrypted traffic across an untrusted Wi-Fi network, the attacker executes JavaScript (`document.cookie`) or sniffs network packets to extract the active session cookie. The attacker replicates the session cookie in their own browser, gaining access to the authenticated user's session without entering credentials.
- **Consequences:** Persistent session impersonation, administrative access theft if the target is an admin, and full compromise of the user's private data.
- **Mitigation:** Set `HttpOnly`, `Secure`, and `SameSite='Lax'` flags on session cookies; regenerate session identifiers upon authentication.

#### Threat 3: SQL Injection via Dynamic Query Concatenation (Tampering)
- **Threat ID:** `THR-03`
- **STRIDE Category:** Tampering
- **Target Asset:** `AST-01` / `AST-03` (User Database)
- **Abuse Case:** In the authentication handler, a developer constructs a raw SQL query using string formatting:
  ```python
  # Vulnerable Code Example
  query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
  ```
  An attacker inputs `' OR '1'='1' --` into the username field. The resulting query evaluates to true for all rows, returning the first record in the database (typically the administrator), authenticating the attacker as an administrator without any valid password.
- **Consequences:** Complete database compromise, arbitrary data modification or deletion, authentication bypass, and potential execution of administrative commands.
- **Mitigation:** Use SQLAlchemy ORM or parameterized prepared statements exclusively; prohibit raw SQL string formatting.

#### Threat 4: Privilege Escalation via Missing Server-Side Role Validation (Elevation of Privilege)
- **Threat ID:** `THR-04`
- **STRIDE Category:** Elevation of Privilege
- **Target Asset:** `AST-04` (Admin Dashboard & Privileged Routes)
- **Abuse Case:** An administrative dashboard endpoint `/admin/dashboard` or `/admin/users/delete/<id>` is implemented. While navigation links are hidden in the HTML template for standard users, the backend route handler checks only whether a user is logged in, rather than verifying administrative privileges:
  ```python
  # Vulnerable Route Handler
  @app.route('/admin/dashboard')
  @login_required # Checks if logged in, but DOES NOT check if user is admin!
  def admin_dashboard():
      return render_template('admin.html')
  ```
  A regular logged-in user navigates directly to `/admin/dashboard` in their browser, gaining full administrative rights to view, alter, and delete user records.
- **Consequences:** Complete administrative takeover by any authenticated standard user; unauthorized data tampering, user deletion, and system disruption.
- **Mitigation:** Enforce server-side role validation using an `@admin_required` decorator that checks `current_user.is_admin` before rendering privileged pages (returning HTTP 403 Forbidden).

#### Threat 5: Cross-Site Request Forgery (CSRF) on Administrative Actions (Tampering)
- **Threat ID:** `THR-05`
- **STRIDE Category:** Tampering
- **Target Asset:** `AST-04` (Admin Dashboard & Actions)
- **Abuse Case:** An authenticated administrator visits an external malicious website or clicks a phishing link while holding an active session. The third-party page contains an embedded script or hidden form that automatically submits a `POST /admin/users/delete/42` request to the Flask application. If the application lacks CSRF token validation, the browser automatically attaches the administrator's session cookie, and the server executes the destructive request without the admin's knowledge.
- **Consequences:** Unauthorized administrative state changes, arbitrary user account deletion, and privilege reassignment.
- **Mitigation:** Enable Flask-WTF `CSRFProtect` to validate unique cryptographic synchronizer tokens on all state-changing requests (POST/PUT/DELETE).

#### Threat 6: Sensitive Information Disclosure via Production Debug Mode (Information Disclosure)
- **Threat ID:** `THR-06`
- **STRIDE Category:** Information Disclosure
- **Target Asset:** `AST-05` (Application Secrets & Server Errors)
- **Abuse Case:** The Flask application is deployed to production with `DEBUG=True` or `FLASK_ENV=development`. When a malformed request triggers an unhandled 500 server error, the interactive Werkzeug debugger renders on screen, displaying full source code snippets, local variables, database connection strings, and an interactive Python terminal prompt.
- **Consequences:** Full source code exposure, leakage of database passwords and secret configuration keys, and potential remote code execution (RCE).
- **Mitigation:** Disable debug mode in production (`DEBUG=False`) and display generic, user-friendly custom error templates (404/500).

#### Threat 7: Denial of Service via Computational Resource Exhaustion (Denial of Service)
- **Threat ID:** `THR-07`
- **STRIDE Category:** Denial of Service
- **Target Asset:** `AST-07` (Server Compute & Availability)
- **Abuse Case:** Password hashing algorithms (like bcrypt or scrypt) intentionally consume significant CPU cycles to deter offline brute-forcing. An attacker submits concurrent requests containing oversized password strings (e.g., several megabytes) to the `/login` or `/register` endpoint. Computing hashes on massive inputs consumes server CPU and worker threads, degrading performance and causing denial of service for legitimate users.
- **Consequences:** Total application downtime, legitimate users unable to log in, and business operational disruption.
- **Mitigation:** Enforce strict maximum password length validation (max 128 characters) and implement global request throttling via reverse proxy.

#### Threat 8: Missing Security Audit Logs & Action Repudiation (Repudiation)
- **Threat ID:** `THR-08`
- **STRIDE Category:** Repudiation
- **Target Asset:** `AST-04` (Audit Logs & System Forensics)
- **Abuse Case:** An administrative user abuses their role by deleting high-profile user accounts or altering sensitive database records. If the application only logs standard web traffic without recording timestamps, user IDs, client IP addresses, or specific state changes, the administrator can deny performing the action, leaving no audit trail for forensic investigation.
- **Consequences:** Inability to perform incident response or forensic investigations, failure of compliance audits, and lack of accountability.
- **Mitigation:** Implement structured security logging capturing timestamps, user IDs, client IP addresses, and authentication outcomes.

#### Threat 9: Weak or Plaintext Password Storage in Database (Information Disclosure)
- **Threat ID:** `THR-09`
- **STRIDE Category:** Information Disclosure
- **Target Asset:** `AST-01` (User Passwords)
- **Abuse Case:** Passwords stored in plaintext or hashed using legacy algorithms (such as MD5 or un-salted SHA-256) are exposed during a database compromise or backup leak. Attackers use precomputed rainbow tables or GPU-accelerated cracking tools (e.g., Hashcat) to recover plaintext credentials rapidly.
- **Consequences:** Mass exposure of user credentials, credential stuffing across other web services where users reuse passwords, and severe regulatory penalties (GDPR/CCPA).
- **Mitigation:** Store all passwords using modern salted hashing algorithms such as Argon2id, bcrypt with an appropriate work factor (cost $\ge 12$), or Werkzeug scrypt ($N=32768, r=8, p=1$) with unique per-user salts.

#### Threat 10: Email Verification and Password Reset Token Abuse (Spoofing)
- **Threat ID:** `THR-10`
- **STRIDE Category:** Spoofing
- **Target Asset:** `AST-06` (Email Verification Service & Tokens)
- **Abuse Case:** The application generates sequential, predictable, or non-expiring tokens for account email verification and password resets. An attacker brute-forces tokens or replays an intercepted token hours after issuance to reset an arbitrary user's password and hijack the account.
- **Consequences:** Account takeover without knowing the user's password, bypass of email verification security, and fraudulent account activation.
- **Mitigation:** Generate cryptographically secure high-entropy random tokens with short expiration windows (15 min) and single-use invalidation.

---

## 7. Threat Modeling Summary Matrix

| Threat ID | Threat Name | STRIDE | Likelihood (1–5) | Impact (1–5) | Risk Score | Priority | Primary Mitigation |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **THR-01** | Credential Stuffing / Brute Force | Spoofing | 4 | 4 | **16** | **High** | Apply request rate limiting on `/login` via Flask-Limiter; recommend separate failed-login lockout logic |
| **THR-02** | Session Hijacking | Spoofing | 3 | 5 | **15** | **High** | `HttpOnly`, `Secure`, `SameSite=Lax` & session rotation |
| **THR-03** | SQL Injection | Tampering | 3 | 5 | **15** | **High** | Parameterized queries & SQLAlchemy ORM |
| **THR-04** | Privilege Escalation to Admin | Elevation of Priv | 4 | 5 | **20** | **Critical** | Server-side `@admin_required` RBAC decorator |
| **THR-05** | CSRF on Admin Actions | Tampering | 3 | 4 | **12** | **Medium** | Flask-WTF CSRFProtect synchronizer tokens |
| **THR-06** | Sensitive Information Disclosure | Info Disclosure | 3 | 4 | **12** | **Medium** | Disable debug mode (`DEBUG=False`) & custom 404/500 pages |
| **THR-07** | Denial of Service | Denial of Service | 3 | 3 | **9** | **Medium** | Max password length (128 chars) & request throttling |
| **THR-08** | Missing Audit Logs | Repudiation | 3 | 3 | **9** | **Medium** | Structured security logging with actor IP & timestamp |
| **THR-09** | Weak Password Hashing | Info Disclosure | 4 | 5 | **20** | **Critical** | Salted Argon2id, bcrypt (work factor $\ge 12$), or Werkzeug scrypt ($N=32768, r=8, p=1$) |
| **THR-10** | Email Verification Token Abuse | Spoofing | 2 | 4 | **8** | **Medium** | High-entropy crypto tokens + 15-min expiry + single-use |

---

## 8. Conclusion & Transition to Hardening

This threat model has evaluated **10 representative threats** across all six STRIDE categories for the reference Flask application architecture. The highest-scoring threats identified are **Privilege Escalation to Admin (THR-04)** and **Weak Password Hashing (THR-09)**, each carrying a Critical Risk Score of 20.

The accompanying project documents provide a quantitative risk register ([`risk-register.csv`](file:///d:/Threat-Model-Secure-Configuration/risk-register.csv)) and a recommended hardening checklist ([`hardening-checklist.md`](file:///d:/Threat-Model-Secure-Configuration/hardening-checklist.md)). If implemented and appropriately verified, these proposed controls are intended to reduce the identified risks across the application.
