# Security Hardening Checklist & Implementation Guide

**Document Version:** 1.2  
**Project:** EdVyro Cyber Security Internship — Threat Model and Secure Configuration  
**Target Application:** Flask Secure Login System  
**Author:** Cybersecurity Intern / Mentee  
**Standard:** OWASP Application Security Verification Standard (ASVS) & NIST SP 800-63B  

---

## 1. Overview & Prioritization Strategy

This hardening checklist translates the findings from our Threat Model (`threat-model.md`) and Risk Register (`risk-register.csv`) into a prioritized, recommended security engineering roadmap. 

Controls are grouped into four implementation tiers:
- **Priority Tier 1: Critical Controls (Immediate)** — Intended to mitigate database compromise, credential exposure, and administrative account takeover.
- **Priority Tier 2: High Controls (Pre-Release)** — Intended to mitigate brute-force attacks, session hijacking, and network eavesdropping.
- **Priority Tier 3: Medium Controls (Hardening)** — Intended to mitigate session forging, sensitive information leakage, and cross-site scripting (XSS).
- **Priority Tier 4: Defense-in-Depth (Operational)** — Intended to provide structured audit logging, CSRF defense, and defensive headers.

> [!IMPORTANT]
> **Internship Compliance & Ethical Standards Notice:**
> In accordance with the internship task instructions, **no security controls are claimed to have been implemented, tested, or verified**. This document serves as a prospective architectural hardening plan and verification specification. All recommended controls represent design best practices, and all verification steps are non-destructive inspection procedures designed for engineering teams to execute during future deployment and testing phases. Never perform unauthorized automated attacks against external or production systems.

---

## 2. Prioritized Hardening Checklist Summary

| Priority | Control ID | Security Domain | Target Threat | Recommended Defense Mechanism |
| :---: | :---: | :--- | :--- | :--- |
| **P1** | **SEC-01** | **Password Hashing** | THR-09 (Weak Password Hashing) | Salted Argon2id, bcrypt (work factor $\ge 12$), or Werkzeug scrypt ($N=32768, r=8, p=1$) |
| **P1** | **SEC-02** | **SQL Injection Prevention** | THR-03 (SQL Injection) | SQLAlchemy ORM & Parameterized Queries |
| **P1** | **SEC-03** | **Authorization & RBAC** | THR-04 (Privilege Escalation to Admin) | Server-Side `@admin_required` Decorator (HTTP 403) |
| **P2** | **SEC-04** | **Login Rate Limiting** | THR-01 (Credential Stuffing / Brute Force) | Flask-Limiter endpoint limit (5 req/min per IP) + recommended failed-login tracking |
| **P2** | **SEC-05** | **Session Cookie Security** | THR-02 (Session Hijacking) | `HttpOnly`, `Secure`, `SameSite='Lax'` cookie flags & Session ID Rotation |
| **P2** | **SEC-06** | **HTTPS & TLS Enforcement** | THR-02 (In-Transit Sniffing) | TLS 1.3 + Strict-Transport-Security (HSTS) |
| **P3** | **SEC-07** | **Secrets Management** | THR-06 (Sensitive Info Disclosure) | `.env` storage + 256-bit entropy `SECRET_KEY` |
| **P3** | **SEC-08** | **HTTP Security Headers** | THR-02, THR-05, THR-06 (XSS, CSRF) | Flask-Talisman (CSP, X-Frame, Nosniff) |
| **P3** | **SEC-09** | **CSRF Defense** | THR-05 (CSRF on Admin Actions) | Flask-WTF Synchronizer Tokens |
| **P4** | **SEC-10** | **Audit Logging & Monitoring** | THR-08 (Missing Audit Logs) | Tamper-evident structured JSON logging |

---

## 3. Detailed Technical Controls & Implementation

---

### SEC-01: Modern Salted Password Hashing
- **Priority:** **Critical (P1)**
- **Mapped Threat:** `THR-09` (Information Disclosure / Weak Password Hashing)
- **Technical Concept:** A cryptographic hash is a one-way mathematical function. Modern password storage requires *adaptive, memory-hard* algorithms combined with a unique cryptographic *salt* (random bytes added to each password before hashing) to deter offline brute-force and rainbow table attacks.
  - **Argon2id:** Modern hybrid algorithm resistant to GPU and side-channel attacks.
  - **bcrypt:** Established adaptive algorithm; recommended work factor (cost) $\ge 12$.
  - **Werkzeug scrypt:** Memory-hard algorithm using parameters $N=32768, r=8, p=1$ (`scrypt:32768:8:1`) with per-user salts.

#### Implementation Recommendation (Python / Werkzeug / bcrypt)
```python
# Recommended: Use Werkzeug's secure scrypt hashing or bcrypt
from werkzeug.security import generate_password_hash, check_password_hash

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, plaintext_password: str) -> None:
        """Hashes password with automatic per-user salt and secure scrypt parameters."""
        if len(plaintext_password) > 128:
            raise ValueError("Password exceeds maximum allowable length (128 chars).")
        # Werkzeug generates a salted scrypt hash: N=32768, r=8, p=1
        self.password_hash = generate_password_hash(
            plaintext_password, 
            method='scrypt:32768:8:1'
        )

    def verify_password(self, plaintext_password: str) -> bool:
        """Constant-time verification to prevent timing attacks."""
        return check_password_hash(self.password_hash, plaintext_password)
```

#### Proposed Verification Step (For Future Testing)
1. **Database Inspection:** Run an administrative database query:
   ```sql
   SELECT id, username, password_hash FROM users LIMIT 3;
   ```
2. **Success Criteria:** Verify that the `password_hash` column contains algorithm-prefixed strings:
   - For Werkzeug scrypt: prefixed with `scrypt:32768:8:1$`
   - For bcrypt: prefixed with `$2b$12$`
   - For Argon2id: prefixed with `$argon2id$`
   Minimum string length must be $\ge 60$ characters. No plaintext or raw 32-character MD5 hashes must appear.
3. **Unit Test Procedure:** Run a Python test asserting that `verify_password("correct_password")` evaluates to `True` and `verify_password("incorrect_password")` evaluates to `False`.

---

### SEC-02: SQL Injection Prevention via Parameterized Queries
- **Priority:** **Critical (P1)**
- **Mapped Threat:** `THR-03` (Tampering / SQL Injection)
- **Technical Concept:** SQL injection occurs when untrusted user input is directly concatenated into a SQL statement, allowing input strings to alter query structure. Parameterized queries and Object-Relational Mappers (ORMs) separate SQL commands from data values, ensuring user input is treated strictly as literal data.

#### Implementation Recommendation (SQLAlchemy ORM)
```python
# RECOMMENDED: Using SQLAlchemy ORM (Automatically Parameterized)
user = User.query.filter_by(username=submitted_username).first()

# RECOMMENDED: When using raw SQL with DB-API / SQLite cursor
cursor.execute(
    "SELECT id, username, password_hash, is_admin FROM users WHERE username = ?",
    (submitted_username,)  # Passed as tuple parameter, NOT formatted string
)

# VULNERABLE PATTERN TO AVOID:
# cursor.execute(f"SELECT * FROM users WHERE username = '{submitted_username}'")
```

#### Proposed Verification Step (For Future Testing)
1. **Static Code Analysis:** Search the codebase for string-formatted query execution:
   ```bash
   git grep "execute(" | grep -E "f\"|%s|\.format\("
   ```
2. **Success Criteria:** Zero occurrences of raw string interpolation or formatting inside database query execution calls.
3. **Behavioral Test Procedure:** Submit a test username containing quotation marks (e.g., `test'user`). Verify that the application either rejects the input cleanly or stores the literal string without throwing a database syntax exception.

---

### SEC-03: Strict Role-Based Access Control (RBAC) on Admin Routes
- **Priority:** **Critical (P1)**
- **Mapped Threat:** `THR-04` (Elevation of Privilege / Privilege Escalation to Admin)
- **Technical Concept:** Broken Object-Level Authorization occurs when access control is enforced only on the client interface (e.g., hiding a navigation link) rather than validated by the server. Every privileged endpoint must programmatically verify that the authenticated identity possesses the necessary administrative role (`is_admin == True`).

#### Implementation Recommendation (Flask Decorator)
```python
from functools import wraps
from flask import abort, redirect, url_for
from flask_login import current_user, login_required

def admin_required(f):
    """Decorator ensuring that only authenticated users with admin privileges can access."""
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        # 1. Verify user is authenticated
        if not current_user.is_authenticated:
            return redirect(url_for('auth.login'))
        # 2. Verify server-side role attribute
        if not getattr(current_user, 'is_admin', False):
            # Return HTTP 403 Forbidden
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

# Applied to administrative routes
@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    return render_template('admin/dashboard.html')
```

#### Proposed Verification Step (For Future Testing)
1. **Manual Inspection via Browser:** Log in with standard user credentials (`is_admin = False`).
2. Type the administrative URL manually into the browser address bar: `http://localhost:5000/admin/dashboard`.
3. **Success Criteria:** The server responds with `HTTP 403 Forbidden` (or redirects with an unauthorized alert). No administrative controls or user management data are displayed.

---

### SEC-04: Login Rate Limiting & Brute-Force Protection
- **Priority:** **High (P2)**
- **Mapped Threat:** `THR-01` (Spoofing / Credential Stuffing & Brute Force)
- **Technical Concept:** Defending authentication endpoints against credential stuffing requires distinguishing between two distinct protective mechanisms:
  1. **Request-Based Endpoint Rate Limiting (via Flask-Limiter):** Restricts the total volume of HTTP requests that a specific client IP address can send to the `/login` route, regardless of whether requests succeed or fail.
  2. **Failed-Login Tracking & Account Lockout (Recommended Separate Logic):** Application-level logic that tracks consecutive authentication failures against a specific username or account. If repeated failures occur (e.g., 5 failed attempts within 15 minutes), the application locks the account or introduces progressive backoff delays.

#### Implementation Recommendation
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"  # Recommend Redis for multi-worker production setups
)

# Mechanism 1: Endpoint Request Rate Limiting via Flask-Limiter
# Limits total HTTP POST/GET requests to /login to 5 requests per minute per IP address
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    if request.method == 'POST':
        # Mechanism 2: Separate Application-Level Failed-Login Logic (Recommended)
        # Note: Flask-Limiter tracks overall request counts per IP.
        # A separate counter (e.g., in Redis or the user database) is recommended
        # to record consecutive failed attempts per username and trigger account lockout.
        pass
    return render_template('login.html')
```

#### Proposed Verification Step (For Future Testing)
1. **Endpoint Request-Limit Test Procedure:** Submit 6 consecutive POST requests with login form parameters from a single client IP to `/login` within a 60-second window:
   ```bash
   for i in {1..6}; do
     curl -i -X POST http://localhost:5000/login \
       -d "username=testuser&password=testpassword"
   done
   ```
2. **Success Criteria for Request Limiting:** The first 5 requests return normal HTTP responses (e.g., HTTP 200 or 302), and the 6th request submitted within the same minute is throttled by Flask-Limiter and returns `HTTP 429 Too Many Requests`.
3. **Separate Account Lockout Verification (Design Check):** When the separate failed-login tracking logic is implemented, test by submitting 5 failed login attempts for a specific username and verify that subsequent attempts for that username are rejected with an account lockout notice.

---

### SEC-05: Hardened Session Cookie Configuration
- **Priority:** **High (P2)**
- **Mapped Threat:** `THR-02` (Spoofing / Session Hijacking)
- **Technical Concept:** Flask stores session data in a cryptographically signed cookie within the browser's cookie store. Three security directives protect cookies:
  - `HttpOnly`: Restricts client-side scripts (`document.cookie`) from reading the cookie, mitigating stored XSS session theft.
  - `Secure`: Instructs browsers to transmit the cookie exclusively over encrypted HTTPS connections.
  - `SameSite='Lax'`: Restricts cookie sharing on cross-origin requests, providing defense against CSRF.

#### Implementation Recommendation (Flask Configuration)
```python
app.config.update(
    # Restricts JavaScript access to session cookies (anti-XSS)
    SESSION_COOKIE_HTTPONLY=True,
    # Transmits cookie ONLY over encrypted HTTPS
    SESSION_COOKIE_SECURE=True,
    # Restricts cross-origin cookie sharing (anti-CSRF)
    SESSION_COOKIE_SAMESITE='Lax',
    # Explicit session duration
    PERMANENT_SESSION_LIFETIME=1800,  # 30 minutes
)
```

#### Proposed Verification Step (For Future Testing)
1. **Browser Cookie Inspection:** Open Developer Tools (`F12`), navigate to **Application / Storage** $\rightarrow$ **Cookies** $\rightarrow$ select the local domain.
2. Inspect the `session` cookie row.
3. **Success Criteria:** 
   - `HttpOnly` flag is present (`True`).
   - `Secure` flag is present (`True`).
   - `SameSite` attribute is set to `Lax` or `Strict`.
4. Open the browser Console and execute `console.log(document.cookie)`. Verify that the session cookie is not exposed in the console output.

---

### SEC-06: HTTPS & Transport Layer Security (TLS 1.3) Enforcement
- **Priority:** **High (P2)**
- **Mapped Threat:** `THR-02` (Eavesdropping on Plaintext Traffic / Session Hijacking)
- **Technical Concept:** HTTPS encrypts all network traffic between the browser and the Flask application server, protecting credentials and session tokens from eavesdropping on untrusted networks. HTTP Strict Transport Security (HSTS) instructs compliant browsers to connect exclusively over HTTPS.

#### Implementation Recommendation (Flask / Reverse Proxy)
```python
from flask_talisman import Talisman

# Configure HTTPS redirect and HSTS header via Flask-Talisman
Talisman(
    app,
    force_https=True,
    strict_transport_security=True,
    strict_transport_security_max_age=31536000, # 1 Year
    strict_transport_security_include_subdomains=True
)
```

#### Proposed Verification Step (For Future Testing)
1. **Header Inspection:** Send a request to the unencrypted HTTP port:
   ```bash
   curl -i http://localhost:5000/login
   ```
2. **Success Criteria:** The server responds with `HTTP 301 Moved Permanently` redirecting to `https://...`, and subsequent HTTPS responses include:
   ```http
   Strict-Transport-Security: max-age=31536000; includeSubDomains
   ```

---

### SEC-07: Secrets Management & Environment Isolation
- **Priority:** **Medium (P3)**
- **Mapped Threat:** `THR-06` (Information Disclosure / Sensitive Secrets Leakage)
- **Technical Concept:** Hardcoding cryptographic keys, database passwords, or API credentials into source code risks exposure if repositories are committed to version control. Sensitive secrets must be loaded at runtime from environment variables.

#### Implementation Recommendation (Python `os` / `python-dotenv`)
```python
import os
from dotenv import load_dotenv

# Load environment variables from local .env file
load_dotenv()

SECRET_KEY = os.getenv("FLASK_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("CRITICAL: FLASK_SECRET_KEY environment variable is not set!")

app.config['SECRET_KEY'] = SECRET_KEY
app.config['DEBUG'] = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1")
```

#### `.gitignore` Configuration
```gitignore
# Exclude sensitive environment files and databases from Git
.env
.env.local
*.db
*.sqlite3
instance/
__pycache__/
```

#### Proposed Verification Step (For Future Testing)
1. **Entropy Generation Procedure:** Generate a 256-bit key in the terminal:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
2. Save this value to `.env` as `FLASK_SECRET_KEY=<value>`.
3. **Repository Audit:** Run `git status` and verify `.env` is ignored by Git.
4. Run `git grep -i "secret_key = " | grep -v "os.getenv"` to confirm no static keys remain in source files.

---

### SEC-08: Defensive HTTP Security Headers
- **Priority:** **Medium (P3)**
- **Mapped Threat:** `THR-02` (XSS Session Theft) & `THR-05` (Clickjacking / CSRF)
- **Technical Concept:** Security headers instruct web browsers to restrict resource loading and rendering behaviors:
  - `Content-Security-Policy (CSP)`: Defines approved sources of executable scripts.
  - `X-Frame-Options: DENY`: Prevents rendering inside iframes, mitigating clickjacking.
  - `X-Content-Type-Options: nosniff`: Prevents MIME-type confusion attacks.

#### Implementation Recommendation
```python
@app.after_request
def set_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "object-src 'none'; "
        "frame-ancestors 'none';"
    )
    return response
```

#### Proposed Verification Step (For Future Testing)
1. **Header Inspection:** Send a curl request to inspect response headers:
   ```bash
   curl -i http://localhost:5000/
   ```
2. **Success Criteria:** Verify that `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy` are present in the HTTP headers.

---

### SEC-09: Cross-Site Request Forgery (CSRF) Protection
- **Priority:** **Medium (P3)**
- **Mapped Threat:** `THR-05` (Tampering / CSRF on Admin Actions)
- **Technical Concept:** CSRF tricks an authenticated user's browser into submitting unauthorized requests. Synchronizer tokens embed a unique, unpredictable, server-validated token into state-changing HTML forms to ensure submissions originate intentionally from the application's own forms.

#### Implementation Recommendation (Flask-WTF)
```python
from flask_wtf.csrf import CSRFProtect

# Enable CSRF protection across state-changing HTTP methods
csrf = CSRFProtect(app)
```
In Jinja2 HTML templates:
```html
<form method="POST" action="/admin/users/delete/5">
    <!-- Embeds hidden synchronizer CSRF token -->
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}"/>
    <button type="submit" class="btn btn-danger">Delete User</button>
</form>
```

#### Proposed Verification Step (For Future Testing)
1. **Form Inspection:** Inspect HTML source for `<input type="hidden" name="csrf_token" value="...">`.
2. **Negative Test Procedure:** Submit a POST request with valid credentials but omitting the CSRF token:
   ```bash
   curl -i -X POST http://localhost:5000/login -d "username=admin&password=pwd"
   ```
3. **Success Criteria:** The server rejects the request with `HTTP 400 Bad Request` ("CSRF token missing or invalid").

---

### SEC-10: Structured Security Audit Logging
- **Priority:** **Defense-in-Depth (P4)**
- **Mapped Threat:** `THR-08` (Repudiation / Missing Audit Logs)
- **Technical Concept:** To support incident response and forensic investigations, the application should record structured, tamper-evident logs of security events without recording plaintext passwords.

#### Implementation Recommendation
```python
import logging
import json
from datetime import datetime, timezone

security_logger = logging.getLogger("security_audit")
security_logger.setLevel(logging.INFO)

def log_security_event(event_type: str, actor_id: str, client_ip: str, status: str, details: dict = None):
    """Logs security audit events in structured JSON format without credentials."""
    event_payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "actor_id": actor_id,
        "client_ip": client_ip,
        "status": status,
        "details": details or {}
    }
    security_logger.info(json.dumps(event_payload))
```

#### Proposed Verification Step (For Future Testing)
1. Simulate one successful and one failed authentication event.
2. Inspect the generated log entries in `security.log`.
3. **Success Criteria:** Confirm that JSON log records contain timestamps, actor IDs, client IPs, and status values, with **no plaintext passwords** recorded.

---

## 4. Verification & Testing Matrix

Use this matrix to track prospective controls during future implementation:

| Control ID | Security Control Name | Priority | Configured? | Verified? | Verification Command / Method |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **SEC-01** | Salted Password Hashing | P1 | [ ] | [ ] | Query DB: verify scrypt/bcrypt hash format |
| **SEC-02** | Parameterized SQL Queries | P1 | [ ] | [ ] | Code audit: verify SQLAlchemy ORM usage |
| **SEC-03** | Server-Side RBAC (`@admin_required`) | P1 | [ ] | [ ] | Standard user accesses `/admin` $\rightarrow$ Expect HTTP 403 |
| **SEC-04** | Login Rate Limiting | P2 | [ ] | [ ] | 6 POSTs in 1 min $\rightarrow$ Expect HTTP 429 on 6th request |
| **SEC-05** | Secure Session Cookies | P2 | [ ] | [ ] | Browser DevTools: `HttpOnly`, `Secure`, `SameSite=Lax` |
| **SEC-06** | HTTPS / TLS & HSTS | P2 | [ ] | [ ] | Curl HTTP $\rightarrow$ 301 redirect + HSTS header present |
| **SEC-07** | Secrets in `.env` & High Entropy | P3 | [ ] | [ ] | Verify `.env` in `.gitignore`; 256-bit secret key |
| **SEC-08** | Defensive HTTP Headers | P3 | [ ] | [ ] | Curl response: check CSP, X-Frame-Options, Nosniff |
| **SEC-09** | CSRF Token Validation | P3 | [ ] | [ ] | POST without CSRF token $\rightarrow$ Expect HTTP 400 |
| **SEC-10** | Structured Security Logging | P4 | [ ] | [ ] | Inspect `security.log`: JSON audit entries present |

---

## 5. Summary & Next Steps

This checklist outlines a prioritized series of security controls and non-destructive verification procedures designed for the reference Flask Secure Login System. If implemented and properly verified in future engineering phases, these proposed controls are intended to reduce the primary risks identified in the threat model. Security hardening is an ongoing defense-in-depth practice; no checklist can guarantee absolute security or full production readiness, and regular security audits, dependency updates, and penetration testing remain essential.
