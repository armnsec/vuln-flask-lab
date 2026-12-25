# VAPT Report — vuln-flask-lab

**Assessment type:** Grey-box web application penetration test
**Target:** vuln-flask-lab (local Flask application, `http://127.0.0.1:5000`)
**Tester:** Mohd Arman Chaudhary
**Standard:** OWASP Top 10 (2021), OWASP WSTG

> Lab exercise against an application I built to be intentionally vulnerable,
> to practise discovery, exploitation and reporting.

## Executive summary

Four vulnerabilities were identified: one **Critical**, one **High** and
two Medium. An
unauthenticated attacker can bypass login via SQL injection and read every
user's sensitive data (including SSNs) through an insecure direct object
reference. Reflected XSS and a verbose-error/debug misconfiguration were also
found.

| # | Finding | Severity | CVSS 3.1 | OWASP |
|---|---------|----------|----------|-------|
| 1 | SQL Injection (authentication bypass) | Critical | 9.8 | A03 Injection |
| 2 | IDOR / BOLA — sensitive data exposure | High | 7.5 | A01 Broken Access Control |
| 3 | Reflected Cross-Site Scripting (XSS) | Medium | 6.1 | A03 Injection |
| 4 | Security misconfiguration (debug + verbose errors) | Medium | 5.3 | A05 Security Misconfiguration |

---

## 1. SQL Injection — authentication bypass (Critical, CVSS 9.8)

**Endpoint:** `POST /login`

**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

**Scoring note:** The proof of concept shows the login bypass. High integrity and
availability impact are a reasonable worst case for logging in as any user,
including admin. This lab has no write features, so they were not demonstrated.

**Description:** The `username`/`password` fields are concatenated directly into
a SQL query, so input can alter the query logic.

**Proof of concept:**
```
POST /login
username=' OR '1'='1' -- &password=x
→ 200 OK  {"status":"ok","user":{"id":1,"username":"alice"}}
```
The injected `OR '1'='1'` makes the WHERE clause always true and `--` comments
out the password check, logging in as the first user without valid credentials.

**Impact:** Full authentication bypass; with UNION-based injection the whole
database (credentials, SSNs) is readable.

**Remediation:** Use parameterised queries:
```python
db.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
```
Also hash passwords (bcrypt/argon2) instead of storing plaintext.

---

## 2. IDOR / BOLA — sensitive data exposure (High, CVSS 7.5)

**Endpoint:** `GET /profile/<id>`

**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**Description:** Any user id can be requested with no authentication or
ownership check, and the response includes the SSN.

**Proof of concept:**
```
GET /profile/1 → {"id":1,"username":"alice","ssn":"111-11-1111"}
GET /profile/2 → {"id":2,"username":"bob","ssn":"222-22-2222"}
GET /profile/3 → {"id":3,"username":"admin","ssn":"000-00-0000"}
```

**Impact:** Enumerating ids harvests every user's PII.

**Remediation:** Require authentication; check the session user owns the
resource (or is admin) before returning it; never expose sensitive fields like
SSN in API responses.

---

## 3. Reflected XSS (Medium, CVSS 6.1)

**Endpoint:** `GET /search?q=`

**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`

**Description:** The `q` parameter is echoed into the HTML response without
output encoding.

**Proof of concept:** `GET /search?q=<script>alert(1)</script>` — the script is
reflected and executes in the victim's browser.

**Impact:** Session theft, phishing, or actions performed as the victim.

**Remediation:** Return JSON, or HTML-escape output (`markupsafe.escape`), and
set a `Content-Security-Policy` header.

---

## 4. Security misconfiguration — debug mode / verbose errors (Medium, CVSS 5.3)

**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

**Description:** The app runs with `debug=True`, exposing the Werkzeug
interactive debugger and stack traces on errors. A single `'` as the login
username is enough to return a full traceback.

**Impact:** Information disclosure (paths, library versions, code) that aids
further attacks; the debugger can allow remote code execution if the PIN is
obtained.

**Remediation:** Run with `debug=False` in any non-local environment; return
generic error messages and log details server-side.

---

## Remediation priority

1. Fix the SQL injection (parameterised queries) — critical path.
2. Add authentication + object-level authorisation to `/profile`.
3. Encode output / add CSP for XSS.
4. Disable debug mode.
