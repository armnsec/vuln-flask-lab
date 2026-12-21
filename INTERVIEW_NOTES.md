# Interview notes — vuln-flask-lab (READ THIS)

## One-line pitch
"I built an intentionally vulnerable Flask app, then wrote PoC exploits and a
CVSS-scored VAPT report for it — so it shows the full assessment workflow:
find, exploit, score, report, remediate."

## The four bugs, in your words
- **SQL Injection** (`/login`): input is string-formatted into the query, so
  `' OR '1'='1' --` bypasses the password check. Fix = parameterised queries.
- **IDOR / BOLA** (`/profile/<id>`): no auth and no ownership check, so changing
  the id reads anyone's data (even SSNs). Fix = authorise per object.
- **Reflected XSS** (`/search?q=`): the query is echoed into HTML unescaped, so
  `<script>` runs. Fix = output encoding + CSP.
- **Misconfiguration**: `debug=True` leaks stack traces / the Werkzeug debugger.

## Likely questions
- *Difference between SQLi and XSS?* SQLi targets the database (server-side,
  injection into a query); XSS targets other users' browsers (client-side,
  injection into HTML/JS).
- *Stored vs reflected XSS?* Reflected = payload comes from the request and is
  echoed back immediately; stored = payload is saved (e.g. in DB) and served to
  other users later.
- *What is BOLA and why is it #1 in the API Top 10?* Broken Object Level
  Authorisation — the server doesn't check you're allowed to access *this*
  object. It's everywhere because devs check authentication but forget
  per-object authorisation.
- *How would you fix the SQLi without breaking the feature?* Parameterised query
  + hashed passwords; show the exact two-line change.
- *How did you score CVSS 9.8 for the SQLi?* Network, low complexity, no privs,
  no user interaction, high C/I/A impact.

## Do before interviews
- Actually run `app.py` + `exploit_poc.py` once and watch each PoC fire.
- Try fixing ONE bug on a branch (e.g. parameterise the login query) and commit
  it — "here's the vuln and here's my fix" is a great thing to show.
