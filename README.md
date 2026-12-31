# vuln-flask-lab

A **deliberately vulnerable** Flask application plus a full **VAPT report**
([REPORT.md](REPORT.md)) and a proof-of-concept exploit script
([exploit_poc.py](exploit_poc.py)).

The point of this project is to show the *whole* workflow of an application
security assessment: build/understand the target, find the bugs, write
exploits, score them (CVSS), and report them with remediation.

> ⚠️ **Lab use only.** This app is insecure on purpose. Run it on localhost.
> Never deploy it or expose it to a network.

## Vulnerabilities demonstrated

| Finding | OWASP | Severity |
|---------|-------|----------|
| SQL Injection (auth bypass) | A03 Injection | Critical |
| IDOR / BOLA (PII exposure) | A01 Broken Access Control | High |
| Reflected XSS | A03 Injection | Medium |
| Debug mode / verbose errors | A05 Security Misconfiguration | Medium |

Each vulnerable line in `app.py` is marked `# VULN:` with the secure fix beside it.

## Run it

```bash
pip install -r requirements.txt
python app.py                 # starts http://127.0.0.1:5000

# in another terminal:
python exploit_poc.py         # demonstrates every finding
```

## Files

```
app.py           # the vulnerable Flask app (vulns marked # VULN:)
exploit_poc.py   # PoC requests for each vulnerability
REPORT.md        # professional VAPT report (findings, CVSS, remediation)
```

## What I practised

- Identifying OWASP Top 10 classes in source and at runtime
- Writing working PoC exploits (SQLi auth bypass, XSS, IDOR enumeration)
- Severity scoring with CVSS 3.1 and clear remediation guidance
- Communicating findings in a client-ready report
