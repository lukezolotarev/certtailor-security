# CertTailor: cybersecurity exam prep, built to be secure

[![Attack tests](https://github.com/lukezolotarev/certtailor-security/actions/workflows/tests.yml/badge.svg)](https://github.com/lukezolotarev/certtailor-security/actions/workflows/tests.yml)

[CertTailor](https://certtailor.com) is a live cybersecurity exam prep site. It helps people study for 16 cybersecurity and IT certification exams, including Security+, CySA+, PenTest+, CISSP and CCNA. This repository holds its backend, the tests that attack it, and the security write-up.

**I led the security. [Claude Code](https://claude.com/claude-code), an AI coding assistant, wrote the code.**

[Visit the site](https://certtailor.com) | [Security write-up](docs/security.md) | [Penetration test report](docs/penetration-test.md) | [Attack tests](server/test/attack.test.js) | [Server code](server/src/index.js)

## Who did what
| Security: Luke Zolotarev | Code: Claude Code |
|---|---|
| Set the security requirements | Wrote the server to meet them |
| Set the list of attacks it had to survive | Wrote the attack tests and ran them |
| Ran 10 attacks against a private copy and reported the results | Prepared the attack commands |
| Ordered repeated security reviews and had the problems fixed | Ran the reviews and wrote the fixes |
| Controlled the secret keys, the accounts and the decision to go live | Prepared the settings and the launch steps |

I'm a cybersecurity student and the owner of CertTailor. My part is in the security rules, the launch steps, the testing and the attack list below.

## Security rules I set
| My rule | Security principle | How the project enforces it |
|---|---|---|
| Nothing in the browser may unlock paid content. I had the old `?paid=1` unlock removed | Never trust the client | The server checks ownership on every request for paid questions |
| Paid access opens only after Stripe confirms the payment | Server-side authorization, fail closed | Only a webhook with a valid HMAC-SHA-256 signature, less than five minutes old, can grant access |
| Only the site and 20 preview questions per exam may be public | Allowlisting (default deny) | A build script copies named files only, and stops if a paid question gets in |
| Prove that private files can't be reached | Verification | 162 private files and 60 path tricks were tried against the public build. None got through |
| The full question banks and drafts stay private | Data classification | Banks live in a private database, and the main repository is private |
| Stripe test mode first, live payments last | Environment separation | The server refuses to start if live and test settings are mixed |
| Secret keys never go in the code | Secrets management | Keys are stored as encrypted Cloudflare secrets. I entered the live ones myself |

### What I did for launch
- Turned on two-step sign-in for the Cloudflare account that controls the domain, server and database
- Entered the live Stripe, email and webhook keys, and deleted an email key that was no longer needed
- Tested the live site as a customer: signed in with a real code, paid with a real card, and confirmed the exam opened
- Had the payment refunded, which closed the access again without anyone touching the database
- Gave the go-ahead for launch after the attack tests passed

## What the site offers
![CertTailor home page with a Security+ study guide, practice questions and a day-by-day study plan](docs/images/home.png)

- Practice questions and timed practice exams, with an explanation for each answer
- Performance-based questions (PBQs): read logs, trace attacks and build firewall rules
- Study guides that follow each exam's published topics
- A day-by-day study plan built around the exam date

| Practice question with its explanation | PBQ: trace an outbreak across a network |
|---|---|
| ![A Security+ practice question answered correctly, with the explanation below](docs/images/question.png) | ![A network map where the student reads each device's log to find where an attack began](docs/images/pbq-network.png) |
| **PBQ: build least-privilege firewall rules** | **Security+ study guide** |
| ![A drag-and-drop task to choose firewall rules for a public web server](docs/images/pbq-firewall.png) | ![The Security+ study guide with exam domains and their weights](docs/images/study-guide.png) |

The question banks and the rest of the site are private.

## Penetration testing, hardening and monitoring
**Penetration testing.** I directed repeated AI-assisted attack testing of my own site, against the code and from outside on the live site. It covered sign-in, access control, payments, injection, session theft and request floods. The latest outside check tried forged payment messages, fake sessions, hidden files, path tricks, cross-site requests and old TLS versions. All were refused.

I also attacked a private copy of the site myself, with 10 tests: forced browsing, missing sign-in, a fake session, webhook forgery, cross-site requests, brute force, broken access control, price tampering, cookie theft and injection. The site stopped all ten. Read my [penetration test report](docs/penetration-test.md).

![My terminal during the first five attacks, with the server refusing each one](docs/images/pentest-terminal.png)

**Backend security improvements.** Problems the testing found, now fixed:

| Found | Fixed |
|---|---|
| Someone could pay after deleting their account and get no access | Open checkouts are closed first, and a payment for a deleted account is stopped |
| A second charge was possible while Stripe's message was late | A new purchase is refused until the first one is settled |
| A subscription could stay open after a refund | A refund now cancels it in Stripe |
| Stripe could retry the card of someone who canceled while a payment was failing | Canceling now stops the retries |

**Continuous monitoring.** I own the alerts for the live site. Every hour the server checks itself for unsafe settings, 100 or more wrong sign-in codes in a day, unusual numbers of code requests, and accounts downloading far more than studying needs, and emails me when something looks wrong. It also compares Stripe's paid checkouts with the access it gave, so a customer who paid and got nothing is noticed. Other alerts cover failing sign-in emails, page errors and the hourly check itself stopping. Security events are logged for a year.

## Attacks I required it to survive
I set these as launch requirements. Each one is in the [test file](server/test/attack.test.js).

| Attack | Weakness | What stops it | Result |
|---|---|---|---|
| Open `/admin` or another hidden address | Forced browsing (CWE-425) | No admin page exists, and unknown paths look the same | 404 |
| Open an exam or account that isn't yours | Broken access control, IDOR (CWE-639) | The user comes from the session, never from the request | Refused |
| Send `price: 1` or `quantity: -1` | Parameter tampering (CWE-472) | The server picks the price and quantity | Ignored |
| Forge a "payment complete" message | Improper signature check (CWE-347) | HMAC-SHA-256 signature and time limit | 400 |
| Send one real payment message 100 times | Replay (CWE-294) | Each event ID is saved once, in the same step as its effect | Counts once |
| Add `role: admin` at sign-up | Mass assignment (CWE-915) | Extra fields are never read | Ignored |
| Guess a sign-in code | Brute force (CWE-307) | Five tries, counted before the code is checked | Even the right code is refused after that |
| Put a script in a text field | Cross-site scripting (CWE-79) | Strict input rules, escaped output and a CSP | 400 |
| Put a database command in a text field | SQL injection (CWE-89) | Bound values in every query | 400 |

No outside company has tested the server.

## Security in this project
| 46 threats | 82 attack tests | 0 passwords stored | 0 card numbers stored | 0 runtime dependencies |
|---|---|---|---|---|
| Each written down with its defense in [docs/security.md](docs/security.md) | Run on every push | Sign-in uses one-time codes | Stripe handles cards | Less outside code to trust |

### Every request passes through layers
```mermaid
flowchart TD
  A[Request] --> B[HTTPS and Cloudflare]
  B --> C[Origin and cross-site checks]
  C --> D[Flood limit per address]
  D --> E[Session check]
  E --> F[Does this account own this exam?]
  F --> G[Download limit and log]
  G --> H[Paid questions]
```
A request that fails a check stops there.

### What protects each part
**Accounts**
- 8-digit codes that work once, for 10 minutes, only in the browser that asked, with five tries
- Tries counted before a code is checked, so parallel guessing doesn't help
- `__Host-`, `HttpOnly`, `Secure` and `SameSite` cookies, five devices at most, and sign out everywhere
- Codes, session tokens and network addresses stored only as HMAC-SHA-256 hashes
- The same answer whether or not an account exists

**Payments**
- Access only from a signed Stripe message less than five minutes old
- Each event counts once, even when it is sent 100 times or out of order
- The browser names a plan, and the server picks the price
- Refunds and disputes close access

**Website**
- A strict Content Security Policy that starts from "block everything"
- HTTPS enforced (HSTS), and TLS 1.0 and 1.1 refused
- Framing blocked, and camera, microphone and location turned off
- Requests from other websites refused, even reads

**Abuse and bots**
- Cloudflare Turnstile at sign-in
- Limits per address, network, person and account
- Junk requests designed to add no database writes

**Safe operation**
- The server refuses to run with missing keys or mixed live and test settings
- Visitors see plain errors. Details go to a private log without email addresses
- Only a small public folder is hosted, and the build stops if a paid question gets in
- DNSSEC on the domain, and SPF, DKIM and DMARC on email

### How it maps to the OWASP Top 10 (2021)
This is a self-assessment, not a certification.

| Risk | Defense here |
|---|---|
| A01 Broken access control | Ownership checked on the server for every request |
| A02 Cryptographic failures | HTTPS only, keyed hashes, and no passwords or cards to lose |
| A03 Injection | Bound values in every query, escaped text and a strict CSP |
| A04 Insecure design | Written threat list, with limits built into each flow |
| A05 Security misconfiguration | Setup check that stops the server, and strict headers |
| A06 Vulnerable and outdated components | No runtime dependencies, `npm audit` on every push, and Dependabot |
| A07 Authentication failures | One-time codes, attempt limits and short sessions |
| A08 Data integrity failures | Signed webhooks and a dependency lockfile |
| A09 Logging and monitoring failures | Event log, hourly checks, and alerts for failed emails, payments and page errors |
| A10 Server-side request forgery | The server only calls fixed addresses, never one a visitor supplies |

## How it's built
| Part | Technology |
|---|---|
| Server | JavaScript on Cloudflare Workers, with no runtime dependencies |
| Database | Cloudflare D1 (SQLite) |
| Payments | Stripe Checkout with signed webhooks. The server never sees a card number |
| Sign-in | One-time email codes, sent through Resend |
| Bot protection | Cloudflare Turnstile and rate limits |
| Tests | Node's built-in test runner, run on every push with GitHub Actions |
| Code scanning | CodeQL on every push and once a week, and Dependabot for updates |
| Pipeline | GitHub Actions pinned to exact commits, with read-only access by default |

## Run the attack tests
82 tests cover fake payments, 100 copies of one event, parallel code guessing, refunds in the wrong order, request floods, owner alerts and more. Use Node 24 or later.

```
cd server
npm ci
node --test test/attack.test.js
```

Set `RUNTIME=cloudflare` to run them in Cloudflare's own local runtime. Some tests need Node and are skipped there.

## Reporting a problem
See [SECURITY.md](SECURITY.md). Please email support@certtailor.com instead of opening an issue.

Copyright 2026 Luke Zolotarev. All rights reserved. The code is here to read, not to reuse.
