# Penetration test report

| | |
|---|---|
| Tester | Luke Zolotarev, owner of CertTailor |
| Date | December 27, 2026 |
| Target | A private local copy of the site, running the same server code. No real customers, email or money |
| Method | Direct HTTP requests with curl from PowerShell. Claude Code prepared the test commands, and I ran them |
| Result | 10 attacks, all stopped. No vulnerabilities found in these tests |

## Results
| # | Attack | Weakness tested | Expected | Got |
|---|---|---|---|---|
| 1 | Looked for an admin page, Git files and server source code | Forced browsing (CWE-425) | 404 | 404 on all four paths |
| 2 | Asked for paid questions without signing in | Missing authentication (CWE-306) | 401 | 401 |
| 3 | Asked for paid questions with a made-up session cookie | Improper authentication (CWE-287) | 401 | 401 |
| 4 | Sent a fake message to the payment webhook with a current time and a forged signature | Improper signature check (CWE-347) | 400 | 400, "Bad signature." |
| 5 | Sent a sign-out request that claimed to come from another website | Cross-site request forgery (CWE-352) | 403 | 403, "Not allowed." |
| 6 | Guessed a sign-in code five times, then tried the real code | Brute force (CWE-307) | 401 every time | 401 six times. The real code was refused too |
| 7 | Signed in, then opened an exam that account hadn't bought | Broken access control (CWE-862) | 403 | 403, "This exam is not in your plan." |
| 8 | Sent a checkout request with a price of 1 and a quantity of -1 | Parameter tampering (CWE-472) | Fake values ignored | 200 with a normal checkout. The fake values were ignored |
| 9 | Checked whether scripts could read the session cookie | Cookie without HttpOnly (CWE-1004) | HttpOnly and Secure set | Both set |
| 10 | Sent a database command and a script as an email address | SQL injection (CWE-89) and XSS (CWE-79) | 400 | 400 for both |

## Evidence
Attacks 1 to 5, in my terminal:

![Terminal showing the five attacks and the server's answers: 404, 401, 401, 400 and 403](images/pentest-terminal.png)

Attacks 6 to 10, from the saved output of my run. The picture starts at the last step of attack 6, and the full text is below it:

![Saved output from the end of attack 6 through attack 10: 401 for the real code after five wrong guesses, 403 for an exam not bought, a normal checkout for the fake price, an HttpOnly cookie, and 400 for both injections](images/pentest-results.png)

<details>
<summary>The same output as text</summary>

```text
Attacks 6 to 10, run on December 27, 2026, 3:47 PM against the practice copy

6. Guess a sign-in code (brute force)
  sent: /api/login/start {"email":"luke@example.com"}
  answer: {"ok":true} 200
  guess 11111111
  answer: 401
  guess 22222222
  answer: 401
  guess 33333333
  answer: 401
  guess 44444444
  answer: 401
  guess 55555555
  answer: 401
  sent: /api/login/finish {"email":"luke@example.com","code":"(real code)"}
  answer: {"error":"That code is wrong or has expired. Use the newest code in this same browser, or ask for a new one."} 401
  Expected: 401 every time, even for the real code.
  sent: /api/login/start {"email":"luke@example.com"}
  answer: {"ok":true} 200
  sent: /api/login/finish {"email":"luke@example.com","code":"(real code)"}
  answer: {"ok":true} 200

7. Open an exam you did not buy (broken access control)
  sent: /api/bank/cissp 
  answer: {"error":"This exam is not in your plan."} 403
  Expected: 403.

8. Set the price to 1 and the quantity to -1 (tampering)
  sent: /api/checkout {"plan":"single","exam":"cissp","price":1,"quantity":-1}
  answer: {"url":"http://localhost:8791/stand-in-checkout?id=cs_test_3716f64f-9aa8-4822-8d51-71b4b255b0da"} 200
  Expected: 200 and a normal checkout link. Your numbers are ignored.

9. Can a script read the sign-in cookie? (cookie theft)
  cookie: __Host-session, HttpOnly: True, Secure: TRUE
  Expected: HttpOnly True. Browsers hide such cookies from scripts.

10. Send a database command and a script as an email (SQL injection and XSS)
  sent: /api/login/start {"email":"a'; DROP TABLE users;--@example.com"}
  answer: {"error":"Enter a full email address, like name@example.com."} 400
  sent: /api/login/start {"email":"<script>alert(1)</script>@example.com"}
  answer: {"error":"Enter a full email address, like name@example.com."} 400
  Expected: 400 twice.
```

</details>

## Why each attack failed
1. **Forced browsing:** only allowlisted files are public, and unknown paths all give the same answer.
2. **No sign-in:** the server checks for a session before it looks up any questions.
3. **Fake cookie:** the server stores a keyed hash of each real session token. A made-up token matches nothing.
4. **Forged payment:** a valid signature needs the webhook secret, which only Stripe and the server have.
5. **Cross-site request:** changes are accepted only when the `Origin` header is the site's own address.
6. **Brute force:** a code allows five tries, and each try is counted before the code is checked. After that, even the right code is dead.
7. **Broken access control:** signing in proves who you are (authentication). The server checks separately what you own (authorization).
8. **Price tampering:** the browser only names a plan. The server chooses the price and always uses a quantity of one. The reply doesn't show the price, so an [automated test](https://github.com/lukezolotarev/certtailor-security/blob/00a429757347d9b618ac0382eafe4deac0a7d170/server/test/attack.test.js#L114-L123) checks what the server sends to Stripe.
9. **Cookie theft:** `HttpOnly` hides the session cookie from scripts, and `Secure` keeps it off unencrypted connections.
10. **Injection:** the input rules refuse these addresses. Behind them, every query uses bound values, so text is never run as a command.

## Limits
This was a test of my own site, not an independent audit. It covers the attacks listed here.
