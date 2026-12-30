# How CertTailor protects its customers and its content

Security requirements and decisions: Luke Zolotarev. Code, tests and AI-assisted reviews: Claude Code.

This describes the server in this repository, which runs at [certtailor.com](https://certtailor.com) and takes real payments.

## What it protects
1. Customers' money: no double charges, no charge without access, and always a way to cancel.
2. Customers' accounts and email addresses.
3. The paid question banks.

## How it's built
| Part | What it does | What it can't do |
|---|---|---|
| Browser (`app.js`) | Draws pages and saves progress on the device | Unlock anything. Changing it only changes what is drawn |
| `public/` | The only folder that is hosted. It holds the site and 20 preview questions per exam | It has no full banks. The build stops if it finds one |
| Server (`server/src/index.js`) | Sign-in, access checks, Stripe | It has no admin page that changes anything. One account can read visitor totals and download the email list |
| Database (Cloudflare D1) | Accounts, purchases, full banks, the email list, daily visit totals | It has no passwords, card numbers, sign-in codes or session tokens |
| Stripe | Takes the payment and stores the card | It is trusted only through signed messages |

## Threats and defenses

### Sign-in
| Threat | Defense |
|---|---|
| Stolen or reused passwords | There are no passwords. Sign-in uses an 8-digit code that works once, for 10 minutes |
| Guessing a code | Five tries per code. Tries are counted in one database step before checking, so parallel guesses don't help |
| A code is seen over a shoulder or found in an inbox | The code only works in the browser that asked for it (a secret `HttpOnly` cookie), once, for 10 minutes |
| Someone tricks a customer into reading out a code | Every email says CertTailor never asks for the code. A caller who asked for the code in their own browser can still get in this way, which one-time codes alone can't prevent |
| A stranger locks out a customer by asking for codes | Each browser has its own code. One network can ask for 5 codes an hour for one person. That limit is checked first, so asking a sixth time uses up nothing the whole network shares |
| A stranger blocks sign-in for everyone on a school or office network | Only a wrong code from a browser that really asked for one counts toward the network's limit on wrong codes. Junk codes aren't counted, and the right code works even when that limit is full. A few limits are still shared |
| Scripts use up the email allowance | Limits per address, per network and per person, plus Cloudflare Turnstile. Tricks like name+1 or extra dots in a Gmail address count as the same person. The live site refuses to start without Turnstile |
| Finding out who has an account | The answer is the same whether or not the account exists |
| A leaked database | Codes, session tokens and network addresses are stored only as keyed hashes (HMAC-SHA-256). The key isn't in the database |
| A stolen session | Cookies are `__Host-`, `HttpOnly`, `Secure` and `SameSite`, and a look-alike cookie name is ignored. Five devices at most, and customers can sign out everywhere. A sign-in ends after 14 days without use, and after 30 days in any case |
| A stolen session deletes the account | Deleting needs a sign-in from the last hour, so an old stolen session can't do it. Ten tries an hour at most |
| Look-alike or invisible letters in an email address | Only plain characters are accepted, so one address can't pass for another |
| Another website acting for a customer | Every change must come from the site's own address, and the cookie rules back that up. Requests that a browser marks as coming from another site are refused, even reads |

### Payments
| Threat | Defense |
|---|---|
| Faking a payment | Access comes only from a Stripe message with a valid signature that is less than five minutes old |
| Flooding the payment address with junk | A message without a fresh, well-formed signature is dropped before its body is read |
| Changing the price or quantity | The browser names a plan. The server chooses the price |
| The same message sent many times | Each event id is saved once, in the same step as its effect |
| Messages out of order | Newer events win, a deleted subscription stays closed, and a refund that arrives before its purchase still counts. If a refund or dispute arrives before its subscription, Stripe is asked to send it again for up to a day. After that the owner gets an email. An old message about a subscription that has ended changes nothing and raises no alarm |
| Paying twice from two tabs | One checkout page per customer. Opening a new one closes the old one in Stripe first |
| Paying again right after paying | Until Stripe confirms the first payment, a second checkout is refused |
| A canceled, unpaid subscription charges the card later | If a customer cancels while a payment is failing, the subscription ends in Stripe right away, so the card isn't tried again. The same check runs before a new checkout and before the account is deleted |
| Stripe, the email service or the human check stops answering | The server gives up after 12 seconds, tells the customer to try again, and unlocks the checkout |
| Paying after deleting the account | The open checkout page is closed before the account is deleted. If a payment still slips through, the subscription is canceled and the owner gets an email |
| Keeping access after a refund or dispute | Access ends when the whole payment is refunded or a dispute opens, and that subscription is canceled in Stripe. A partial refund changes nothing. A first try that was never paid isn't saved, so it can't be mistaken for a second subscription |
| Losing access over a bank's question | Inquiries change nothing. Winning a dispute opens a one-time purchase again. A subscription stays canceled, and the owner gets an email to decide |
| Strangers use Stripe's public test cards on the test site | Until launch, only listed tester addresses can ask for a sign-in code. The server refuses to run as a test site that is open to everyone |
| Test purchases on the live site | Each purchase records test or live mode, and only the matching mode counts |

### Content and pages
| Threat | Defense |
|---|---|
| Downloading paid questions | The server checks access on every request. The public files hold 20 free questions per exam and nothing else from the banks |
| Copying by a paying customer | 30 downloads an hour and 120 a day, and each one is logged so a leak can be traced. This slows copying but can't stop it. The owner gets an email when an account reaches the daily limit |
| Script injection | Text is escaped, saved progress is cleaned when loaded, and the Content Security Policy blocks scripts that aren't ours or Turnstile's |
| Database injection | Every query uses bound values |
| Clickjacking | Framing is blocked |
| A shared computer | Signing out clears paid questions in every open tab, with a choice to clear progress too |
| Using up the database's daily writes | Once a limit is reached, more requests add nothing to its count. Junk sign-in codes write nothing at all |
| Running out of sign-in emails | One address can ask for 30 codes an hour, and one network for 60 a day. The owner gets a warning as soon as the 70th code of the day is asked for, used or not, while there are still emails left to send it. If the emails do run out, customers are told that codes can't be sent right now |
| Errors that reveal details | Visitors see one plain sentence. Details go to a private log that Cloudflare keeps for a few days. It holds no email addresses |
| Test settings on the live site | The server checks its setup and refuses to run |
| Floods of requests | An address that sends more than about 120 requests a minute is turned away before the database is used. Pages are plain files, so they open without the server |
| An attack nobody notices | Every hour the server looks for bad settings, 100 or more wrong codes in a day, 70 or more codes asked for in a day, and accounts at the daily download limit. It emails the owner once a day about each |
| Something breaks and nobody notices | The owner gets an email, once a day at most for each, when sign-in emails fail, a customer paid but has no access, Stripe refuses the server's key, a page shows an error, or the hourly check stops running. If the email service itself is down, the alert can go through Cloudflare instead, once a backup address is set |

### Email list and visitor counts
| Threat | Defense |
|---|---|
| Signing up a stranger | The address joins only after a button is pressed on a page from the emailed link. Opening the link isn't enough, because some mail programs open links by themselves. One person gets two of these emails a day at most |
| Using up the sign-in emails | Confirmation emails stop at 25 a day. The rest wait for the next hourly check |
| Finding out who is on the list | The answer is the same either way |
| A stranger opens the stats or the list | Only the account in `OWNER_EMAIL` can, with a sign-in from the last day, or the last hour for the list. Everyone else gets "Not found". Each download is logged |
| A formula hidden in a downloaded address | Addresses that start like a spreadsheet formula can't join |
| Fake visits use up the database's daily writes | 20 messages a minute per address, 8,000 a day in all, and a few rows for each. After that only the counting stops |
| Counting becomes tracking | Visits are saved only as daily totals: no cookie, visitor number or network address. Browsers that ask not to be tracked are left out. A new account or mailing list sign-up also keeps where it came from, such as TikTok, until the person deletes the account or unsubscribes |

## Tests
`server/test/attack.test.js` attacks the real server code with 82 tests: fake payments, 100 copies of one event, parallel code guesses, refunds in the wrong order, request floods, and more.
- In Node: every test runs.
- In Cloudflare's own local runtime (`RUNTIME=cloudflare`): 58 run. The other 24 need Node and are skipped.

```
cd server
node --test test/attack.test.js
```

## Reviews
The server and the site each had a separate AI-assisted review on December 26, 2026. No outside company has tested it. The published site carries a `security.txt` that says where to report a problem.
- **Server review:** 12 findings, all with a code change or a limit now in place. The most serious was that someone could pay after deleting their account and be charged with no access.
- **Site review:** 9 findings, and no way to unlock paid content or run a script. Fixed: sign-out in other tabs, saved progress, broken links, stricter style rules and `.gitignore`. Still open: inline styles and Google's fonts.
- **Attack test of the server:** 8 confirmed problems, each now with a code change and a test. The worst were a second charge while Stripe's message was late, and a subscription that stayed open after a refund.
- **Second attack test and launch rehearsal (December 27, 2026):** four AI-assisted reviewers attacked sign-in, payments, the pages and the launch steps. No way to open paid questions, act as another customer or run a script was found. The most serious finding was that Stripe could still charge someone who canceled while a payment was failing. That and seven smaller ones now have a code change and a test, and wrong sentences on this page and in the incident plan were corrected.

## Known limits
- A paying customer can copy the questions they paid for. Any site that shows questions has this limit.
- Someone who talks a customer into reading out a code can sign in as them. One-time codes can't stop this trick.
- Anyone who can read a customer's inbox can sign in as them.
- Visit counts can be faked, so they are only a guide. Purchases and accounts can't be faked this way.
- Page elements may still carry their own inline styles. Inline scripts and style blocks are not allowed.
- No outside company has tested this server.
