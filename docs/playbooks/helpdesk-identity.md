# Help desk identity verification

The help desk is the shortest way into an organisation. Whoever can get a password reset, an MFA reset or a new device enrolled for someone else's account owns that account, and every control behind it. This is how the group tracked as Scattered Spider worked: they gathered names and personal details, then phoned help desks posing as employees and had passwords reset and MFA moved to devices they controlled ([CISA AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a), updated July 2025). After the 2025 attacks on UK retailers, the NCSC told organisations to "review helpdesk password reset processes, including how the helpdesk authenticates staff members credentials before resetting passwords, especially those with escalated privileges" ([NCSC](https://www.ncsc.gov.uk/blog-post/incidents-impacting-retailers)).

Cheap voice cloning and real-time video deepfakes remove the last informal check, "I know her voice". The FBI warns that AI-generated voices can sound almost identical to the real person and advises verifying anyone who calls by calling back on a number you found yourself ([IC3 I-051525-PSA](https://www.ic3.gov/PSA/2025/PSA250515)).

## The rule

**What the caller says, sounds like or looks like is never the verification.** Caller ID, the voice, a face on video, an employee number, a date of birth, a manager's name and the last four digits of anything are all known or fakeable. Verification is something the real person can do and the impostor cannot:

| Method | Strength | Notes |
|---|---|---|
| Approve a push or passkey prompt on a device already registered to the account | strong | Only if the device is not the thing being reset. Use number matching or a passkey, not a plain "Approve" button |
| In person, with photo ID checked against the HR record | strong | Best for privileged accounts and executives |
| Call-back to the number in the directory or HR system, see [callback.md](callback.md) | good | Never to a number the caller gives. A SIM-swapped phone defeats it, so combine with manager approval for privileged accounts |
| Manager approval through a separate channel the manager initiates | good | The manager confirms by calling the help desk back, not by replying to a forwarded message |
| A code sent to the registered work mailbox or chat account and read back | moderate | Fails if that mailbox is already taken over. Not for MFA resets |
| Knowledge questions, employee ID, personal details | none | Found on social media, in data breaches and by asking around. Do not use |

## Tiers

Decide in advance which actions need which checks. A suggested starting point:

| Request | Minimum verification |
|---|---|
| Unlock an account (no credential change), general questions | One good method |
| Password reset, standard user | Push or passkey approval on a registered device, **or** call-back to the directory number |
| MFA reset, new authenticator, new phone, new device enrolment, recovery codes | Two independent methods, one of them strong (in person, registered device) **plus** manager approval. A waiting period of a few hours is cheap protection |
| Any of the above for administrators, finance, HR, executives and the help desk itself | In person or a video call **plus** call-back **plus** approval by a second help desk agent or the security lead. No same-call resets |
| Changes to email forwarding, mailbox delegation, payroll bank details | Not a help desk task. Route to the owner of the process ([payment-change.md](payment-change.md)) |

Executives get the strictest tier, not the most lenient. They are the people attackers impersonate first.

## What the help desk never does without the procedure

- Reset a password and read it out, or send it to an address the caller gives.
- Reset, remove or add an MFA method, enrol a new phone or authenticator, generate recovery or backup codes.
- Enrol a new device in device management, or approve a new device for conditional access.
- Change the phone number or alternative email on an account.
- Grant temporary admin rights, add someone to a group, or disable a security policy "just for today".
- Install remote access software on request, or start a remote session the help desk did not initiate.
- Send a password reset link to a personal email address.
- Accept a call transfer from "another department" as verification.

## Scripts for a polite refusal

The agent should never have to decide alone whether a pushy caller is real. These lines put the procedure between them and the caller.

> "I can do that, and I need to verify you first. I'll call you back on the number we have for you in the directory. It'll be a few minutes."

> "I can't use a number you give me on this call, I'm sorry. It's the same for everyone, including our directors."

> "I understand it's urgent. The quickest way is for your manager to call the help desk on the internal number to approve it. As soon as they do, I'll sort it out."

> "I can't reset multi-factor authentication over the phone. You can come to <location> with ID, or I can arrange a video check with your manager on the call. Which works better?"

> "I'm not able to make an exception. If you'd like to escalate, I'll log this and pass it to <security lead>, who will call you back on your directory number."

If the caller becomes angry, threatens, or name-drops a senior person: stay polite, do not argue, log it and escalate. Those are the signs of social engineering, not a reason to hurry.

## After a refused or suspicious call

1. Log it (template below) and alert the security lead or MSP at once. Attackers usually try several agents in a row.
2. Warn the other help desk agents on the internal chat: "Calls asking for MFA reset on <name>, not verified".
3. Contact the real user on their directory number: someone is targeting their account.
4. Check the account for recent resets, new MFA methods, new devices, mailbox rules and sign-ins from new places.
5. Consider a temporary flag on the account: no resets without in-person verification for the next 7 days.

## Log entry template

```
Date/time (UTC):
Help desk agent:
Channel the request came in on: phone / chat / email / ticket / walk-in
Claimed identity (name, account):
Number or address it came from:
Request:
Verification used: method 1 ______  method 2 ______
  Call-back number used and where it came from (directory/HR):
  Approver (name, how they confirmed):
Outcome: done / refused / escalated
Anything odd (urgency, pressure, wrong details, background noise, video glitches):
```

Keep these records with the ticketing system and review them monthly: a run of refused resets on one account, or many calls about executives, is an attack in progress.

## Making it stick

- **Register phishing-resistant MFA before you need to recover it.** The fewer accounts that depend on SMS or a phone number, the less a help desk reset is worth. See [mfa-rollout.md](mfa-rollout.md).
- **Pre-registered devices.** A user with two registered authenticators (a phone passkey and a hardware key) can recover alone, and the help desk is not involved.
- **Self-service with the same rules.** Self-service reset portals must require a registered authenticator, not knowledge questions or SMS to a number that can be swapped.
- **Separate admin accounts.** Administrators use a separate account for admin work, with hardware keys, and the help desk cannot reset it.
- **Alert on resets.** Every MFA method change and admin password reset sends an alert to the security lead and to the user's directory contact details.
- **Code words are a weak extra.** A shared word between help desk and staff can be leaked and is often written down. Use it only on top of the methods above.
- **MSPs.** Agree the procedure in writing with each client: who may approve resets, the directory to call back from, and what happens out of hours. Without that, an MSP help desk is an open door to every client.

## Sources

Checked on 2026-12-22.

- CISA, FBI and partners, [Scattered Spider, AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a), November 2023, updated 29 July 2025.
- NCSC (UK), [Incidents impacting retailers - recommendations from the NCSC](https://www.ncsc.gov.uk/blog-post/incidents-impacting-retailers), May 2025.
- FBI IC3, [Senior US Officials Impersonated in Malicious Messaging Campaign](https://www.ic3.gov/PSA/2025/PSA250515), I-051525-PSA, 15 May 2025.
- CISA, [Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf), October 2022.
