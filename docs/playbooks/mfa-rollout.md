# Phishing-resistant MFA rollout

Most MFA in small organisations is an SMS code, a six-digit code from an app, or a push notification with an "Approve" button. All three stop password reuse. None of them stops phishing: a fake login page relays the code as the user types it, an attacker can send push prompts until someone approves one, and a phone number can be moved to another SIM. AI makes those fake pages and the messages that lead to them cheaper and more convincing.

Phishing-resistant MFA binds the login to the real site, so a credential used on a look-alike domain is worthless. In practice that means FIDO2/WebAuthn: **passkeys** (on a phone or laptop) and **hardware security keys**. CISA calls FIDO/WebAuthn "the only widely available phishing-resistant authentication" and PKI smart cards the other, less widely available option ([CISA fact sheet](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf)).

## Why the common methods are phishable

| Method | Phishing | Other weaknesses | Source |
|---|---|---|---|
| SMS or voice code | yes | SIM swap, SS7 interception | CISA fact sheet; NIST SP 800-63B-4 restricts the public telephone network for out-of-band authentication (3.1.3.3) |
| Authenticator app code (TOTP), hardware OTP token | yes | the code is typed into whatever page asks for it | NIST SP 800-63B-4: "OTP authentication is not phishing-resistant" (3.1.4) |
| Push "Approve" | yes | push bombing (MFA fatigue) | CISA fact sheet |
| Push with number matching | yes, but push bombing stops | user can still be talked into reading the number out | CISA number matching fact sheet |
| Passkey (synced or device-bound), security key | no | recovery is the weak point (see below) | CISA fact sheet; NIST SP 800-63B-4 3.2.5 |
| Smart card / certificate (PKI) | no | needs mature PKI and management | CISA fact sheet |

NIST SP 800-63B-4 (final, 2025) says authenticators that need a value to be typed in "SHALL NOT be considered phishing-resistant", and requires services at AAL2 to offer at least one phishing-resistant option. It allows syncable authenticators (synced passkeys) at AAL2 and forbids them at AAL3, which needs a non-exportable key (a hardware key or a device-bound passkey) ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), sections 2.2.2, 2.3.2, 3.2.5).

For a small organisation, that translates to: **synced passkeys for everyone, hardware security keys for administrators and finance**.

**Stopgap while you migrate:** turn on number matching for push, turn off plain push and SMS wherever the platform allows, and alert on new MFA registrations. CISA recommends number matching for organisations that cannot yet move to phishing-resistant MFA ([CISA number matching fact sheet](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf)).

## Phased plan

CISA suggests starting with the resources attackers want most (email, file storage, remote access, identity systems) and the users with the most access, beginning with help desk and IT administrators. A plan for a 10-200 person organisation:

| Phase | Who | What | Typical length |
|---|---|---|---|
| 0. Prepare | IT | Inventory sign-in systems (identity provider, email, VPN, admin panels, SSH, banking, domain registrar, DNS, cloud consoles). Note which support passkeys or security keys. Buy two keys per admin. Create break-glass accounts. Write the recovery procedure | 1-2 weeks |
| 1. Admins | Everyone with admin rights, the help desk, the MSP | Two hardware keys each (one kept off-site), registered on the identity provider, registrar, DNS, cloud and bank. Enforce phishing-resistant MFA for admin roles. Remove SMS and voice from their accounts | 2 weeks |
| 2. High-value users | Finance, HR, executives, anyone who approves payments or can read everyone's mail | Passkey on their phone or laptop plus a hardware key as backup. Enforce for those groups | 2-4 weeks |
| 3. Everyone | All staff | Passkeys, with self-registration while signed in with their current MFA. Enforce per department, with a date announced in advance | 1-3 months |
| 4. Remove the fallbacks | IT | Disable SMS, voice and plain push. Keep TOTP only where a system offers nothing better, listed as an exception with an owner and a review date | ongoing |

At each phase: announce the change, register first, enforce in report-only or for a pilot group, then enforce for the group.

### Break-glass accounts

Before enforcing anything that can lock out administrators, create two emergency admin accounts:

- cloud-only (not synced from on-premises directory), not tied to a person's mailbox or phone;
- each protected with two hardware keys, stored in two places (a safe, and a sealed envelope with a director or the MSP);
- excluded from the policies that could lock them out, but monitored: any sign-in alerts the security lead;
- tested every quarter, with the test recorded.

### Recovery: the weak point

Phishing resistance is only as strong as the way someone gets a new credential after losing the old one. If "I lost my phone" leads to an SMS code or a help desk reset over the phone, the attacker uses that path instead. The FIDO Alliance makes the same point: services that keep phishable fallbacks next to passkeys remain exposed ([FIDO Alliance, passkeys](https://fidoalliance.org/passkeys/)).

- Every user registers **two** authenticators (phone passkey plus laptop passkey, or passkey plus hardware key). One lost device is then self-service.
- Losing all of them goes through [helpdesk-identity.md](helpdesk-identity.md): in person or two strong checks, manager approval, a waiting period, and an alert.
- Temporary access codes or recovery codes are issued only after that verification, valid for hours, single use.
- New authenticator registrations alert the user (on their existing channels) and the security lead.

### Help desk impact

Expect more calls in the week each group is enforced, mostly "my new phone" and "which key is which". Prepare:

- a one-page guide with screenshots for each platform you use;
- spare keys at the help desk for walk-in registration;
- a rule that the help desk does not register keys on behalf of users remotely;
- a count of MFA reset requests per week before and after. After phase 3 it should fall, and every remaining reset is worth a look.

## Platform notes

Menu names change; the links point at the vendor's current documentation. Checked on 2026-12-22.

### Microsoft 365 / Entra ID

- Enable passkeys (FIDO2) in the authentication methods policy, and Microsoft Authenticator passkeys if you use them.
- Conditional Access has a built-in **Phishing-resistant MFA** authentication strength ([Microsoft Learn, authentication strengths](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths)). Require it first for administrator roles ([Microsoft Learn, require phishing-resistant MFA for administrators](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)), then for groups.
- Make sure admins have registered a key **before** turning the policy on, start in report-only mode, and exclude the break-glass accounts. Microsoft warns that enforcing it before registration can lock you out of the tenant.
- Turn on number matching for Authenticator push where it is still used, and remove SMS and voice from the methods policy when phase 4 arrives.

### Google Workspace

- Admin console, Security, Authentication, 2-Step Verification: the **Only security key** enforcement option accepts security keys and passkeys ([Google Workspace Admin Help, Deploy 2-Step Verification](https://support.google.com/a/answer/9176657)). Use it for admins first, then organisational units.
- Check who has already registered a key in the reports before enforcing (the data can lag), set a grace period, and note that users in this mode cannot generate their own backup codes: an admin issues them, which is your recovery procedure.

### WordPress and WooCommerce admins

WordPress core has no built-in second factor. For shop and site administrators:

- Use a maintained two-factor plugin that supports WebAuthn security keys or passkeys, and enforce it for every role that can install plugins, edit users or see orders. Check the plugin's update history before trusting it with logins.
- Put `/wp-admin` and `wp-login.php` behind single sign-on or an access proxy with phishing-resistant MFA when you can, so WordPress is not the only check.
- Remove unused administrator accounts; agentwall's `backup inspect` lists administrators found in SQL dumps ([backup.md](../backup.md)), and `guard` watches logins and resets ([guard.md](../guard.md)).
- Customer accounts are a separate decision: offer passkeys if your stack supports them, do not force them on customers.

### SSH

OpenSSH 8.2 added FIDO authenticator keys ([release notes](https://www.openssh.org/txt/release-8.2)). The private key never leaves the security key, and each login needs a touch.

```sh
# On the admin's machine, with the key plugged in
ssh-keygen -t ed25519-sk -O resident -O verify-required -C "admin@example.com laptop key 1"
# Tokens without Ed25519 support:
ssh-keygen -t ecdsa-sk -O resident -C "admin@example.com laptop key 1"
# Register the second key as well, and add both .pub files to authorized_keys
```

- `-O resident` stores the key handle on the token (set a PIN first), so it can be loaded on a new machine with `ssh-keygen -K`.
- `-O verify-required` asks for the token's PIN or biometric as well as the touch (newer OpenSSH and tokens only).
- On servers, accept only security key types for admin users, for example in `sshd_config`:

  ```
  Match Group sshadmins
      PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com
      AuthenticationMethods publickey
  ```

  (`PubkeyAcceptedKeyTypes` on OpenSSH older than 8.5.) Keep an existing root session open while you test with `sshd -t` and a second login, and make sure the console or out-of-band access works before you reload.
- Deploy keys and automation cannot touch a key: give them their own restricted keys (`from=`, `command=`, `restrict` in `authorized_keys`), and keep them out of reach of AI agents ([guardrails.md](../guardrails.md)).

### VPNs and remote access

- Prefer VPN gateways that authenticate through your identity provider (SAML or OIDC), so the same phishing-resistant policy applies. Many gateways can.
- Certificate-based VPN authentication from managed devices, combined with identity provider MFA, is phishing-resistant on the device side.
- RADIUS with an OTP or push is not phishing-resistant. If the gateway supports nothing better, use number matching, restrict the VPN to managed devices, and list it as an exception with a replacement date.
- Remote support tools (RMM, remote desktop) are remote access too: put their consoles behind the same policy.

### Everything else

Domain registrar, DNS, cloud consoles, payment provider dashboards, banking, the password manager, GitHub or other code hosting: most support security keys or passkeys. These accounts can take over everything else, so they belong in phase 1.

## Checklist

- [ ] Inventory of sign-in systems with passkey/security key support noted
- [ ] Two break-glass accounts with hardware keys, stored in two places, tested
- [ ] Admins on hardware keys (two each), SMS and voice removed from their accounts
- [ ] Phishing-resistant MFA enforced for admin roles (report-only first)
- [ ] Finance, HR and executives on passkeys plus a backup key
- [ ] All staff on passkeys, enforcement dates announced
- [ ] Every user has two registered authenticators
- [ ] Recovery procedure written and linked to [helpdesk-identity.md](helpdesk-identity.md)
- [ ] Alerts on new authenticator registration and admin MFA changes
- [ ] SMS, voice and plain push disabled; remaining exceptions listed with owner and date
- [ ] SSH admin access with `-sk` keys only

## Sources

Checked on 2026-12-22.

- CISA, [Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf) and [Implementing Number Matching in MFA Applications](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf), October 2022 ([announcement](https://www.cisa.gov/news-events/alerts/2022/10/31/cisa-releases-guidance-phishing-resistant-and-numbers-matching)).
- NIST, [SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html), final, 2025. It supersedes SP 800-63B and its 2024 supplement on syncable authenticators.
- FIDO Alliance, [Passkeys](https://fidoalliance.org/passkeys/).
- CISA, FBI and partners, [Scattered Spider, AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a), updated 29 July 2025: recommends FIDO/WebAuthn or PKI-based MFA, especially for webmail, VPNs and accounts that reach critical systems.
- Microsoft Learn, [Conditional Access authentication strength](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths) and [Require phishing-resistant multifactor authentication for administrators](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa).
- Google Workspace Admin Help, [Deploy 2-Step Verification](https://support.google.com/a/answer/9176657).
- OpenSSH, [Release notes 8.2](https://www.openssh.org/txt/release-8.2).
