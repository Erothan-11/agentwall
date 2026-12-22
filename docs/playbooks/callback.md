# Call-back procedure

A call-back is the cheapest strong check you have: hang up, and call the person back on a number you already had. It defeats spoofed caller ID, a cloned voice on an inbound call and an email from a look-alike domain, because the attacker does not control the number you dial. It fails when the number itself is wrong, so the whole procedure is about where the number comes from.

The FBI's advice for both deepfake voice and business email compromise is the same: confirm through a separate channel, using contact details you found yourself ([IC3 I-051525-PSA](https://www.ic3.gov/PSA/2025/PSA250515), [IC3 I-091124-PSA](https://www.ic3.gov/PSA/2024/PSA240911)).

## When a call-back is required

Fill in your own list. A starting point:

- Any request to change bank details, pay a new payee or pay outside the normal cycle ([payment-change.md](payment-change.md)).
- Password, MFA or device resets ([helpdesk-identity.md](helpdesk-identity.md)).
- Requests from an executive that are urgent, confidential or unusual: transfers, gift cards, sending data, changing a supplier, sharing credentials.
- A supplier, bank, IT provider or authority asking you to install software, open remote access, move money or "verify" an account.
- Any request where the person refuses to be called back. That refusal is the answer.

## The number

| Contact | Where the number comes from | Never from |
|---|---|---|
| Staff and executives | HR system or internal directory, maintained by HR, not editable by the person themselves without a check | The email signature, the request, the caller |
| Suppliers | The supplier master file, recorded at onboarding from the signed contract or a call you initiated | The invoice, the email asking for the change, a website link in that email |
| Banks | The number on the back of the card or in the signed account documents, or typed from the bank's official site by hand | A text message, a pop-up, the person who called you |
| IT provider / MSP | The contract and the support portal you normally use | The caller, a ticket they opened |
| Authorities (police, tax, regulator) | Their official website, typed by hand | The caller, the letter's QR code |

Keep a short **trusted contacts list** for the people and firms you call most (bank relationship manager, main suppliers, MSP, directors). Changes to that list need the same verification as a payment change, and two people sign them off.

## Steps

1. **Pause.** Tell the requester you will call back. Do not continue the conversation on the inbound channel.
   > "Thanks, I'll call you back on the number we have on file in a few minutes. That's our standard procedure."
2. **Look up the number** in the source above. If there is none on file, stop: escalate to the process owner; do not use a number from the request.
3. **Call from your own phone or desk line.** Dial the number yourself; do not use redial, a link or a missed-call notification.
4. **Ask the person to confirm the request without leading them.** "Did you just ask me to do something?" works better than "Did you ask me to pay 12,000 to the new account?"
5. **Confirm the details that matter** (amount, account, device, what exactly should be reset), read from your screen, not theirs.
6. **If you cannot reach them,** the request waits. Leave a message asking them to call the main switchboard, not your mobile. Do not fall back to the inbound channel.
7. **Record it** (template below).
8. **If it was not them,** do not reply to the original request. Report it to the security lead or MSP, then warn the person who was impersonated.

## Executives

Executives are the most impersonated and the least patient. Agree with them in advance, in writing:

- They will be called back for any money, data or access request, every time, and they will not be offended.
- The number to call back is in the directory, plus their assistant or deputy as a second route.
- Out of hours: a named deputy can confirm, by calling the requester's directory number themselves.
- A one-line statement from the managing director, sent to all staff, saying the above. Attackers rely on staff being afraid to question the boss.

## Suppliers and banks

- At onboarding, record the supplier's accounts contact and phone number from the contract, and call them once to confirm it works. That is the number you will use for every bank detail change.
- Tell your suppliers that you will call back on any change, and ask them to do the same for you. Put it in the contract or the onboarding letter.
- Banks: your bank will not ask you to move money to a "safe account", read out a code, or install remote access. If someone says they are from the bank, hang up and call the number on the card.

## Record template

```
Date/time (UTC):
Request received by (name):        via: phone / email / chat / video / letter
Requester as claimed:
What was asked:
Number called:                     source: directory / supplier file / contract / card
Person reached:
Confirmed:  yes / no / could not reach
Details confirmed (amount, account, device):
Called by (name):                  second person (if required):
Outcome and next step:
```

Store records for as long as your finance and audit rules require.

## Pitfalls

- **"I'm about to board a plane / in a meeting, just do it."** The request waits.
- **A call transferred internally.** A transfer from "reception" proves nothing; hang up and dial.
- **A number update in the same email as the request.** Changes to contact details are verified with the old number, before the new one is used.
- **SIM swap.** An attacker who has taken over the person's mobile number will answer your call-back. For high-value requests, call the desk line, reach the person's manager as well, or verify in person.
- **Deepfake on the call-back.** A call-back reaches the real number; it does not prove the voice. If something sounds wrong, ask about something only the two of you would know from recent work, or arrange to meet.

## Sources

Checked on 2026-12-22.

- FBI IC3, [Senior US Officials Impersonated in Malicious Messaging Campaign](https://www.ic3.gov/PSA/2025/PSA250515), I-051525-PSA, 15 May 2025.
- FBI IC3, [Business Email Compromise: The $55 Billion Scam](https://www.ic3.gov/PSA/2024/PSA240911), I-091124-PSA, 11 September 2024.
- INCIBE, [Fraude del CEO: el engaño que puede vaciar la cuenta de tu pyme](https://www.incibe.es/empresas/blog/fraude-del-ceo-el-engano-que-puede-vaciar-la-cuenta-de-tu-pyme), 3 July 2025 (in Spanish).
