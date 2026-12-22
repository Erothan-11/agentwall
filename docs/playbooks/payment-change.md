# Supplier bank detail changes and payment approval

Business email compromise (BEC) does not need malware. An attacker who has read a supplier's mailbox, or registered a look-alike domain, sends a genuine-looking invoice with new bank details, or writes as the managing director asking for an urgent, confidential transfer. The FBI counted more than 55 billion US dollars of exposed losses from BEC reported worldwide between October 2013 and December 2023 ([IC3 I-091124-PSA](https://www.ic3.gov/PSA/2024/PSA240911)). Deepfakes add a voice or a face: in early 2024 Hong Kong police reported that a finance employee of a multinational's local office paid about HK$200 million after a video conference in which every other participant, including the chief financial officer, was a deepfake ([Hong Kong Free Press](https://hongkongfp.com/2024/02/05/multinational-loses-hk200-million-to-deepfake-video-conference-scam-hong-kong-police-say/)). INCIBE describes the same "CEO fraud" pattern against Spanish SMEs, including cloned voices and video ([INCIBE](https://www.incibe.es/empresas/blog/fraude-del-ceo-el-engano-que-puede-vaciar-la-cuenta-de-tu-pyme)).

The defence is a process that no single email, call or video can complete.

## The rules

1. **Bank details change only through this procedure.** Never because an invoice, email, PDF or call says so.
2. **Call back on the number already on file**, never one from the request ([callback.md](callback.md)).
3. **Two people.** One records the change or prepares the payment, a different person approves it. Neither can be the person who received the request alone.
4. **Cooling-off.** New or changed bank details wait before the first payment (suggested: 2 working days, or the next payment run).
5. **Test with the old relationship, not the new account.** Confirm the change with the supplier's known contact; do not send a "test payment" to the new account as proof.
6. **Thresholds.** Above a set amount, approval needs a director, and the payment goes in the normal run, not as a same-day transfer.
7. **Secrecy and urgency are red flags, not reasons.** No payment is ever "too confidential" for the procedure.
8. **Use the bank's checks.** In the euro area, banks must offer a free verification of payee check that compares the payee name with the account before a credit transfer is sent (Regulation (EU) 2024/886, the Instant Payments Regulation; euro area deadline 9 October 2025, see the [ECB](https://www.ecb.europa.eu/paym/retail/instant_payments/html/instant_payments_regulation.en.html)). A "no match" or "close match" stops the payment until the supplier is called back. A "match" is not verification on its own: an attacker can open an account in a similar name.

## Suggested thresholds

Adjust to your size. Write them down and get the directors to sign them.

| Payment | Approval |
|---|---|
| Normal run, known payee, unchanged details, under <amount A> | Preparer + one approver |
| Over <amount A>, or a new payee | Preparer + approver + call-back recorded |
| Over <amount B>, or changed bank details, or outside the normal run | Preparer + director + call-back + cooling-off period |
| Requested by an executive by email, chat, phone or video, outside the normal run | Executive confirms in person or by call-back to their directory number; a second director approves |
| Gift cards, cryptocurrency, payment to a personal account | Not allowed through this process |

## Red flags

- New bank details, especially in another country or another name than the supplier's.
- "Our bank is being audited / we changed banks / the old account is frozen."
- A small change to the sender's domain (`examp1e.com`, `example-ltd.com`), a reply-to that differs from the sender, a free mail address.
- Pressure: "today", "before close", "the deal will fail", "I'm in a meeting, can't talk".
- Secrecy: "don't discuss this with anyone yet", "confidential acquisition".
- An executive or supplier who will not take a call-back, or a video call where they cannot hear well, the picture freezes when you ask something unexpected, or only they speak.
- The invoice is right, but the payment page or PDF was sent again "corrected".
- Requests from a lawyer, auditor or regulator you were never told about.

## Bank detail change form

Copy, fill in, keep with the supplier record.

```
BANK DETAIL CHANGE - SUPPLIER
Supplier name:                       Supplier ID:
Request received on (date/time):     via: email / letter / phone / portal
Received by:
Old account (last 4):                New account (full IBAN / number):
Account holder name on new account:
Reason given by supplier:

Call-back
  Number called:                     source: supplier master file / contract
  Person reached (name, role):
  Confirmed new details read back:   yes / no
  Called by:                         date/time:

Bank verification of payee result:   match / close match / no match / not available

Cooling-off until (date):
Approved by (not the person above):  signature/date:
Entered in the system by:            date:
First payment checked after run by:  date:
```

## Payment approval checklist

For the approver, before every approval outside the normal run:

- [ ] I know who asked for this payment and how
- [ ] Payee and bank details are unchanged since the last payment, or a completed change form exists
- [ ] The call-back was made to a number on file and recorded
- [ ] Verification of payee shows a match (where available)
- [ ] The amount matches the order, contract or invoice in our system
- [ ] Nobody asked me to skip a step, keep it secret, or hurry
- [ ] I am not the person who received the request

## Executives: what they agree to

A one-page statement signed by the directors and sent to finance:

> "We will never ask you to make a payment, change bank details or buy gift cards by email, chat, phone or video call alone. If you get such a request from any of us, follow the payment procedure and call us back on our directory numbers. You will never be blamed for delaying a payment to check it."

## If a payment went to a fraudster

Time matters more than anything else.

1. **Call your bank's fraud line now** (number on the card or the bank's site). Ask for a recall of the transfer and for the receiving bank to be contacted. Give the amount, date, time and the receiving account.
2. **Report to the police** and, in Spain, call INCIBE's helpline 017 for advice ([INCIBE](https://www.incibe.es/empresas/blog/fraude-del-ceo-el-engano-que-puede-vaciar-la-cuenta-de-tu-pyme)); in the US, file at [ic3.gov](https://www.ic3.gov/); elsewhere use your national reporting service.
3. **Tell your insurer** if you have cyber or crime cover; most require prompt notice.
4. **Find out how they knew.** A supplier's or your own mailbox may be compromised: check forwarding rules, mailbox delegation, sign-ins and new MFA methods, and tell the supplier. Treat it as an incident ([agent-intrusion-ir.md](agent-intrusion-ir.md) for the technical steps).
5. **Keep the evidence:** the emails with full headers, call records, the change form, the bank confirmation.
6. **Debrief** without blame, and fix the step that was skipped.

## Sources

Checked on 2026-12-22.

- FBI IC3, [Business Email Compromise: The $55 Billion Scam](https://www.ic3.gov/PSA/2024/PSA240911), I-091124-PSA, 11 September 2024.
- INCIBE, [Fraude del CEO: el engaño que puede vaciar la cuenta de tu pyme](https://www.incibe.es/empresas/blog/fraude-del-ceo-el-engano-que-puede-vaciar-la-cuenta-de-tu-pyme), 3 July 2025 (in Spanish): verification by another channel, dual control above an amount, verification of new accounts and IBAN changes, distrust of urgency and confidentiality.
- European Central Bank, [Instant Payments Regulation](https://www.ecb.europa.eu/paym/retail/instant_payments/html/instant_payments_regulation.en.html): verification of payee for standard and instant credit transfers.
- Hong Kong Free Press, [Multinational loses HK$200 million to deepfake video conference scam, Hong Kong police say](https://hongkongfp.com/2024/02/05/multinational-loses-hk200-million-to-deepfake-video-conference-scam-hong-kong-police-say/), 5 February 2024.
- FBI IC3, [Senior US Officials Impersonated in Malicious Messaging Campaign](https://www.ic3.gov/PSA/2025/PSA250515), I-051525-PSA: do not send money to people known only by phone or online; confirm independently.
