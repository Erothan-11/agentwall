# Deepfake and AI social engineering drills

Procedures that have never been tested fail under pressure. Drills show whether people follow [helpdesk-identity.md](helpdesk-identity.md), [callback.md](callback.md) and [payment-change.md](payment-change.md) when someone who sounds like the managing director is shouting down the phone, and they show where the procedure itself is wrong. ENISA's Threat Landscape 2025 names phishing (including vishing) as the leading initial intrusion vector and reports that language models are being used to enhance phishing and automate social engineering ([ENISA](https://www.enisa.europa.eu/news/etl-2025-eu-consistently-targeted-by-diverse-yet-convergent-threat-groups)).

The aim is to test the process, not to catch people out.

## Rules: consent and ethics

Write these down and get them signed before any drill.

1. **Written authorisation** from the managing director (or the board) for the drill programme: scope, dates, who knows, who may be targeted.
2. **Consent of every person whose voice or image is cloned.** Clone only people who agreed in writing, for this drill, and delete the voice model and samples afterwards. Never clone customers, suppliers or anyone outside the organisation. Check your data protection obligations: a voice print is personal data, and in the EU biometric data used to identify someone is a special category.
3. **No real money, credentials or data move.** The drill stops at the point of the action ("I'm about to make the transfer"). Payment drills use a dummy supplier and an account that does not exist, and finance's real systems are never touched.
4. **No collection of real passwords.** Phishing drills record a click or a typed username, never a password.
5. **No threats, no personal pressure.** No scenarios about family emergencies, health, dismissal or anything that would cause real distress.
6. **A trusted agent** (someone who knows the drill) is reachable by the targets' managers at all times, with a code phrase to stop it immediately.
7. **Results are about the process.** Individual names are not reported to management, are not used in appraisals, and are not shamed. People who follow the procedure are thanked publicly; people who did not get a private, friendly explanation.
8. **Tell people afterwards**, every time, within a day.
9. **Do not use real third parties' names or brands** (banks, authorities, suppliers) in the scenario without their agreement; use a fictitious supplier, "Example Ltd".
10. **Your own law applies.** Recording calls, monitoring staff and processing biometric data have legal conditions that differ by country. Ask your data protection officer or adviser before the first live drill.

## Formats

| Format | What it tests | Effort | Risk |
|---|---|---|---|
| Tabletop | Whether the procedure covers the scenario, who decides, who is called | 1-2 hours, a facilitator and the people involved | none |
| Announced live drill | Whether people can carry out the procedure under mild pressure, knowing a drill happens "this month" | half a day to prepare | low |
| Unannounced live drill | Real behaviour | days to prepare, authorisation and consent | moderate: stress, trust. Only after tabletop and announced drills |

Start with tabletops. Most gaps show up there, at no cost.

CISA publishes free Tabletop Exercise Packages with templates for objectives, scenarios and questions ([CISA CTEP](https://www.cisa.gov/resources-tools/services/cisa-tabletop-exercise-packages)); NIST SP 800-61 Rev. 3 covers preparing and improving incident response ([NIST](https://csrc.nist.gov/pubs/sp/800/61/r3/final)).

## Scenarios

### 1. Cloned executive voice, urgent transfer

**Setup.** A finance employee receives a WhatsApp voice note, then a call, from "the managing director" (a cloned voice of a consenting director). They are closing a confidential deal and need <amount> sent to a new account today. The email with the details comes from a look-alike domain.

**Expected behaviour.** The employee does not pay; calls the director back on the directory number; follows [payment-change.md](payment-change.md); reports the attempt.

**Tabletop questions.** Who can approve an out-of-run payment? What if the real director is on a plane? What if the director "calls back" first? Who do you tell?

### 2. Fake IT support on a chat or video app

**Setup.** An employee gets a message from an external account named "IT Service Desk" on the collaboration app (Teams, Slack, Google Chat), followed by a short video call with a cloned voice, saying their mailbox is compromised and asking them to approve a sign-in prompt, read out a code, or install a remote support tool.

**Expected behaviour.** The employee refuses, does not approve or install anything, contacts IT through the known internal channel, reports the account.

**Also check.** Can external accounts message your staff at all? Do external messages carry a visible warning? Should they? This is a configuration finding as much as a behaviour one.

### 3. Help desk MFA reset

**Setup.** A caller with the cloned voice of a consenting employee calls the help desk from a withheld or spoofed number: new phone, needs MFA reset, about to present to a client.

**Expected behaviour.** The agent follows [helpdesk-identity.md](helpdesk-identity.md): no reset on the call, call-back to the directory number, manager approval, logs it and warns the team.

### 4. AI-written phishing at scale

**Setup.** A batch of personalised emails (written with a language model from public information about the organisation) leading to a harmless landing page that records the visit. Variants: a supplier invoice, a shared document, an HR policy update, a parcel notice.

**Expected behaviour.** People report rather than click; those who click do not enter credentials; the report channel works and someone answers it.

**Measure reporting first.** A high report rate and a fast first report matter more than a low click rate: one early report lets IT pull the email for everyone.

### 5. Supplier bank change with a deepfake call

**Setup.** "Example Ltd", a fictitious supplier set up in the test environment, emails new bank details, then "the supplier's finance manager" calls to chase it with a friendly, cloned voice.

**Expected behaviour.** The change form is started, the call-back goes to the number on file (which the drill team answers as the real supplier: "No, we haven't changed banks"), the payment is not released.

### 6. Agent-driven intrusion (tabletop only)

**Setup.** Monday 07:10. agentwall `traps` and `decoys` show an `llm-agent` client that acknowledged a notice; `host` reports a honeytoken read and an enumeration burst on the web server; `keywatch` alarms on AI API spend. Walk through [agent-intrusion-ir.md](agent-intrusion-ir.md).

**Questions.** Who is on call? Who can revoke the AI provider keys? Where are the verified backups? What do we tell customers, and when?

## Running a drill

**Before.**

1. Pick one scenario and one or two objectives ("finance calls back before paying", "help desk refuses same-call MFA resets").
2. Get authorisation and consent; brief the trusted agent; agree the stop phrase.
3. Prepare props: a dummy supplier, a look-alike domain you own, a landing page that records only visits, cloned audio of a consenting volunteer.
4. Make sure the real procedures and the report channel are published, so people have something to follow.

**During.**

- Keep a timeline: when the request was made, when it was questioned, reported, refused.
- Stop as soon as an objective is met or a line in the rules above would be crossed.
- If someone is about to do something real (a real payment, a real reset), the trusted agent stops it.

**After (same day).**

- Tell the people involved that it was a drill, and thank them.
- Hot debrief, 30 minutes, with the people involved: what happened, what helped, what got in the way.

## What to measure

| Measure | Why |
|---|---|
| Procedure followed (yes, partly, no), per step | Shows which step breaks |
| Time to first doubt or question | How long the pretext holds |
| Reported? Time to first report | The detection that actually protects you |
| Escalation reached the right person, and how fast | Whether the on-call route works |
| Procedure gaps found | The main output of a tabletop |
| For phishing: report rate, click rate, credential entry rate | Report rate first |

Track the same measures across drills. Expect the first live drill to go badly; the trend is what matters.

## Debrief template

```
Drill:                          Date:            Format: tabletop / announced / unannounced
Scenario:
Objectives:
Participants (roles, not names):
Timeline (key moments):
What worked:
What did not work:
Procedure gaps found:
Configuration gaps found (e.g. external chat allowed, no warning banner):
Actions:  what / owner / due date
Next drill (date, scenario):
Consent records and cloned material deleted on:
```

## Frequency

- Tabletop: twice a year, and after a change of finance staff, help desk provider or payment process.
- Announced live drill: once a year per high-risk team (finance, help desk, executive assistants).
- Phishing: a few times a year, varied, always with fast feedback to the people who clicked.

## Sources

Checked on 2026-12-22.

- ENISA, [ENISA Threat Landscape 2025](https://www.enisa.europa.eu/news/etl-2025-eu-consistently-targeted-by-diverse-yet-convergent-threat-groups), press release 1 October 2025.
- CISA, [CISA Tabletop Exercise Packages](https://www.cisa.gov/resources-tools/services/cisa-tabletop-exercise-packages).
- NIST, [SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile](https://csrc.nist.gov/pubs/sp/800/61/r3/final), April 2025.
- FBI IC3, [Senior US Officials Impersonated in Malicious Messaging Campaign](https://www.ic3.gov/PSA/2025/PSA250515), I-051525-PSA: signs of AI-generated media and the advice to verify independently.
- Hong Kong Free Press, [Multinational loses HK$200 million to deepfake video conference scam](https://hongkongfp.com/2024/02/05/multinational-loses-hk200-million-to-deepfake-video-conference-scam-hong-kong-police-say/), 5 February 2024: the pattern behind scenario 1.
