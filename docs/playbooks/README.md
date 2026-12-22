# Playbooks

agentwall's modules watch logs, servers and agents. Some of the attacks that come with cheap AI need no server at all: a cloned voice on the phone to the help desk, a deepfake finance director on a video call, a supplier email that changes a bank account, or an intrusion that runs at machine speed. These playbooks are the procedures for those cases. They are written for small and medium organisations: the sysadmin, the MSP consultant, the shop owner who is also the IT department.

Each one is short on purpose. Copy it into your own wiki, replace the placeholders, cut what does not apply, and print the checklists.

| Playbook | Use it for |
|---|---|
| [helpdesk-identity.md](helpdesk-identity.md) | Verifying a caller or chatter before a password reset, an MFA reset or a new device, when voice and video can be cloned |
| [callback.md](callback.md) | The call-back procedure itself: who calls whom, on which number, and what gets recorded. For staff, executives, suppliers and banks |
| [mfa-rollout.md](mfa-rollout.md) | Moving from SMS, codes and push to phishing-resistant MFA (passkeys, security keys) in Microsoft 365/Entra, Google Workspace, WordPress/WooCommerce, SSH and VPNs |
| [payment-change.md](payment-change.md) | Supplier bank detail changes and payment approval against business email compromise and deepfake executives |
| [deepfake-drills.md](deepfake-drills.md) | Tabletop and live drills: cloned CEO voice, fake IT on a chat app, AI phishing at scale. How to run, measure and debrief them, and the consent rules |
| [agent-intrusion-ir.md](agent-intrusion-ir.md) | Incident response for an intrusion driven by an attacker's agent, and for your own agent going rogue or being prompt-injected, with the agentwall commands for each step |

## Principles shared by all of them

1. **Never trust the channel the request came in on.** Caller ID, a familiar voice, a face on video, an email from the right address and a message from the right chat account can all be faked or taken over. Verification happens on a second channel you choose, using contact details you already had.
2. **The procedure protects the person who follows it.** Staff who refuse an urgent request because the procedure says so are doing their job. Say so in writing, from the top, before the first incident.
3. **No exceptions for seniority or urgency.** Attackers impersonate the most senior person they can and invent a deadline. Those are the two signs that the procedure matters most.
4. **Record what was done.** A short log entry per verification is the evidence you need afterwards, for the insurer, the bank and the police.
5. **Rehearse.** A procedure nobody has practised breaks the first time someone shouts on the phone.

## Sources

Each playbook lists the public guidance it relies on, with links and the date they were checked. The main ones:

- CISA and FBI, [Scattered Spider advisory AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a), updated 29 July 2025: help desk social engineering to reset passwords and move MFA.
- NCSC (UK), [Incidents impacting retailers - recommendations from the NCSC](https://www.ncsc.gov.uk/blog-post/incidents-impacting-retailers), 2025: review help desk password reset processes.
- CISA, [Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf), October 2022.
- NIST, [SP 800-63B-4 Digital Identity Guidelines: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html), final, 2025.
- FBI IC3, [Business Email Compromise: The $55 Billion Scam](https://www.ic3.gov/PSA/2024/PSA240911), I-091124-PSA, and [Senior US Officials Impersonated in Malicious Messaging Campaign](https://www.ic3.gov/PSA/2025/PSA250515), I-051525-PSA.
- OWASP GenAI Security Project, [Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

All links were checked on 2026-12-22. Guidance changes; check the current version before you base a policy on it.

## What these playbooks are not

They are not legal advice, and they do not replace your bank's, insurer's or regulator's requirements. Where those are stricter, follow them. They name no products as recommendations; where a product is mentioned it is because the setting lives there.
