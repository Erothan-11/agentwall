# Threat model

## Assets

- Public websites and shops: content, catalogue and prices, search, cart, checkout, customer accounts.
- Servers behind them: CPU and memory of small VPSes, secrets on disk, admin interfaces.
- Internal networks reachable from those servers.

## Actors

### AI crawlers (training and search)

Declared bots run by AI operators. They usually identify themselves and many publish their IP ranges. Risk: load, bulk content copying. They are not attackers, but some do not respect crawl delays and small hosts suffer.

### User-triggered fetchers and agentic browsers

A person asks an assistant to read a page or complete a task; the request comes from the operator's infrastructure or from a headless browser. Risk: automated form use, scraping at scale through many users, account actions.

### Impersonators

Scrapers that copy a well-known bot User-Agent to get through allowlists. Detectable because the source IP is not in the operator's published ranges and reverse DNS does not match.

### Autonomous offensive agents

Tools that chain reconnaissance, fingerprinting and exploitation with a language model deciding the next step. Compared with classic scanners they adapt to responses, read error messages and page content, and keep trying variations. They also trust what they read, which makes deception effective.

### Prompt injection against defenders' own agents

Out of scope until phase 7.

## Assumptions

- The defender controls the reverse proxy or web server logs.
- Some legitimate automation must keep working: search engines, uptime monitors, payment callbacks, feeds.
- Blocking mistakes are expensive for a shop; false positives must be rare and reversible.

## Non-goals

- Stopping a determined, well-funded actor using residential proxies and real browsers. The aim is to raise the cost and make most automated abuse visible and cheap to stop.
- Replacing a WAF or a CDN.
