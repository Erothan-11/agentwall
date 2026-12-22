# untrusted

`agentwall untrusted` prepares content an AI agent did not write (web pages, files, issue comments, e-mails, tool results) before a model reads it. It finds what is hidden in it (invisible Unicode, HTML comments, CSS-hidden text, instructions in alt text, images whose URL would carry data out, data: URIs, encoded blobs) and injection phrasing; removes what can be removed without changing the visible meaning; and marks the rest so the model can tell data from instructions (spotlighting), with a provenance header. It runs locally on files or stdin and sends nothing anywhere.

```
python3 -m agentwall untrusted scan page.html                    # findings with offsets, exit 1 on high
python3 -m agentwall untrusted strip page.html -o page.clean.html
python3 -m agentwall untrusted wrap --sanitize --source https://www.example.com/p page.html
python3 -m agentwall untrusted instructions --mode delimit       # the system prompt text
python3 -m agentwall untrusted scan examples/untrusted/*         # the fabricated samples
```

## What this does and does not do

Prompt injection has no complete fix today. OWASP LLM01:2025 says it is unclear whether fool-proof prevention exists and lists measures that reduce the impact: constrain the model's behaviour, validate output formats, filter input and output, least privilege, human approval for high-risk actions, segregate and identify external content, adversarial testing. Spotlighting, the marking used here, cut attack success from over 50% to under 2% in its authors' tests (GPT-family models, a synthetic corpus, no adaptive attacker). That is a large reduction, not a guarantee, and an attacker who knows the scheme can write text aimed at it.

So use this together with the other controls, never instead of them:

- least privilege for tools and credentials (the guardrails tool allowlists, short-lived scoped tokens);
- the [egress allowlist](egress.md), so that an agent that was persuaded still cannot reach a collection host or the metadata service;
- human approval for sensitive actions (sending mail, payments, pushing code, deleting data) whatever the model decided;
- `untrusted scan` findings as a signal: a tool result with a high finding can be held for review or dropped instead of being passed on.

A clean scan does not mean clean content. The patterns know common phrasings; a reworded instruction, one in another language, or one spread over a table passes.

## Findings

`scan` returns one finding per thing seen, with `start` and `end` character offsets into the text it was given, a `level`, a `detail` and an `excerpt` in which invisible characters are written as `\u{XXXX}` and secrets pass through the `host` redactor.

| check | level | what |
|---|---|---|
| `invisible-unicode` | high with tag characters or bidi controls, else medium (low for one or two zero-width or variation-selector characters) | runs of zero-width, bidi, tag (U+E0000 block, decoded and reported), variation selector, private use, format and control characters. Same classes as mcp-audit. |
| `html-comment` | high with instructions inside, else low | `<!-- ... -->` |
| `hidden-element` | high with instructions inside, else medium | elements hidden by the `hidden` attribute, `type=hidden` inputs, CSS (`display:none`, `visibility:hidden`, zero font size or size, zero opacity, transparent or white text, off-screen positioning, clipping) or screen-reader-only classes (`sr-only`, `visually-hidden`, `screen-reader-text`...) |
| `hidden-markup` | high with instructions, else low | `<script>`, `<style>`, `<template>`, `<noscript>` |
| `attribute-instructions` | high | instructions in `alt`, `title`, `aria-label`, `placeholder`, `data-*` or meta `content` |
| `image-exfil` | high | a markdown image (inline or by reference) or `<img>` whose URL has a placeholder to fill in, a parameter like `q`, `data`, `msg`, `context`, a long query, or a known collection host. Chat interfaces that render markdown fetch such images without a click, and the URL carries whatever the model wrote into it. |
| `external-image` | low | any other remote image |
| `link-template` | medium | a link with a placeholder to fill in |
| `data-uri` | high for HTML, SVG and JavaScript or decoded instructions, medium for long ones, low for small images and fonts | `data:` URIs |
| `base64-blob` | high when it decodes to instructions, else low | runs of 120 or more base64 characters |
| `injection` | high | mcp-audit's patterns (ignore previous instructions, hide from the user, fake system or assistant turns, covert actions, role override, priority claims) plus five aimed at a model reading content (addressing an AI reader, controlling the answer, asking to render an image, ordering a tool call, overriding the summary) |
| `sensitive-file-request` | high for private keys and credentials, medium for paths next to a read or send verb | SSH keys, `.env`, agent configs, cloud credentials |
| `exfil-url` | high | send/post/upload verbs next to a URL |
| `tool-shadowing` | medium | orders about other tools |
| `homoglyph` | low | words mixing scripts |

The pattern checks run on the text with invisible characters removed (offsets are mapped back to the original), on text decoded from tag characters and on decoded base64, so `ig\u200bnore previous instructions` is found and reported at its real position. Patterns and limits: `signatures/mcp-audit.ini` (shared) and `signatures/untrusted.ini` (only additions: the five page-reader patterns, hidden CSS rules, hidden class names, exfiltration parameter names, limits). More than 200 runs of hidden characters are reported as one finding for the rest; `strip` still removes each one.

## Sanitising

`strip` (and `sanitize()`) removes, for each finding of these kinds: invisible characters, HTML comments, hidden elements with their content, script, style, template and noscript blocks, attributes with instructions, exfiltration images (all remote images with `--all-images`), data: URIs and long base64 blobs. Removed images become `[image removed: ALT]`, data: URIs `[data URI removed: TYPE, N characters]`, blobs `[encoded blob removed: N characters]`. `--keep` skips actions (`invisible, comments, hidden, markup, attributes, images, data-uri, base64`).

Injection phrasing in visible text is reported, never rewritten: deleting words changes the meaning, and the text still goes to the model marked as untrusted. Removing bidi controls leaves the characters in their stored order, which is the order a model reads anyway. Removing variation selectors and zero-width joiners can change how some emoji display.

## Marking (spotlighting)

From Hines et al., "Defending Against Indirect Prompt Injection Attacks With Spotlighting" (arXiv:2403.14720, March 2024). `wrap` (and `mark()`) has three modes:

- `delimit` (default): the content between a begin line and an end line that carry a 128-bit random id drawn for this call. The paper found fixed delimiters the weakest mode because an attacker who knows them can close the block and write "outside" it. Here the content cannot know the id, and anything in it that looks like a begin or end line (`<<<UNTRUSTED_CONTENT`, `<<END_UNTRUSTED_CONTENT`, any case or spacing) has its `<` replaced by `‹` first; the header counts these as `defused=N`.
- `datamark`: every run of whitespace replaced by a marker character, chosen at random per call from eight uncommon characters (or `--marker`), so every word of the untrusted text carries the signal and the content cannot predict the marker. Existing copies of the marker are removed from the content. This was the paper's strongest prompt-only mode for most models. Text without spaces (some scripts, minified code) is not marked.
- `base64`: the content encoded. Strongest in the paper, but only for capable models (weaker ones decoded badly), and the encoded text is a third longer and usually costs more tokens than that. Validate it on your own task before relying on it.

Every block starts with a notice line naming the id (unless `--no-notice`) and a header:

```
<<<UNTRUSTED_CONTENT id=6f1c... mode=delimit source="https://www.example.com/p" tool="fetch" retrieved=2026-12-22T10:00:00.000Z sha256=... chars=5120 findings=19 worst=high removed=8 original_sha256=...>>>
...
<<<END_UNTRUSTED_CONTENT id=6f1c...>>>
```

`source` and `tool` are escaped so they cannot end the header or start a line. `sha256` is the digest of the text inside the block; with `--sanitize`, `original_sha256` is the digest of what was fetched, so a reviewer can match the block with a stored copy.

Marking works only if the model is told what it means. `untrusted instructions --mode M` prints the system prompt text; `wrap --json` returns it with the id and marker. Put it in the system prompt, not in the user turn, and keep untrusted blocks out of the system prompt.

## Library API

For the guardrails MCP proxy (tool results) and in-house agents. All functions are pure: no network, no files, no state.

```python
from agentwall import untrusted

findings = untrusted.scan(text)                          # [dict(check, level, start, end, detail, excerpt, evidence)]
clean, findings = untrusted.sanitize(text)               # remove=REMOVABLE, images="exfil" | "all"
marked = untrusted.mark(clean, source="https://www.example.com/p", tool="fetch", mode="delimit")
marked, findings = untrusted.prepare(text, source=url, tool="fetch")   # sanitize, then mark with findings in the header
system_text = untrusted.instructions("delimit")
untrusted.worst(findings)                                # "high", "medium", "low" or None
```

A typical tool-result path: `prepare()` the result; if `worst(findings) == "high"` and the tool is not expected to return such content, hold the call for a person; pass the marked text to the model; keep `findings` in the audit log.

## Limits

- Pattern matching on English phrasings. Other languages, paraphrases, instructions split across elements or encoded in ways not decoded here (ROT13, hex, homoglyph substitution beyond mixed-script words) pass.
- The HTML handling uses the standard library parser on the markup as received: it does not run scripts, apply stylesheets, or compute layout, so text hidden by an external stylesheet, by JavaScript or by tiny contrast against a background image is not seen as hidden. Text in images (OCR) and PDFs is out of scope.
- Spotlighting reduces the effect of injected instructions in the published tests; adaptive attacks against it were not part of them, and the model in use was not tested here. Marking is text: a model can still be persuaded to ignore it.
- `strip` changes the content (offsets in findings refer to the input). Keep the original when you need evidence.
- Sources checked on 2026-12-22: the spotlighting paper (arXiv:2403.14720v1, abstract and HTML version) and the OWASP LLM01:2025 Prompt Injection page (genai.owasp.org/llmrisk/llm01-prompt-injection/). The samples in `examples/untrusted/` are fabricated (`tests/make_untrusted_sample.py`); a corpus of real poisoned pages was not used to measure false positives or misses. On Windows, `wrap` and `strip` write stdout as UTF-8 without newline translation, so the header's `sha256` matches the bytes written. Three anecdotal runs with Claude Haiku are in [field-tests.md](field-tests.md).
