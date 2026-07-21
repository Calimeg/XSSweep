<div align="center">

# XSSweep

**Modern reflected & stored XSS scanner with automatic WAF bypass**

[![Python](https://img.shields.io/badge/python-3.8+-blue?style=for-the-badge&logo=python)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)](LICENSE)
[![Updated](https://img.shields.io/badge/updated-2026-blue?style=for-the-badge)]()

---

XSSweep is a **fork** of [**PwnXSS**](https://github.com/pwn0sec/PwnXSS) by Andripwn / Pwn0sec team. The original project was **abandoned in 2019** (v0.5 Final, no updates since). XSSweep rewrites and greatly expands it with:

</div>

- Stored XSS detection
- Automatic WAF/filter probing & bypass
- Context-aware detection (script, attribute, URL, HTML body)
- Mutation XSS (mXSS) payloads
- Concurrent crawling
- Clean codebase — no dead code

## Features

| Capability | Details |
|------------|---------|
| **Reflected XSS** | URL params, form inputs (GET/POST), link queries |
| **Stored XSS** | POST → re-GET verification across same-domain linked pages |
| **Auto WAF detection** | Probes `<>` `"'` `()` `/` — auto-enables bypass on `entity` or `blocked` |
| **WAF bypass** | 5 encoding layers (URL, double URL, HTML entity, hex entity, unicode JS, base64) + `auto` mode |
| **Context detection** | Identifies injection context: `html_body`, `attribute`, `script_js`, `url` |
| **Multi-payload fuzzing** | 60+ tags × 100+ event handlers — context-aware combinations |
| **mXSS** | Specialized payloads for parser differentials |
| **Crawler** | BFS same-origin crawl with configurable depth |
| **JSON output** | Structured vulnerability reports with full details |
| **No browser** | Pure HTTP detection — no Playwright/Puppeteer needed |
| **Random User-Agent** | Each scan uses a random UA from a pool of 5 current browsers (Chrome, Firefox, Safari, Edge) to reduce WAF fingerprinting |

## Quick start

```bash
# Dependencies
pip install -r requirements.txt

# Crawl + scan a target
python pwnxss.py -u "https://public-firing-range.appspot.com/reflected/index.html" --depth 1

# Single URL (no crawl)
python pwnxss.py --single "http://labs.cai.do/xss.php?name=test"
```

### Example output

```text
**************************************************
[11:43:55] [INFO] Checking connection to: http://labs.cai.do/xss.php?name=test
[11:43:55] [INFO] Connection established 200
[11:43:55] [INFO] Filter probe: {'angle': 'raw', 'quote': 'raw', 'paren': 'raw', 'slash': 'raw'}
[11:43:55] [INFO] Detected reflection context: html_body
[11:43:55] [CRITICAL] Detected XSS (GET) at https://labs.cai.do/xss.php?name=<svg onerror=...>
[11:43:56] [CRITICAL] Detected XSS (GET) at https://labs.cai.do/xss.php?name=<style><img src=x onerror=alert(1)></style>

====================== RÉCAPITULATIF DU SCAN ======================
 Cible : http://labs.cai.do/xss.php?name=test
 Type                 Trouvés  Exemple
─────────────────────────────────────────────
 URL paramètre       1        https://labs.cai.do/xss.php?name=...
 Mutation XSS        5        https://labs.cai.do/xss.php?name=...
 Multi-payload       1        https://labs.cai.do/xss.php?name=...
 TOTAL               8
==================================================================
```

## Usage

```
usage: pwnxss -u <target> [options]
```

### Options

| Argument | Description |
|----------|-------------|
| `-u` | Target URL (crawl mode) |
| `--depth` | Crawl depth (default: 2) |
| `--single` | Single URL scan, no crawl |
| `--method` | `0` = GET, `1` = POST, `2` = GET+POST (default: 2) |
| `--payload` | Custom payload string |
| `--proxy` | Proxy as JSON: `{"https":"https://10.10.1.10:1080"}` |
| `--cookie` | Cookies as JSON (default: `{"ID":"1094200543"}`) |
| `-o, --output` | Export findings to JSON file |

### WAF Bypass

| Argument | Description |
|----------|-------------|
| `--waf` | Force WAF bypass mode (auto-detected if WAF present) |
| `--bypass` | Bypass level: `1` = basic, `2` = aggressive, `3` = extreme (default: 1) |
| `--encoding` | Force encoding: `none`, `url`, `double_url`, `html_entity`, `hex_entity`, `auto` (`auto` selects `html_entity` when filters block angle brackets) |
| `--no-verify` | Disable TLS certificate verification (useful for self-signed certs) |

### Info

| Argument | Description |
|----------|-------------|
| `--list-payloads` | Show sample payloads and exit |
| `--list-tags` | Show available HTML tags |
| `--list-events` | Show available event handlers |
| `--about` | Show project info |

## How it works

```text
Target URL
    |
    +-- 1. Fetch page
    |
    +-- 2. Combined probe -- a single request injects the filter-chars
    |      (<> " ' () /) + a context marker, detecting entity /
    |      blocked / raw AND the injection context (script, attribute,
    |      URL, HTML body) in one round-trip
    |
    +-- 3. WAF detection -- benign payload -> <script>alert(1)</script>
    |      +-- if blocked -> auto-enable bypass
    |
    +-- 4. Scan phases:
    |      +-- URL parameters (GET)
    |      +-- Forms (GET + POST)
    |      +-- Link parameters
    |      +-- Multi-payload fuzzing (context-adaptive)
    |      +-- mXSS (mutation XSS)
    |      +-- Stored XSS (re-fetch after POST)
    |
    +-- 5. Summary + JSON export
```

## Accuracy & performance notes

- **Style / mXSS reflections are correctly detected.** A payload reflected inside an enclosing `<style>`/`<script>` is confirmed exploitable when it carries its own active tag (the HTML parser can mutate it out of the non-executable context).
- **Combined probe.** Filter probing and context detection run in a single HTTP request instead of 5, roughly halving the request overhead per scanned URL.
- **Crawler URL normalization.** Fragments are stripped and the netloc/path lowercased before the `visited` set, avoiding duplicate crawls of the same page.
- **Finding deduplication.** Results are deduplicated by `(url, parameter, type, payload)` so the same vulnerability reported from multiple pages is saved only once.
- **Extended stored-XSS check.** After a POST, same-domain pages linked from the current page are also re-fetched to catch stored payloads rendered elsewhere.
- **`--encoding auto`.** When filters entity-encode or strip angle brackets, payloads are automatically HTML-entity encoded.

## Project structure

```
XSSweep/
├── pwnxss.py              # CLI entry point
├── requirements.txt       # Python dependencies
├── README.md
└── lib/
    ├── core.py            # Scan engine (detection, forms, stored XSS)
    ├── encoder.py         # Payload encoding (URL, entity, hex, unicode, base64)
    ├── payloads.py        # Payload generation (tags × events)
    ├── crawler/
    │   └── crawler.py     # BFS web crawler (threaded)
    └── helper/
        ├── helper.py      # Session, colors, user-agents
        └── Log.py         # Colored logging
```

## Limitations

| Limitation | Explanation |
|------------|-------------|
| **DOM-based XSS** | XSSweep analyzes raw HTTP responses. If the payload is injected by client-side JavaScript (`innerHTML`, `document.write`, `location.hash`…), it never appears in the server response → not detectable. A headless browser (Playwright/Puppeteer) is required for this type of XSS. |
| **No JavaScript execution** | The script does not execute JavaScript. It reads the HTML returned by the server, not the DOM generated after script execution. |
| **Authentication** | Supported via `--cookie`, but not complex session handling (multi-step login forms, dynamic CSRF tokens). |
| **Single-page apps (SPA)** | Apps that load all content via XHR/Fetch after initial page load are not crawled correctly. |

## Disclaimer

XSSweep is a security tool intended for **authorized testing only** — to help defenders find and fix reflected/stored XSS vulnerabilities in applications they own or have explicit permission to test.

- Only use it against targets you are authorized to scan.
- Scanning systems without permission may be illegal in your jurisdiction.
- The authors are **not responsible** for any misuse or damage caused by this tool.
- Use the included public test labs (e.g. `labs.cai.do`, `xss-game.appspot.com`, `public-firing-range.appspot.com`) to try it safely.

## Credits

Originally based on [**PwnXSS**](https://github.com/pwn0sec/PwnXSS) (v0.5 Final, 2019) by **Andripwn** and the **Pwn0sec** team. Completely rewritten and extended.

## License

MIT
