# Security Check

An offline, read-only defensive audit CLI by TechNova Labs. The GitHub repository is named NovaAudit. Use it on files you own or are authorized to review. It does not connect to hosts, execute inputs, scan networks, identify exploitability, or include payloads.

| Module | What it reports |
| --- | --- |
| `integrity` | SHA-256 and optional comparison with an expected digest |
| `logs` | Aggregate severity counts for one local JSONL file, without log messages |
| `config` | Pass, review or unknown for four explicitly defined boolean fields in a local JSON file |
| `headers` | Seven configuration signals in a manually saved response-header snapshot, with remediation hints |

Run with Python 3.10+ and no third-party packages:

    python novaaudit.py integrity examples/config.json
    python novaaudit.py config examples/config.json
    python novaaudit.py logs examples/events.jsonl
    python novaaudit.py headers examples/response-headers.json
    python -m unittest -v

Each module reads one explicitly selected regular file up to 8 MiB (256 KiB for response headers) and emits JSON. Output is not a security certification. Exit codes: 0 for a completed audit, 1 for an expected digest mismatch, or 2 for invalid input. The example data is fictional. For a site you manage, enter only relevant response header names and values in the sample JSON shape. Leave out cookies, tokens, and private data. A pass is a configuration signal for that one snapshot, not proof of application security.

## Install and run the example

Install Python 3.10 or later, download the source from GitHub, and open a terminal in the extracted folder. No packages are required. Use `python3` instead of `python` if that is the command on your device.

```sh
python novaaudit.py headers examples/response-headers.json
```

The header report returns seven configuration signals with pass, review or not-applicable states and individual remediation hints. A pass is not a vulnerability clearance.

![Actual Security Check example output](docs/example-output.png)

## How it is built

novaaudit.py uses bounded reads, separates config, integrity, logs and header rules, and formats JSON without copying original header values. test_novaaudit.py covers mismatches, invalid inputs, symlinks and output privacy.

Run the automated checks with `python -m unittest -v`.

## Browser workspace

[Download the two-page Word quick-start guide](docs/Security%20Check.docx?raw=true).

From this repository, run the static page on loopback:

```sh
python -m http.server 8080 --bind 127.0.0.1 --directory web
```

Open http://127.0.0.1:8080 and choose **Load example**. The fictional fixture shows **7 observed · 0 for review · 0 not assessed**. Choose **Set as baseline**, replace the example's `nosniff` value with `other`, and review again. The comparison shows **MIME sniffing: Observed → Review**. Export the JSON report if you need to keep the summary; **Clear all** removes the input, comparison and results from the page.

![Desktop browser workspace running the built-in sample](docs/header-review-1280.webp)

[View the captured phone layout](docs/header-review-390.webp)

The browser workflow accepts one manually supplied response block, at most 32,768 characters. It makes no target requests, needs no account, contains no analytics and keeps the baseline only in memory. The exported report contains fixed signal names, states, guidance and status changes, not raw header values. Still, remove cookies, tokens, identifiers and private URLs before pasting. This tool does not validate certificates, verify authentication, or assess policy effectiveness. “Observed” means a reviewed pattern was present; “Review” includes missing, unsupported, or ambiguous values. For example, [report-only CSP does not enforce a policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy-Report-Only), and [default-src does not stand in for frame-ancestors](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors). Status changes are not full diffs of policy values. The CLI keeps its separate JSON snapshot input format.

The UI separates rendering and export (`web/app.js`) from bounded parsing, seven checks and baseline comparison (`web/policy.js`). Run `node tests/web-policy.cjs` for browser-independent policy tests. With the Python Playwright package and Chromium installed, run `python tests/web-ui.py` (set `CHROMIUM_PATH` to use a system executable). Browser tests exercise responsive layouts, the example, change detection, clearing, redaction and zero requests after loading the page.

### Browser policy precedence

The browser reviewer handles the first directive per enforced CSP policy. An observed enforced `frame-ancestors` directive prevents treating the older X-Frame-Options value as the operative finding. Broader or uncertain framing rules stay marked for review. For Referrer-Policy, the last recognized value across the supplied fields wins; unknown tokens do not replace it. These are snapshot review rules, not a browser conformance or vulnerability test. See [W3C CSP framing](https://www.w3.org/TR/CSP3/#frame-ancestors-and-frame-options) and [W3C Referrer Policy parsing](https://www.w3.org/TR/referrer-policy/#parse-referrer-policy-from-header).
