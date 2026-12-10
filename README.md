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
