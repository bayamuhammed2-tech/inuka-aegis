# Development guide

## Requirements

- Python 3.10 or newer.
- Git and `pip` for editable installation.
- No runtime dependencies, credentials, `.env`, database, or network service.

The package uses setuptools as its PEP 517 build backend. `pip install -e .` may need access to a Python package index the first time if the local environment does not already have a compatible setuptools build requirement. The application itself has no third-party runtime dependencies.

## Set up

Create and activate a virtual environment, then install the local package:

```powershell
# Windows PowerShell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

```bash
# Linux
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Run tests and sample

```text
python -m unittest discover -s tests -v
python -m aegis.cli data/demo_events.jsonl --config config/aegis.json --output work/findings.json
```

For a fresh sample input, run `python -m aegis.demo --output work/demo_events.jsonl`. Generated files in `work/` are ignored by Git.

## Code practices

- Keep event parsing separate from detection logic.
- Do not interpret or execute content from event records.
- Keep evidence traceable to input IDs or JSONL line numbers.
- Reject invalid timestamps and policy configuration instead of silently substituting values.
- Add tests for expected behavior, malformed input, and false-positive controls when changing the engine.
- Use only synthetic, non-sensitive fixtures in tests and documentation.
- Keep new dependencies justified, documented, and compatible with local use.

## Platform support

The code is standard-library Python and includes a CI matrix for Windows and Ubuntu. Local verification should be reported separately from CI status. Do not describe a platform/version combination as verified until its workflow has passed.

## Release preparation

Before creating a public release, confirm the Windows and Ubuntu CI matrix is green, run the sample from a fresh environment, review the dependency/build metadata, inspect the changes for secrets and private data, update `CHANGELOG.md`, then tag the matching version (for example, `v0.3.0`) and publish release notes. Do not publish a release while any platform check is pending or failing.
