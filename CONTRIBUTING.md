# Contributing

Thanks for helping improve INUKA AEGIS. This is an alpha defensive research prototype; please keep contributions small, reproducible, and within its read-only scope.

## Before opening an issue

- Search existing issues first.
- For bugs, include the Python version, operating system, exact command, sanitized input shape, and observed versus expected behavior.
- Never attach real security logs, credentials, personal data, or exploitable details to a public issue. See [SECURITY.md](SECURITY.md) for private reporting.

## Pull requests

1. Fork the public repository and create a focused branch.
2. Explain the problem and behavior change in the pull request.
3. Add or update tests using synthetic fixtures only.
4. Run `python -m unittest discover -s tests -v` and the sample CLI workflow.
5. Update documentation when input formats, CLI behavior, or limitations change.
6. Keep the MIT license header and project safety scope intact.

Use meaningful commit messages, for example `Fix invalid timestamp handling` or `Add Wazuh adapter fixture coverage`.

By submitting a contribution, you agree that it may be distributed under the repository's MIT license. Please follow the community standards in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
