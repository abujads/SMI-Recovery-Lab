# Contributing to SMI Recovery Lab

Contributions to open-source SSD recovery research, reproducible tests, documentation and bug reports are welcome.

## Getting started

Use Python 3.10 or newer. Clone the repository, create a separate branch and run `python -m unittest discover -v` before submitting a pull request. Offline tests do not require a physical SSD. Use the synthetic samples included in the repository.

## Reporting issues

Include the software version, OS, controller family, NAND ID (if relevant), steps to reproduce, expected and observed results, and sanitized logs. Distinguish simulated/offline results from live hardware observations. Do not upload customer data, disk images containing personal information, credentials, proprietary firmware, loaders or commercial software resources without authorization.

## Pull requests

Explain the change and its limitations, add tests where applicable, keep unrelated changes separate, and document any hardware verification that remains outstanding. Do not present unverified controller protocols or native translator support as working functionality. Test experimental loader operations only on expendable hardware you are authorized to use. Keep the existing safety checks and do not run hardware tests on customer drives.

By submitting original contributions, you agree to license them under GPL-3.0-only. You must have the right to submit all included material. See [LICENSE](LICENSE).
