# Contributing to Outpost

Outpost is a self-hosted defensive security research toolkit. Contributions to its offline analysis, regression coverage, documentation, and reproducibility are welcome.

## Getting started

1. Open a GitHub issue to describe a bug, documentation gap or proposed improvement. Include a minimal, synthetic example where possible.
2. Fork the repository and create a branch from `main`.
3. Install the development dependencies using Python 3.12 or newer.

   ```sh
   uv venv --python 3.12
   uv pip install -e '.[dev]'
   ```

4. Run the existing checks before submitting a pull request.

   ```sh
   ruff check .
   ruff format --check --exclude '*.md' .
   mypy src/
   pytest
   ```

   On macOS, set `PKINTEL_RENDER_TMPFS_DIR="$(mktemp -d)"` before running pytest. The unit suite uses mocked external dependencies and can run without the retired hosted service. See the [deployment guide](docs/DEPLOY.md) for self-hosted integration setup.

5. Open a pull request describing the change, the affected behavior, and the checks you ran. Keep changes focused on the issue.

## Research and responsible disclosure

Please follow the project's [scope and ethics](docs/SCOPE_AND_ETHICS.md). Use synthetic or sanitized fixtures in public issues and tests. For a potential vulnerability in Outpost, follow the [security reporting instructions](SECURITY.md).

The published [research report and reproduction materials](https://doi.org/10.5281/zenodo.21826361) provide background on the analyzer's defensive design and its regression checks.
