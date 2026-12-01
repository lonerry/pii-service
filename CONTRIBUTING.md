# Contributing to PII Security Module

Thanks for your interest in contributing! Whether it's a new PII detector, better edge-case handling, documentation, or a bug fix, your PR is welcome.

## Development Setup

```bash
git clone https://github.com/lonerry/pii-service.git
cd pii-service/pii_service
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
```

## Running Tests

```bash
pytest tests/ -q
```

## Pull Request Guidelines

1. Fork the repository and create a feature branch (`git checkout -b feat/my-detector`).
2. Add or update unit tests in `pii_service/tests/` for any detection, policy, or API changes.
3. Make sure `pytest tests/ -q` passes with zero failures.
4. Keep PRs focused and include a short description of what changed and why.
