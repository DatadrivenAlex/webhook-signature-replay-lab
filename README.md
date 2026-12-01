# Webhook Signature & Replay Guard Lab

A small, dependency-free Python reference implementation for verifying raw-body HMAC signatures, timestamp freshness, and replay protection.

## Why this exists

This repository is a compact, reproducible portfolio exercise focused on one concrete reliability problem. It uses local fixtures and deterministic Python code; it does not call external model providers or claim production deployment.

## What it demonstrates

- A small, inspectable Python API with explicit result types and failure reasons.
- Tests for normal behavior, edge cases, and rejected inputs.
- Reproducible local execution with no runtime dependencies.

## Run

```bash
python -m venv .venv
. .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[test]"
pytest
ruff check .
```

## Scope and limitations

Educational reference implementation only. Review the module docstring and tests for the exact assumptions. It is not a complete production service, security certification, or evidence that a model has been validated on real-world data.
