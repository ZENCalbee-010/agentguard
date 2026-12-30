# Contributing to AgentGuard

Thank you for your interest in contributing to **AgentGuard**!

## Ways to Contribute

- **Security & Policy Rules:** Improve intent-bound authorization checks, context analyzers, or indirect prompt injection test cases.
- **Benchmarks & Reproducibility:** Add benchmark adapters, evaluation scripts, or regression tests under `tests/` and `experiments/`.
- **Documentation:** Improve English/Thai documentation, examples, and architecture notes.

## Development Workflow

1. Fork the repository and create a branch from `main`.
2. Install dependencies (`pip install -e ".[dev]"` or `pip install -r requirements-lock.txt`).
3. Run the test suite (`pytest`) before opening a pull request.
4. Keep pull requests focused, include tests for behavioral changes, and avoid committing secrets or `.env` files.
