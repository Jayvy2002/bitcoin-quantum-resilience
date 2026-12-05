# Contributing

Use focused branches and PRs. Start with an issue describing the research question, hypotheses, alternatives, sources, assumptions, risks and acceptance criteria. Include exact source revisions, reproducible commands, tests, raw results and negative findings. Update decision records when changing architecture. Disclose AI assistance and check all citations/code; the author remains responsible. Do not commit secrets, generated binaries, real wallets, unlicensed source or unsupported claims.

Docs/model changes: run `python scripts/check_repo.py` and `python -m unittest discover -s tests -v`. Crypto, wallet and consensus changes: independent expert review and applicable [gates](security/README.md); no self-approval or automatic merge based on CI alone. Keep changes small; use the PR template. Respect upstream licenses. Contributions are made under the repository's MIT license unless explicitly agreed otherwise.
