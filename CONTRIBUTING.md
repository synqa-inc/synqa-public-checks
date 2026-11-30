# Contributing

Thanks for your interest. These checks run on every Synqa repo, so changes need a careful review.

1. Open an issue first for anything bigger than a small fix, saying what you saw and how to see it again.
2. Fork the repo, make a branch (`fix/...`, `feature/...` or `docs/...`), and keep the change small.
3. Run the tests: `python3 -m unittest discover -s .github/actions/safety -q`.
4. Open a pull request and answer the questions in its template. A maintainer approves before any workflow runs on it.

Security problems: don't open an issue; follow [SECURITY.md](SECURITY.md). By contributing you agree your work is shared under the [MIT licence](LICENSE), and to follow the [code of conduct](CODE_OF_CONDUCT.md).
