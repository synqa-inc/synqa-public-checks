# Issues

This repo's shared to-do list: known problems, unfinished work and anything someone noticed but didn't do, one line each, for any person or tool to pick up. Bigger work can be a GitHub issue instead. This repo is public, so nothing here names internal repos or people (see [AGENTS.md](AGENTS.md)).

## Open

- ISSUE-1 (2026-11-29): The checks follow this repo's `main`, so a bad merge here reaches every repo at once. Consider pinning the rulesets to a release tag.
- ISSUE-2 (2026-11-30): The AI review hasn't had a real run yet. On the first repo that adds it, label a pull request from a fork and confirm the diff is fetched (the compare by commit ID across a fork is untested) and the comment posts.
- ISSUE-3 (2026-11-30): The AI review drops HTML comments and Markdown reference lines from the description, but not other HTML a page hides (such as an element with the `hidden` attribute, or a Markdown reference definition that continues on a second line). Only the advice comment can be affected, because the answer is posted as plain text.

## Resolved

(none yet)
