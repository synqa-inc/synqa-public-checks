# Synqa public checks

Two checks that GitHub runs on every pull request in every synqa-inc repo, through organization rulesets:

- [`.github/workflows/secret-scan.yml`](.github/workflows/secret-scan.yml): the **secret scan**. It looks for keys committed by accident in the pull request's commits, with gitleaks' standard rules.
- [`.github/workflows/safety.yml`](.github/workflows/safety.yml): **Synqa safety**. It blocks a risk the pull request adds: a secret-bearing file, a dependency with a known high or critical vulnerability, or a high-severity problem added to a workflow or action file. The rules are in [`.github/actions/safety/`](.github/actions/safety/).

It also holds the **AI review for public repos**, [`.github/actions/ai-review/`](.github/actions/ai-review/): an AI review that a maintainer starts with the `ai-review` label after reading a pull request. It only advises, and it is locked down because anyone can open a pull request on a public repo. Its README says how it is protected and how to add it to a repo.

## Why this repo is public

GitHub only runs an organization's required workflows in a public repo when the workflow's own repo is public too. Synqa's other shared workflows stay in an internal repo. The two checks hold no secrets and nothing about how Synqa works beyond the checks themselves, so they live here, and every Synqa repo, public or internal, uses this one copy. The AI review lives here too, so public repos can use it.

## Changing a check

A change here reaches every Synqa repo at once. Change it through a pull request, and run the checks first: `sh scripts/check.sh`. The Verify workflow runs the same tests and checks the workflow files on every pull request.

Security problems: see [SECURITY.md](SECURITY.md). Licence: [MIT](LICENSE).
