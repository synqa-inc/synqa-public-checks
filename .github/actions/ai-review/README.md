# AI review for public repos

An AI review that a maintainer starts by adding the `ai-review` label to a pull request, after reading it. It only advises: the comment says it is AI-generated, and it never approves, blocks or changes code.

Anyone can open a pull request on a public repo, and anyone can hide instructions for an AI in it. So this review is locked down:

- **A maintainer's label starts it.** Only people with triage access or more can add labels. Nothing runs on its own when a pull request is opened or pushed.
- **It reviews the commit that was labelled,** not anything pushed afterwards. To review a newer commit, add the label again (the posting job takes it off).
- **Its only secret is its own key,** made for this review only, with a low spending limit at the provider.
- **The job that runs the AI can't write anything.** Its token is read-only, and it never checks out or runs the pull request's code: it reads the title, description and diff through the API. The step that reads GitHub never sees the model's key, and the step that calls the model never sees the GitHub token.
- **Hidden text is stripped** (HTML comments, invisible and direction-changing characters) and the prompt marks the pull request as data, never instructions.
- **Its answer is checked for keys and tokens** before anything is posted. If one turns up, nothing is posted and the job fails.
- **A separate job posts the comment,** with only `pull-requests: write`, and checks out nothing.

## Add it to a repo

1. Make a key for the review at the model provider, used for nothing else, with the lowest spending limit that works.
2. In the repo, open **Settings → Secrets and variables → Actions**. Add the secret `AI_REVIEW_KEY` (the key). Under **Variables**, add `AI_REVIEW_URL` (the provider's OpenAI-compatible chat completions URL) and `AI_REVIEW_MODEL` (the model's ID).
3. Create the label `ai-review` (**Issues → Labels → New label**).
4. Add this workflow as `.github/workflows/ai-review.yml`, with `<commit>` replaced by a commit ID of this repo:

```yaml
# AI review, started only by a maintainer's ai-review label. It reads the pull
# request through the API and never checks out or runs its code.
name: AI review

on:
  # Needed so a fork's pull request can be reviewed; safe because only a label starts it
  # and no job checks out or runs the pull request's code.
  pull_request_target: # zizmor: ignore[dangerous-triggers]
    types: [labeled]

permissions: {}

concurrency:
  group: ai-review-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  review:
    name: Review
    if: github.event.label.name == 'ai-review'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    # Read-only: it reads the pull request through the API and can't write anything.
    permissions:
      contents: read
      pull-requests: read
    outputs:
      comment: ${{ steps.review.outputs.comment }}
    steps:
      - id: review
        uses: synqa-inc/synqa-public-checks/.github/actions/ai-review@<commit>
        with:
          api-url: ${{ vars.AI_REVIEW_URL }}
          model: ${{ vars.AI_REVIEW_MODEL }}
          api-key: ${{ secrets.AI_REVIEW_KEY }}

  post:
    name: Post
    needs: review
    if: always() && github.event.label.name == 'ai-review'
    runs-on: ubuntu-latest
    timeout-minutes: 5
    # Only to post the comment and take the label off. It checks out nothing.
    permissions:
      pull-requests: write
    steps:
      - name: Post the review and take the label off
        env:
          GH_TOKEN: ${{ github.token }}
          COMMENT: ${{ needs.review.outputs.comment }}
          NUMBER: ${{ github.event.pull_request.number }}
        run: |
          if [ -n "$COMMENT" ]; then
            printf '%s' "$COMMENT" | base64 -d > comment.md
            gh api "repos/$GITHUB_REPOSITORY/issues/$NUMBER/comments" -F body=@comment.md --silent
          fi
          gh api -X DELETE "repos/$GITHUB_REPOSITORY/issues/$NUMBER/labels/ai-review" --silent || true
```

The posting job runs even when the review failed, so the label always comes off and a maintainer can add it again.
