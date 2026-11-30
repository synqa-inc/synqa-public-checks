# AI review for public repos

An AI review that a maintainer starts by adding the `ai-review` label to a pull request, after reading it. It only advises: the comment says it is AI-generated, and it never approves, blocks or changes code.

Anyone can open a pull request on a public repo, and anyone can hide instructions for an AI in it. So this review is locked down:

- **A maintainer's label starts it.** Only people with triage access or more can add labels, and a label added by an app or bot is ignored. Nothing runs on its own when a pull request is opened or pushed.
- **It reviews the commit that was labelled,** not anything pushed afterwards. To review a newer commit, add the label again (the posting job takes it off). Check the latest commit just before you add the label: something pushed between your read and the label would be reviewed unread.
- **Its only secret is its own key,** made for this review only, with a low spending limit at the provider. The key lives in an `ai-review` environment that only the default branch's workflows can use.
- **The job that runs the AI can't write anything.** Its token is read-only, and it never checks out or runs the pull request's code: it reads the title, description and diff through the API. The step that reads GitHub never sees the model's key, and the step that calls the model never sees the GitHub token.
- **What's hidden is shown or dropped, never trusted.** Invisible and direction-changing characters are shown to the model as `[U+XXXX]`, so it can point them out. What the page doesn't show in the title and description (HTML comments, and Markdown reference lines such as `[//]: # (note)`) is dropped; the diff is sent as a reviewer sees it, up to 60,000 characters. When it is longer, the comment says that only part of it was reviewed. The pull request sits between two marker lines with a new random value each run, so its text can't close the data block, and the prompt says it is data, never instructions.
- **Its answer is checked for keys and tokens** before anything is posted. If one turns up, nothing is posted and the job fails. The answer is posted inside a plain-text block, so links, images, HTML and @-mentions in it don't work: it can't ping people or apps, or show a link that looks like ours.
- **A separate job posts the comment,** with only `pull-requests: write`, and checks out nothing.

Never make it a required check: it only advises.

## Add it to a repo

1. Make a key for the review at the model provider, used for nothing else, with the lowest spending limit that works.
2. In the repo, open **Settings → Environments → New environment**, name it `ai-review`, and under **Deployment branches and tags** choose **Selected branches and tags** and add the default branch (usually `main`). In that environment, add the secret `AI_REVIEW_KEY` (the key) and the variables `AI_REVIEW_URL` (the provider's OpenAI-compatible chat completions URL) and `AI_REVIEW_MODEL` (the model's ID).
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

# Per label, so adding another label doesn't cancel a review.
concurrency:
  group: ai-review-${{ github.event.pull_request.number }}-${{ github.event.label.name }}
  cancel-in-progress: true

jobs:
  review:
    name: Review
    # Only a person's label: one added by an app or bot is ignored.
    if: github.event.label.name == 'ai-review' && github.event.sender.type == 'User'
    environment: ai-review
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
    if: always() && github.event.label.name == 'ai-review' && github.event.sender.type == 'User'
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

The posting job runs even when the review failed, so the label always comes off and a maintainer can add it again. If the label is still on after a run (for example, it was taken off and added again quickly, and the first run was cancelled), take it off and add it again.
