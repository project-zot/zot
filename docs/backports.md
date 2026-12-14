# Backport behavior reference

Contributor PRs normally target `main`. The pull request's destination
branch and labels determine where its changes are copied. The source branch
name does not select the destination.

The copy starts when a labeled pull request merges, or when someone runs the
backport workflow with a merged pull request number. Adding or changing a
label does not start a run.

The current configuration supports `main` and `support/v2.1.x` only.
Routing does not inspect the change for CVEs or decide which fixes need copying:
a maintainer selects each copy with a label naming the other branch,
`support/v2.1.x` on a PR to `main` or `main` on a PR to `support/v2.1.x`. An
unlabeled PR stays on the branch it was merged into.

## Destination and label combinations

Unless stated otherwise, these rows describe a merged PR without the
`automated-backport` label when a run starts. "Open a PR" means attempt to
cherry-pick the change and open a separate PR, not merge it automatically.

| PR destination | Labels when the backport is started | Behavior |
| --- | --- | --- |
| `main` | None | No backport. |
| `main` | `support/v2.1.x` | Open a PR to `support/v2.1.x`. |
| `main` | `support/v2.1.x` plus unrelated labels | Open a PR to `support/v2.1.x`. |
| `main` | Only unrelated labels | No backport. |
| `support/v2.1.x` | None | No backport. |
| `support/v2.1.x` | `main` | Open a PR to `main`. |
| `support/v2.1.x` | `main` plus unrelated labels | Open a PR to `main`. |
| `support/v2.1.x` | Only unrelated labels, including `support/v2.1.x` | No backport. |
| Either configured branch | `automated-backport`, with or without other labels | No backport; prevents loops. |
| Any other branch | Any labels | This workflow does not run. |

Label names must match exactly. A label for another support branch does not
enable routing to that branch; adding support requires a workflow change. In
the tables below, the routing label is `support/v2.1.x` for a PR to `main` and
`main` for a PR to `support/v2.1.x`.

## PR lifecycle and label timing

| Event or state | Behavior |
| --- | --- |
| PR opened, updated, or reopened | No backport yet. |
| PR closed without merging | No backport, regardless of labels. |
| Routing label present when the PR merges | Attempt the backport. |
| Routing label missing when the PR merges | No backport. |
| Routing label added or removed while open or after merge | No backport by itself. The label is read when a run starts. |
| Backport workflow run with the pull request number | Attempt the backport when the routing label is present. |
| Workflow run for a PR that has `automated-backport` | Manual dispatch fails validation; merge-triggered runs are skipped. Neither opens a backport PR. |
| Label removed after a generated PR exists | Does not withdraw that PR. |

A later run uses the labels on the pull request at that moment, including a
pull request merged before the label existed. The source branch name still
has to be valid for the selected destination. Inspect a failed run before
starting another one.

## Source branch restrictions

Backport Action excludes a target whose name matches the original PR's source
branch, including when that branch belongs to a fork. The
[backport workflow](../.github/workflows/backport.yaml) checks the source branch
name when the backport starts and fails instead of opening a PR; nothing
blocks the merge itself, so pick a valid name before merging.

| PR destination | Routing label present? | Source branch | Backport when started |
| --- | --- | --- | --- |
| Either | No | Any | None; no backport is selected. |
| `main` | `support/v2.1.x` | `support/v2.1.x` | Fails; port the change manually. |
| `main` | `support/v2.1.x` | Any other name | Opens a PR to `support/v2.1.x`. |
| `support/v2.1.x` | `main` | `main` | Fails; port the change manually. |
| `support/v2.1.x` | `main` | Any other name | Opens a PR to `main`. |

## Generated PRs, failures, and review

- Generated PRs receive `automated-backport`. Keep that label: merging a
  generated PR must not copy the same change back, even if it also carries a
  routing label.
- Normal review, CI, DCO, and branch protections still apply. Auto-merge is off.
- Use squash or rebase merges and preserve conventional commit messages and DCO
  sign-offs. Merge commits in the cherry-picked history can cause failures.
- Missing GitHub App configuration, permissions, or destination branches can
  fail the workflow. Cherry-pick conflicts also fail the run; inspect its logs
  and any comments on the original PR, then submit a manually resolved PR for
  review. Mark manually completed backport PRs `automated-backport` too if they
  should not trigger another copy.
- Removing a routing label does not close an existing generated PR. Removing the
  loop-prevention label can allow a later qualifying event to copy changes again.

## Examples

1. **Fix needed on both branches:** open a PR to `main`, add `support/v2.1.x`,
   and merge. Review and merge the generated support PR. Its
   `automated-backport` label stops a return trip to `main`.
2. **Main-only feature:** open and merge an unlabeled PR to `main`. No support PR
   is created.
3. **Urgent support fix:** open a PR directly to `support/v2.1.x` from a branch
   such as `fix/support-regression`, and add `main` if the fix also belongs on
   `main`. Merge it, then review the generated PR to `main`. Without the label,
   the fix stays on `support/v2.1.x`.
4. **Backport requested later:** merge an unlabeled fix into either branch, add
   the other branch's label, then run the backport workflow with the pull
   request number.

The executable routing rules are in the
[backport workflow](../.github/workflows/backport.yaml).
