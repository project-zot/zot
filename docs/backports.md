# Backport behavior reference

Contributor PRs normally target `main`. The PR's **destination branch**
(`github.event.pull_request.base.ref`) and labels determine where its changes
are copied after merge. The source branch name does not select the destination.

The current configuration supports `main` and `support/v2.1.x` only.
Routing does not inspect the change for CVEs or decide which fixes need copying:
a maintainer selects each copy with a label naming the other branch,
`support/v2.1.x` on a PR to `main` or `main` on a PR to `support/v2.1.x`. An
unlabeled PR stays on the branch it was merged into.

## Destination and label combinations

Unless stated otherwise, these rows describe a merged PR without the
`automated-backport` label. "Open a PR" means attempt to cherry-pick the change
and open a separate PR, not merge it automatically.

| PR destination | Labels at merge | Behavior |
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
| Routing label added to an open PR | No backport until merge, provided the label remains. |
| Routing label removed before merge | No backport at merge unless the label is reapplied. |
| Routing label added after merge | Attempt the backport immediately. |
| Unrelated label added to a merged PR that already has the routing label | No new attempt. |
| Label removed after merge | No backport attempt; does not withdraw an existing generated PR. |
| PR destination changed while open | No backport yet; routing at merge uses the final destination. |

Adding a routing label after merge still requires a valid source branch name
for the selected backport destination. Labeling works for any merged PR,
including PRs merged before the label existed.
An unrelated label event is not a retry mechanism. Inspect failed workflow runs
before retrying or handling a backport manually.

## Source branch restrictions

Backport Action excludes a target whose name matches the original PR's source
branch, including when that branch belongs to a fork. The
[backport workflow](../.github/workflows/backport.yaml) checks the source branch
name after merge and fails instead of opening a PR; nothing blocks the merge
itself, so pick a valid name before merging.

| PR destination | Routing label present? | Source branch | Backport after merge |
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
4. **Backport requested later:** merge an unlabeled fix into either branch, then
   apply the other branch's label to the merged PR. That label event starts the
   backport.

The executable routing rules are in the
[backport workflow](../.github/workflows/backport.yaml).
