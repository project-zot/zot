# Getting Started

## Fork Repository

[Fork](https://github.com/project-zot/zot) the zot repository on GitHub to your personal account.

```
#Set golang environment
export GOPATH=$HOME/go
mkdir -p $GOPATH/src/github.com/project-zot

#Get code
go get github.com/project-zot/zot
cd $GOPATH/src/github.com/project-zot/zot

#Track repository under your personal account
git config push.default nothing # Anything to avoid pushing to project-zot/zot by default
git remote rename origin project-zot
git remote add $USER git@github.com:$USER/zot.git
git fetch $USER

```

NOTES: Note that GOPATH can be any directory, the example above uses $HOME/go.
Change $USER above to your own GitHub username.

## Build

There are several ways to build the zot project. The resulting binaries are
produced under bin/


## Using host's toolchain

For fully-featured zot,

```
make
```

For a minimal dist-spec only zot,

```
make binary-minimal
```

For a zot that includes only the extensions that you specify,
the available extensions that can be used at the moment are: sync, scrub, metrics, search.

NOTES: When multiple extensions are used, they should be enlisted in the above presented order.

```
make binary EXTENSIONS=a,b,c
```

For a node exporter used by minimal dist-spec only zot,

```
make exporter-minimal
```

## Using container builds (stacker)

```
make oci-image
```

## Using container builds (docker)

```
make docker-image
```

# Project Structure

```
.
...
├── cmd/zot             # Source code contains the main logic
├── cmd/zxp             # Source code contains the main logic for node exporter
├── docs                # Source code for Swagger docs
├── errors              # Source code for errors
├── examples            # Configuration examples to enable various features
├── pkg/api             # Source code contains the HTTP handlers
├── pkg/cli             # Source code that handles the commandline logic
├── pkg/compliance      # Source code that handles the dist-spec compliance logic
├── pkg/exporter        # Source code used by the node exporter
├── pkg/extensions      # Source code that handles the feature extensions
├── pkg/log             # Source code that handles logging
├── pkg/storage         # Source code that handles image storage

```

## Contribute Workflow

PRs are always welcome, even if they only contain small fixes like typos or a few
lines of code. If there will be a significant effort, please document it as an
issue and get a discussion going before starting to work on it.

Please submit a PR broken down into small changes bit by bit. A PR consisting of
a lot features and code changes may be hard to review. It is recommended to
submit PRs in an incremental fashion.

### Maintenance-first changes

Target contributor PRs at `support/v2.1.x`. After a PR merges there, the
[backport workflow](.github/workflows/backport.yaml) automatically opens a PR
to `main` using [Backport Action](https://github.com/korthout/backport-action).
No label is required, and the generated PR still needs normal review and CI.
Dependabot updates also target the support branch.
Use squash or rebase merges for support PRs, retaining conventional commit
messages and DCO sign-offs in the commits that will be cherry-picked.
Do not name a support PR's source branch `main`, even in a fork: Backport Action
excludes targets matching that name. The `Backport source branch check` rejects
these PRs; rename the branch and open a replacement PR before merging.

The [maintenance branch check](.github/workflows/maintenance-branch.yaml) rejects
PRs to `main` whose patches have not appeared on `support/v2.1.x`. A weekly or
manual run checks the reverse direction for support changes still missing from
`main`. It compares zero-context patches rather than commit SHAs, preserves
whitespace, and recognizes groups of target commits represented by a source
squash. Ordinary cherry-picks and reordered independent edits do not look like
missing changes. Changes already reachable from a PR's base and clean
update-branch merges are excluded; merge-only resolutions are still checked.
Merge patches exclude imported base changes by merging both compared trees onto
the supplied base, preserving target edits in content conflicts. Grouped
comparisons try their original patches first, then the same base normalization.
Ordinary commits use their own first-parent patches.
Normalization errors fail the check rather than accepting an incomplete comparison.
Empty commits are ignored. Conflict resolutions that change a patch need maintainer review;
the check will fail until an equivalent patch exists on the source branch.

Changes intended only for `main` may target it directly. A maintainer with
repository write, maintain, or admin permission must apply the `main-only` label
to approve the exception. The workflow checks the latest label application and
the approver's current repository permission before bypassing patch comparison;
label changes rerun the check. Normal review, CI, and DCO requirements still
apply. These PRs are not automatically copied to support. Weekly and manual
support-to-main audits still run without exceptions.

The Marketplace Maintenance Branch Checker is not used because it compares
commit ancestry and would report cherry-picked changes as missing.

Maintainers must configure the following before enabling the workflow:

1. Install the workflows and maintenance check on `main`, then install them on
   `support/v2.1.x`. This initial rollout is manual. The target branch is set
   directly in the backport workflow; no `.backportrc.json` is needed.
2. Create a dedicated GitHub App with repository permissions **Contents: read
   and write**, **Pull requests: read and write**, and **Workflows: read and
   write**. Metadata read access is implicit. No Actions, administration, or
   organization permissions are needed. Disable webhooks; the workflow handles
   the merge events. Install the App only on `project-zot/zot`.
3. Set the repository Actions variable `BACKPORT_APP_ID` to the App ID and the
   Actions secret `BACKPORT_APP_PRIVATE_KEY` to its generated PEM private key.
   No PAT or separate bot account is needed. The workflow requests a token
   scoped to the current repository and the permissions above. It expires
   after one hour and is revoked at job completion. App-created PRs trigger CI.
   Workflows write access is needed to backport workflow changes, including
   Dependabot action updates.
4. Protect the App private key like a long-lived credential: rotate it,
   require maintainer review for workflow changes, and do not grant the App
   bypass access to either branch's protections. The App's token still has
   repository-wide contents write access, not just access to backport branches.
5. Require the `Maintenance branch check` status on `main` through branch
   protection or a ruleset. Adding the workflow alone does not prevent merges.
   Require `Backport source branch check` on `support/v2.1.x` as well.
   Create the `main-only` label for maintainer-approved direct-to-main changes.
   Build, test, and DCO workflows also run on support branches. Before requiring
   any additional CI status on support PRs, ensure its workflow triggers for
   `support/**`. Retain the normal required CI checks on both branches.

Backport failures, including merge conflicts, fail the workflow and are reported
on the source PR. Resolve them manually and submit the corrected backport for
review; never automatically merge conflict resolutions.

Do not delete `support/v2.1.x` while backports are outstanding. Before recreating
it from `main`, merge pending backport PRs, run the maintenance check, and verify
that both branch trees are identical. Checks fail if the support branch is
absent. Preserve these workflow files and configuration when recreating it.

To test the maintenance and source-branch checks locally, run
`bash test/scripts/check_maintenance_branch_test.sh` and
`bash test/scripts/check_main_only_exception_test.sh`.

## Develop, Build and Test

Write code on the new branch in your fork. The coding style used in zot is
suggested by the Golang community. See the [style doc](https://github.com/golang/go/wiki/CodeReviewComments) for details.

Try to limit column width to 120 characters for both code and markdown documents
such as this one.

As we are enforcing standards set by
[golangci-lint](https://github.com/golangci/golangci-lint), please always run a full 'make' on source
code before committing your changes. This will trigger compilation, unit tests
and linting. If it reports an issue, in general, the preferred action is to fix
the code. We try to enforce the guideline that code coverage doesn't drop as
code is added or modified.

## Automated Testing (via CI/CD)

Once your pull request has been opened, zot will start a full CI pipeline
against it that compiles, and runs unit tests and linters.

## Reporting issues

It is a great way to contribute to zot by reporting an issue. Well-written
and complete bug reports are always welcome! Please open an issue on Github and
follow the template to fill in required information.

Before opening any issue, please look up the existing issues to avoid submitting
a duplication. If you find a match, you can "subscribe" to it to get notified on
updates. If you have additional helpful information about the issue, please
leave a comment.

When reporting issues, always include:

Build environment (golang compiler, etc)
Configuration files of zot

Log files as per configuration.

Because the issues are open to the public, when submitting the log
and configuration files, be sure to remove any sensitive
information, e.g. user name, password, IP address, and company name.
You can replace those parts with "REDACTED" or other strings like
"****".

Be sure to include the steps to reproduce the problem if applicable.
It can help us understand and fix your issue faster.

## Documenting

Update the documentation if you are creating or changing features. Good
documentation is as important as the code itself.

The main location for the documentation is the website repository. The images
referred to in documents can be placed in docs/img in that repo.

Documents are written with Markdown. See Writing on GitHub for more details.

## Design New Features

You can propose new designs for existing zot features. You can also design
entirely new features, Please submit a proposal in GitHub issues. zot
maintainers will review this proposal as soon as possible. This is necessary to
ensure the overall architecture is consistent and to avoid duplicated work in
the roadmap.
