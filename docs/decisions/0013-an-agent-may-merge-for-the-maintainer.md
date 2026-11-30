# 0013 — An agent that works for the maintainer may merge a pull request when its checks pass

**Status:** Accepted
**Date:** 2026-11-30

## Decision

1. The maintainer may let an agent that works for the maintainer merge pull requests. The permission is the maintainer's standing word, and the maintainer can take it back at any time. Without it, the agent hands over the pull request URL, the head sha and the CI result, and the maintainer merges.
2. A delegated merge needs all of these: every required check passed on the exact head commit, so that a check that failed, is missing, was skipped or still runs means no merge; the findings of the review agent and of the code scanners on the pull request are answered or fixed; and a change that touches key handling, signing, revocation, trust files or the hand-off contract carries its short security note.
3. The merge is a rebase pinned to the checked head (`gh pr merge <n> --rebase --match-head-commit <sha>`), one pull request at a time, never stacked. When `main` moved after the checks ran and what landed touches the same command, package or page, the checks run again on the new `main` before the merge.
4. The repository requires a review, and a pull request opened under the maintainer's own account cannot receive one from the maintainer. A delegated merge therefore uses the maintainer's administrator right (`--admin`), for that and for nothing else: never to pass a required check that did not pass.
5. After the merge the agent looks at the workflows on `main` (the site deploy, the Go tests) and reports the pull request URL, the head sha and the result to the maintainer.
6. Four things are never delegated: deciding scope; accepting or rejecting a decision record; changing `GOVERNANCE.md`, which the maintainer merges; and tags and releases.
7. A record is accepted by the maintainer, on the pull request or to the agent, and then merged with status `Accepted`, by the maintainer or under the delegation. The merge follows the acceptance and is not the acceptance. An agent never accepts a record on its own.
8. The delegation ends when the first of the rules of the list "Later" in `GOVERNANCE.md` takes effect: from then on a person other than the author reads a change before it lands.
9. The review agent stays read-only and stays a different agent from the one that wrote the change.

## Why

There is one maintainer and no release yet. If the maintainer merged everything, each change would wait for one person, although the checks, the review agent and the code scanners have already read it. The delegation moves the merge to the agent and keeps the decisions (scope, records, governance, releases) with the maintainer. The conditions make the merge as strict as the one a person would make: the same checks on the same commit, and the same pinned head.

## What it costs

- No person reads a change before it lands; the maintainer reads after. This is acceptable only at today's stage, with one maintainer and no release. It ends with rule 8.
- The review agent's findings are answered by the agent that wrote the change, so a merge is as safe as the checks and the review agent are good.
- The administrator right can also pass a required check that did not pass. Rule 4 and the maintainer's word are all that hold it back, and the maintainer can see every merge in the history of `main`.
- The rules in `GOVERNANCE.md`, `AGENTS.md`, the workflow page and the `open-pr` skill follow this record.

## Roads not taken

- **The maintainer merges everything.** Every change is read by a person before it lands, but there is one person, so each change waits for that person.
- **A second human reviewer.** It gives a person's read before the merge and satisfies the required review without the administrator right, but there is none today.
- **GitHub's own auto-merge.** It merges when the checks pass without an agent's act, but a ruleset bypass belongs to the actor that merges, so auto-merge does not carry the review exception of rule 4.

## Not yet proven or only proposed

None.
