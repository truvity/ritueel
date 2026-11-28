---
title: Run a drill
description: Practise a recovery on test keys, run the restore check on your real bundle and read the report, so that the first real recovery is not the first.
sidebar:
  order: 7
---

*Design phase. The restore check of a copy of a person's own key directory is built, with its report; the scripts are specified in [Drills and the restore check](/reference/drill/) ([issue #68](https://github.com/truvity/ritueel/issues/68), [issue #20](https://github.com/truvity/ritueel/issues/20)); the reasons are in [record 0007](../decisions/0007-changing-and-losing-a-root.md). The ideas are in [The history](/learn/the-history/).*

A ceremony happens about once a year, so nobody is practised, and the day you need a recovery is the worst day to learn it. A drill is a practice with a known start and a known end, on test keys, in which a mistake costs nothing. There are two kinds, and you run both: the **walk-through**, on test keys, and the **restore check**, on your real bundle.

## What you start with

- The ritueel repository, or the drill scripts from it, and a scratch directory.
- For a walk-through on cards: two rehearsal cards, prepared as in [Prepare a root card](/guides/prepare-a-root-card/), whose serials you put in the environment. Never a card that holds or will hold a real root.
- For the restore check: the copy of the key directory, the bundle, the passphrase of the key files, and the end of the history from where you kept it.

## Steps: a walk-through

1. **Pick the drill.** The list is in [the reference](/reference/drill/#walk-throughs): start with the adoption drill (M4), the lost-card walk-through.
2. **Set up.** `drills/lost-card/setup.sh` makes a scratch bundle with a test root of keys A and B and one intermediate. Result: the start state, and nothing real.
3. **Run it.** `drills/lost-card/run.sh` runs the steps of [A lost root card](/guides/lost-root-card/). On rehearsal cards, add `--cards` and give the serials; it pauses at every PIN and every touch. Result: a card is out of use, a replacement root key is added, and the intermediate is certified again.
4. **Check it.** `drills/lost-card/check.sh` checks the end state against the checks of the guide, and writes a report with how long each ceremony took, from the ceremony records. Result: pass or fail, and a time from loss to refusal.

## Steps: the restore check

1. **Run it** on each copy. `ritueel check restore --key-dir COPY --expect-last DIGEST --accept-not-run 3 --dir BUNDLE`. Result: seven lines, one for each step, each `passed`, `failed` or `not run`.
2. **Read every line.** A step that did not run is not a step that passed. Give it what it lacked (the digest for step 2), or accept it by its number if it cannot run. Step 3, the signed commits, is not built, so it is accepted today.
3. **Keep the original key** in your own OpenPGP program until a copy has passed. The check never says that the original may go.
4. **Commit the report.** The check wrote `drills/<time>-restore.json` into the bundle. Commit it in your own repository. It proves nothing by itself: it is your note that a check ran.

## How you know it worked

- The walk-through ends with `check.sh` passing, in CI and once on rehearsal cards.
- The restore check exits 0, with no step left `not-run` that you did not accept, and its report is in `drills/`.
- The report of a walk-through, and the report of the restore check, say how long each step took. Write the total next to the date: that is what a real loss costs.

## When something goes wrong

- **A revocation file is missing or its digest differs.** Step 6 fails. Find the right copy now. This is the failure the drill exists to find; it costs nothing today and everything on the day.
- **The passphrase does not open the copy.** Exit 4, and it is not asked again. Run it again with the right passphrase. A copy that opens only under another passphrase is not the copy you thought it was.
- **Step 5 fails.** The key file is not in the copy, is damaged, or holds another key than the adopted one. Make the copy again from the original.

## Drill

Run the adoption drill twice: once in CI-style on test roots, and once on rehearsal cards. Then run the restore check on a copy of a key directory with one revocation file deleted, and read how it fails.
