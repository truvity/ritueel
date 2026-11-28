---
title: Your own OpenPGP key
description: Make your own OpenPGP primary offline and a daily signing subkey on a card, bind one to the other, and keep both alive, with a drill on a rehearsal card first.
sidebar:
  order: 9
---

*Design phase: `ritueel new --template personal` is built, and `ritueel apply --plan-only --import` makes the plan of the adoption of a key you already have ([If you already have a primary](#if-you-already-have-a-primary)); running that plan is not built. The steps under Steps, which make a new primary and a subkey on a card, are the plan that `ritueel apply` will follow ([issue #18](https://github.com/truvity/ritueel/issues/18), M3 for stage one); the record behind it, [record 0008](../decisions/0008-a-persons-own-key.md), is `Accepted`: a signing subkey and an authentication subkey on each day-to-day card, an encryption subkey made in software, and a software primary replaced at most every three years. The steps below make the signing subkey; the other subkeys are in [Day-to-day subkeys](#day-to-day-subkeys). The files are in [Personal OpenPGP](/reference/personal-openpgp/). Read [the OpenPGP custody chain](/learn/chain-openpgp/) first for why a primary key and a daily subkey are two keys.*

You want to sign commits and releases, and maybe log in, with a key that cannot be copied off your computer, and a primary key you can lose a card without losing. The answer is two keys: a **primary key** that signs rarely and stays offline in an encrypted file, and a **daily subkey** that is born on a card and does the signing.

## What you start with

- A card for daily use, with an OpenPGP applet and firmware 5.7 or later. Not a root card: a root card holds only root keys ([Prepare a root card](/guides/prepare-a-root-card/)).
- A place offline for the key directory, such as an encrypted drive, and a second one for a copy.
- Two places apart from both for the revocation files.
- Your password manager, with an entry for the card's PIN and, if you have no root cards, one for the key file's passphrase.

## Steps

1. **Make the bundle.** Run `ritueel new --template personal DIR`; it writes `kind: personal` and the root and user ID files. Then run `ritueel want`: set your name and address, and write one delegation called `daily` ([the file](/reference/personal-openpgp/#the-bundle)). Result: a bundle under version control.
2. **Make the primary key.** `ritueel apply --backend file --key-dir DIR` (`--key-dir` is proposed), the first `apply` of the bundle. The key file is opened as [record 0002](../decisions/0002-where-a-key-lives.md) says; a passkey on each root card is the default way (decided, not yet proven on a card: milestone M1); with no root cards, ritueel asks for a passphrase, once for each key, without echo. Result: the primary key in an encrypted file, two encrypted revocation signatures beside it in the key directory (one for *compromised*, one for *superseded*), and a first public certificate. It tells you plainly that the primary key can be copied. A key file is opened only in the offline system, except for a test root ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 22).
3. **Store the revocation files** apart from the key directory and from each other, as in [Revoke a key](/guides/revoke-a-key/). Result: you can revoke the primary key even if the key directory is lost.
4. **Make the daily subkey on the card.** Write the wanted card file of your daily card with `ritueel want`, name that card in the `card` member of the delegation `daily`, then run `ritueel apply`. Read the plan, type the first eight characters of its digest, type the card's PIN at the terminal, and open the key file as in step 2. Result: a subkey born on the card, bound by the primary key for about 13 months, with the card's attestation recorded.
5. **Use the certificate.** `gpg --import` the certificate file of the newest trust set, then follow [Sign git commits and tags](/guides/openpgp-sign-git/) or [An authentication subkey for SSH](/guides/openpgp-ssh-authentication/). Result: `gpg` signs with the card.
6. **Back up.** Copy the key directory to the second drive and commit the bundle. Run [the restore drill](/guides/run-a-drill/). Result: you know the copy opens.

## If you already have a primary

You can plan the adoption of a key you already have: ritueel reads the key you export and shows what it would keep, which user IDs it would sign again with a new end date and which signatures it would make, and it writes the plan ([record 0008](../decisions/0008-a-persons-own-key.md), rule 5). Running the plan is not built: `ritueel apply` refuses it as not built, with exit code 1 and nothing written, so in this version no key is kept, nothing is signed and nothing is published, and ritueel never changes your own OpenPGP program or its copy of the key. A subkey on a card, the yearly renewal, publishing and stage two are not built either.

The key must be a version 4 primary, RSA-4096, Ed25519 or P-384, with its secret in your own OpenPGP program (not on a card).

Make the plan on the offline system: ritueel cannot check which machine it is, and keeping that rule is yours. The places of [What you start with](#what-you-start-with) are the ones used below.

1. **Make the bundle.** Run `ritueel new --template personal DIR`. In your editor, set your name and address in `ritueel.yaml`: they become the primary user ID. In `want/roots/openpgp.yaml` write the fingerprint of your key and `valid_until`, a day at most 36 months ahead ([the file](/reference/personal-openpgp/#the-bundle)). In `want/openpgp.yaml` list further user IDs, and give `retire: true` to one that you want to retire. Result: the wanted files say which key, until when, and which user IDs.
2. **Export the key.** In your own OpenPGP program export the secret key of the primary to a file outside the bundle and outside any repository, named with letters, digits, dots, hyphens and underscores, for example `export.asc` (with GnuPG: `gpg --export-secret-keys --armor <fingerprint>`). Result: a file with the secret. Keep its passphrase if you protected it. Your key stays in your program.
3. **Make the plan.** Run `ritueel --dir DIR apply --plan-only --import export.asc`. It opens no secret and asks for no passphrase. Result: the plan in words and its digest, and a plan folder under `history/`. If it is refused (exit code 3), the text and the reason say why ([the reasons](/reference/personal-openpgp/#the-plan-of-an-adoption)): change the wanted file, or fix the key in your own program and export it again.
4. **Read the words.** Check that the fingerprint is yours, the new end of the key, what happens to each user ID (kept, new or retired), the signatures to be made, and what is left out. Certifications that other people made on your user IDs are left out of the new certificate; they stay in your own keyring and on the key servers. Result: you know what you are confirming. The plan is good for 24 hours; after that, make it again.

Keep the export file offline: it holds your secret key, and ritueel did not change it. The words of the plan also speak of a run, of a stop and of `ritueel close`, and none of these is built yet.

## Day-to-day subkeys

Planned: a signing subkey and an authentication subkey are born on each day-to-day card, one set per card. An encryption subkey is made in software (X25519; the test with mail tools is not done yet) and loaded onto each card, with a wrapped backup in the bundle, so that a lost card does not lose the mail it decrypted. The touch setting of each key is your choice; what each choice costs is written here when stage one is built ([issue #18](https://github.com/truvity/ritueel/issues/18)).

## Every year

`ritueel apply` renews what is due: it binds the subkey again for another 13 months and extends the primary key. `ritueel status` warns at 60, 30 and 14 days before the binding ends, and at 6 months, 3 months and 30 days before the primary key does.

## Change your name or address

Adding a new user ID and retiring the old one is a ceremony, not a new key: the primary certifies the new user ID, and the old one gets a revocation that says it is no longer valid. Your fingerprint and everyone's trust in it stay. Planned for M3; the wanted file of the user IDs is proposed ([issue #18](https://github.com/truvity/ritueel/issues/18)). You edit the wanted user IDs and run `ritueel apply`; it writes the plan, and you type the first eight characters of its digest. A user ID you published cannot be withdrawn; see [After a ceremony](/guides/after-a-ceremony/).

## How you know it worked

- `gpg --list-keys` shows the primary key with the subkey, and `gpg --card-status` shows the subkey on the card.
- Unplug the card and signing fails.
- `ritueel check restore` passes.

## When something goes wrong

- **The card is lost.** Without the PIN it is locked after three tries. Use the primary key to revoke the subkey and bind a new one on a new card; remove the old public key from every service that lists it ([Revoke a key](/guides/revoke-a-key/)).
- **You replace a subkey that is safe.** Retire it with a revocation for the reason "superseded", dated on the day of the switch, or let it expire; use "compromised" only for compromise. Keep the old key in your keyring: `git verify-tag` fails for a revoked and for an expired key alike (measured 2026-11-10, [the measurements](/research/openpgp-subkey-retirement-2026-11-10/)). How to check old tags is not yet measured.
- **The primary key's file is lost.** Open the copy. If every copy is gone, only the stored revocation signature remains: publish it, and start again with a new key.
- **The primary key is stolen.** What opens the key file (a root card named to open it, the recovery key's passphrase, or the file's own passphrase) is all that stands in the way. Publish the *compromised* revocation signature and make a new key.

## Drill

Make a throw-away bundle with `ritueel new --test-root` (the spelling of `--test-root` is proposed), make its primary with `ritueel apply`, bind a subkey on a rehearsal card, import the certificate into a scratch `gpg` home, sign and verify a file, then revoke the subkey with the reason "compromised" and see the signature fail to verify with `sqv` (a "superseded" revocation fails only the signatures dated after it). Nothing real is touched.
