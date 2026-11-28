---
title: Personal OpenPGP
description: The personal bundle and its ritueel.yaml, what differs from a company bundle, the primary and daily subkey profiles, and the ceremonies of a person's key.
sidebar:
  order: 15
---

*Partly built: `ritueel new --template personal` and the readers of a person's wanted files work, and `ritueel apply --plan-only --import FILE` makes the plan of the adoption of a person's own OpenPGP key, and a run of that plan is refused as not built; the subkeys and delegations on cards, renewal, retirement, publishing, a change of the user IDs, an adoption with a cloud key store and stage two are not built. This is the page that [record 0008](../decisions/0008-a-persons-own-key.md) leaves for the details, and that record is `Accepted`. It decides the profile, how long a person's primary lives, the two stages of the key, the day-to-day subkeys and how a subkey is retired. The [hand-off contract](/reference/hand-off-contract/#openpgp-subkey) carries the signing and the authentication capability, with their test vectors. The code is [issue #18](https://github.com/truvity/ritueel/issues/18): stage one and stage two are M3. How to use the result is in [Sign git commits and tags](/guides/openpgp-sign-git/) and [Your own OpenPGP key](/guides/personal-openpgp/).*

There is no key the company issues to staff: every person uses OpenPGP as their own key ([record 0008](../decisions/0008-a-persons-own-key.md)). A person's own OpenPGP key is the same ritual as a service's subkey: a key is made in a key store and bound under a primary. Here the primary is the person's, offline in a key file, and the subkeys are born on the person's cards. ritueel runs it with the engine of the company case, with the X.509 half switched off.

## The bundle

A person's own key has a bundle of its own. A person who also runs a company keeps the personal bundle apart from the company's, and the same pair of root cards may serve both ([record 0003](../decisions/0003-root-cards.md)).

```yaml
version: 1
kind: personal
person:
  name: Ben Example
  address: ben@example.com
policy:
  stores: [openpgp-card, software]
  min_firmware: 5.7.0
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
```

The other wanted files of the bundle are the root file, one delegation file for each key, and, when the person wants further user IDs, `want/openpgp.yaml`:

```yaml
# want/roots/openpgp.yaml
version: 1
kind: openpgp
encryption: true
keys:
  - {label: A, role: adopted, fingerprint: "89abcdef0123456789abcdef0123456789abcdef", valid_until: "2029-11-26"}
```

```yaml
# want/delegations/daily.yaml
version: 1
type: openpgp-subkey
root: openpgp
capability: sign
card: day-ben
```

```yaml
# want/openpgp.yaml
version: 1
user_ids:
  - {name: Ben Example, address: ben@work.example.com}
```

`kind: personal` replaces `name` and `release_address` with `person` (a name of 1 to 64 characters and an address) and is otherwise [the same file](/reference/bundle/#ritueelyaml). `require_name_constraints` is `true` here too. A personal bundle has no X.509 key, so the rule has nothing to check. It is additive: a file without `kind` is a company bundle. The stores are `openpgp-card` and `software`; `piv` is reserved for stage two. The person is the one primary user ID of the key, and `want/openpgp.yaml` holds only further ones. A delegation is one key: `daily` (`capability: sign`) and `ssh` (`capability: authenticate`) are wanted delegation files under the OpenPGP root, each naming one card in `card` ([a delegation file](/reference/bundle/#a-delegation-file)). A card has a capability once, and a bundle holds at most 16 delegations.

| Part | In a company bundle | In a personal bundle |
|---|---|---|
| Roots | Keys `A` and `B` (two cards), or one cloud key. | One root, of the kind OpenPGP, with one key, `A`, the primary, and no X.509 key. |
| `root.json` | Has `x509_spki_sha256`. | Has no X.509 member. |
| Trust files | Root list, CA bundle, CRLs, SSH CA key list, keyring file. | The person's public certificate in the trust set, `<fingerprint>.pgp` and `.asc`, and nothing else; `check history` judges the set as a whole ([the hash chain](/reference/ceremony-record/#the-hash-chain)). |
| Hand-off check 3 | The primaries equal those on the root list. | They equal the bundle's one primary ([the contract](/reference/hand-off-contract/#what-the-certifier-checks-1)). |
| Target number of root keys | 2 or 1. | 1; `status` raises no `root-set` finding for it. |
| Adding, retiring or revoking a root key | [As the transitions page says](/reference/transitions/). | The same, with the OpenPGP half only: no cross-certificate. |
| The software root | A test root only for a company. | The real primary, in the encrypted file backend ([the software store](/reference/software-store/)). |

## The profiles

The primary is the profile of [the OpenPGP primary](/reference/bundle/#the-openpgp-primary) with two changes: its one user ID is `<name> <address>` of the person, and it is made in the `software` store with the encrypted file backend, whose key file is `A.openpgp.key.age` in the key directory, opened as [record 0002](../decisions/0002-where-a-key-lives.md) says. It is valid 36 months and extended at each use. The wanted root file names an adopted primary only for now ([below](/reference/personal-openpgp/#stage-one-an-adopted-primary)).

The two subkeys are the subkeys of [the contract](/reference/hand-off-contract/#openpgp-subkey): ECDSA P-384, version 4, a back-signature made by the subkey, a binding of about 13 months. The signing subkey (`daily` above) has key flags `0x02`; the authentication subkey (`ssh` above) has `0x20` and serves SSH through `gpg-agent` ([the guide](/guides/openpgp-ssh-authentication/)). One set of signing and authentication subkeys is born on each day-to-day card.

The encryption subkey is the exception: it is X25519, made in software, loaded onto each day-to-day card, and has a wrapped backup in the bundle, so that a lost card does not lose the mail it decrypted ([record 0008](../decisions/0008-a-persons-own-key.md)). The personal ceremony itself makes it and the primary binds it; it is not a capability of the hand-off contract. The wrapped backup's format and the command are fixed with stage one ([issue #18](https://github.com/truvity/ritueel/issues/18)). The touch setting of each key is the holder's choice, and [the guide](/guides/personal-openpgp/) says what each choice costs.

## The commands

| Command | Does | Needs a person |
|---|---|---|
| `ritueel new --template personal DIR`, then `ritueel apply --plan-only --import FILE` | `new` is built: it makes the bundle folder and the starter files `ritueel.yaml` (with `kind: personal`), `want/roots/openpgp.yaml` and `want/openpgp.yaml`, and no key. `apply --plan-only --import FILE` makes the plan of the adoption of the key in the root file ([the plan of an adoption](/reference/personal-openpgp/#the-plan-of-an-adoption)); running the plan is refused as not built, with exit code 1 and nothing written. The run will make the revocation signatures ([revocation material](/reference/revocation-material/)) and the first certificate. | Yes |
| A wanted delegation file for a key on a day-to-day card, then `ritueel apply` | One ceremony: the card makes the subkey of the delegation, with its capability, and its back-signature, the primary binds it, and the certificate is rebuilt. The card is the only one connected, or the one named with `--with`. It writes the request and the proof into `requests/` like any requester, then answers them. | Yes |
| An edit of the wanted user IDs, then `ritueel apply` | One ceremony: the primary certifies the new user ID, and the old user ID gets a revocation that says it is no longer valid (record 0008, rule 16). The fingerprint and all trust stay. The certificate is rebuilt. Proposed: it also makes the new user ID primary, and the file of the user IDs is open ([issue #18](https://github.com/truvity/ritueel/issues/18)). | Yes |

Everything else is planned: `ritueel apply` renews the binding when it is due, 60 days before its end date; renewing the end of the primary is not built; `status` warns at 60, 30 and 14 days for the binding and at 6 months, 3 months and 30 days for the primary; and the reasons in the wanted root file, `check material` and `check restore` work as for a root.

### The ceremony of a day-to-day subkey

`apply` does this in one ceremony, in this order:

- **The plan** holds the card's serial and slot, the creation time of the subkey, the validity of the binding and the number of touches. The subkey is a birth, so the binding is a derived signature ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md)). The person confirms by typing the first eight characters of the plan digest, as always.
- **The birth.** The attempt is written; the card makes the key on its OpenPGP applet and the back-signature, after the user PIN is verified at the terminal.
- **The attestation.** The card's attestation of the key is read with the maker's command (`80 FB 01 00` on a YubiKey) and checked against the attestation bundle ([cards](/reference/cards/#the-attestation-bundle)). Until the encoding of the extensions under `1.3.6.1.4.1.41482.5` is measured, the key is recorded as attested and no PIN or touch policy is enforced from it.
- **The binding.** The primary's key file is opened as [record 0002](../decisions/0002-where-a-key-lives.md) says, and the primary binds the subkey. The fingerprint is shown first.
- **The end.** ritueel checks the result, writes the certificate, and writes the ceremony record last.

A lost card is answered with a wanted delegation file for a key on a new card, then `ritueel apply`, after the primary has revoked the old subkey (a subkey revocation, type `0x28`, made by the primary at that ceremony). No pre-made file is needed, because the primary is a file.

## Stage one: an adopted primary

A person who already has a primary, with years of certifications, may adopt it as it is, as a software key in a key file ([record 0008](../decisions/0008-a-persons-own-key.md)). This is one of the two stated exceptions to "nothing is imported" ([record 0002](../decisions/0002-where-a-key-lives.md), rule 2).

- The key is marked `adopted` in its `root.json` ([the bundle](/reference/bundle/#rootjson)).
- It may be RSA-4096, Ed25519 or P-384 and without expiry on arrival, so it may lie outside the profile above until it is replaced.
- It gets an expiry at adoption, and is replaced within three years of adoption, or moved to stage two.

The wanted root file names it with its fingerprint and the day it expires, `valid_until`, which is at most 36 months ahead. The adoption is built as a plan, and its run is not ([issue #18](https://github.com/truvity/ritueel/issues/18)). Stage two and the subkeys are not.

### The plan of an adoption

The person exports the secret key from their own OpenPGP program as a file, and runs `ritueel apply --plan-only --import FILE` on the personal bundle. The file must lie outside the bundle and outside the work tree of a repository that holds it. The plan reads the public facts of the file only: it opens no secret and asks for no passphrase. It keeps the SHA-256 of the file, and neither its name nor its place. The key must be a version 4 primary, RSA-4096, EdDSA on Ed25519 or ECDSA on P-384, and the file must hold its secret.

The plan, shown in words and written to `history/<ceremony>/plan.json`, holds:

- the facts of the key: fingerprint, algorithm, creation time, whether the secret is protected by a passphrase, how the key ends today, and its new end, which is `valid_until` at 00:00 UTC;
- each user ID and what happens to it: kept and signed again, new, or retired. The person of `ritueel.yaml` is the one primary user ID. A user ID that the wanted files do not name is kept;
- every signature, with the digest of the bytes it signs: a new self-signature for each user ID that stays or is new, and for the direct-key signature when the key has one, each with the new end; a revocation that says "no longer valid" for each retired user ID; and a revocation of the whole key for each reason, `compromised` and `superseded` always and the others that `revocation_reasons` of the root file lists;
- the subkeys, which are shown and not changed;
- what is left out of the certificate that ritueel keeps, such as certifications that other people made, and what the adoption does not do;
- the files a run writes, and the wanted files the plan used.

Delegation files, the encryption subkey and requests are left out, each with its reason. A key that cannot be adopted is refused with exit code 3 and one of these reasons, and nothing is written:

| Reason | When |
|---|---|
| `import-in-bundle` | The file lies inside the bundle or inside the work tree of a repository that holds it. |
| `import-refused` | The file is not one transferable key that ritueel takes: it is longer than 8 MiB, or has a version, an algorithm or a count of packets, user IDs or subkeys that is not taken. The text says which. |
| `primary-no-secret` | The file does not hold the secret of the primary, for example a public key, or a key whose secret is on a card. |
| `import-key-differs` | The key in the file is not the `fingerprint` of the root file. |
| `key-revoked` | A revocation by the key itself revokes it. |
| `revocation-unread` | A revocation of the key, of a user ID or of a subkey was made by another key or cannot be read, so the key may be revoked although its certificate does not show it. |
| `uncounted-newer` | A signature claims to be the key's own and ritueel cannot count it, and it is not older than the newest signature that ritueel counted. |
| `time-before-key` | The clock is not after the newest signature that counts in the key, or is before the key was made. |
| `expiry-bound` | `valid_until` is not after the time of the plan, or is more than 36 months after it. |
| `user-id-text` | A wanted user ID has a text that is refused. |
| `user-id-existing` | A live user ID of the key cannot be signed again, because it is not UTF-8 or holds a control or format character, and the wanted files do not retire it. |
| `user-id-not-live` | A user ID to retire is not on the key, or is revoked already; or a wanted user ID is on the key and revoked already. |
| `no-live-user-id` | No user ID of the key would stay live, so a new user ID has none to take its key flags and preferences from. |
| `template-ambiguous` | The new primary user ID would take its key flags and preferences from one of the live user IDs, and they do not agree. |
| `user-id-local` | A live user ID, or the direct-key signature, is marked as not exportable, and a new signature would publish it. |
| `adoption-limit` | The key would have more than 32 user IDs, a user ID is longer than 2048 bytes, or the new certificate would pass a limit of the reader. |
| `adoption-refused` | Any other refusal of the planning of the signatures. The text says why. |

A wanted file that fails its check, a file that cannot be read, a bundle that is not open to an adoption, and an open attempt are refused as they are for any `apply` ([the commands](/reference/cli/#built-so-far)). The words of the plan already describe a run and a stop, and name `ritueel close`; a run is not built, and neither is `close`, so these lines say what is planned.

### Running a plan

Not built. `ritueel apply --import FILE --key-dir DIR` and `ritueel apply PLAN --import FILE --key-dir DIR` refuse a bundle that adopts a key as not built, with exit code 1 and nothing written. The run will take the confirmation and the passphrases, keep the key in an encrypted key file and write the certificate.

## Stage two: card-born primaries

Decided, not built; it depends on the root cards and their proofs (M1, M3). Card-born primaries come after adoption ([record 0008](../decisions/0008-a-persons-own-key.md)).

:::note[Not yet proven]
The layout is decided and not yet proven. Two primaries are born, one on each root card, in the personal bundle's row ([record 0003](../decisions/0003-root-cards.md)). One is published; the other is a standby that the published one certifies. Both are keys of the person's one OpenPGP root. The standby is the answer to a card that has no backup. The old key vouches for the published one, with an overlap, and then ends ([record 0007](../decisions/0007-changing-and-losing-a-root.md)). Record 0008 lists the layout under Not yet proven or only proposed.
:::

## Retiring a subkey

A subkey that is replaced is retired by a revocation with the reason "superseded", dated on the day of the switch, or by expiry; "compromised" is for compromise only ([record 0008](../decisions/0008-a-persons-own-key.md)). What the verifiers do with each was measured on 2026-11-10: [the research note](/research/openpgp-subkey-retirement-2026-11-10/).

## Changing a name or address

Adding and retiring a user ID of an OpenPGP primary is a ceremony like any other: a new self-certification by the primary, and the old user ID gets a revocation that says it is no longer valid, not compromised. The fingerprint and all trust stay, which a new key for a new address would lose. It is done by editing the wanted user IDs and running `apply`, and for a person's own key it is part of M3 ([record 0008](../decisions/0008-a-persons-own-key.md), rule 16). The plan of an adoption shows the wanted user IDs, and the adoption applies them in its own ceremony. A change of the user IDs after an adoption is not built. A published copy of the old user ID cannot be withdrawn; the revocation is what servers and hosts can show. After the ceremony ritueel prints the next steps; the guide is [After a ceremony](/guides/after-a-ceremony/).

## Follow-ups

- The personal bundle and its first `apply`, the ceremony of the day-to-day subkeys, the adoption of a primary, the encryption subkey with its wrapped backup, the output and the tests on a rehearsal card ([issue #18](https://github.com/truvity/ritueel/issues/18)).
- Stage two on the root cards, after the card proofs ([issue #11](https://github.com/truvity/ritueel/issues/11)).
- The schema of `ritueel.yaml` for `kind` and `person`, and the vectors of the `openpgp-card` proof ([issue #18](https://github.com/truvity/ritueel/issues/18)).
