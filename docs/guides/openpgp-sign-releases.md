# Sign software and releases

A release signature lets a user check that the file they downloaded is the one you published. It only means something if the user knows which key to trust and the key's custody is sound. At the end you have signed release files, a published key and fingerprint, and verify steps for users. This guide is for a project that publishes release files.

The steps use `gpg` and `sqv`, which exist today. The release key, its full keyring file and the guide's drill are not built yet. Your pipeline builds and signs the package from the keyring file. No release is signed until the project's root is adopted and drilled. Try everything on a test key first.

## Before you start

- A release signing subkey held in a key store (a card, or a cloud key service), bound by a primary key. The primary key stays in its root key store, a root card or a cloud key ([the OpenPGP chain](../learn/chain-openpgp.md)).
- The release files, built reproducibly if you can.
- A place to publish: your site, your repository's releases, a package repository.

## Steps

1. **Sign: make a checksum file.**

   ```sh
   sha256sum *.tar.gz > SHA256SUMS
   ```

2. **Sign each file, or the checksum file, with a detached signature.** Signing the checksum file covers every file in it with one touch.

   ```sh
   gpg --armor --detach-sign --local-user <fingerprint>! SHA256SUMS
   ```

   It writes `SHA256SUMS.asc`. A detached signature sits beside the file and does not change it. So the same file can be fetched with or without verification.

3. **Check your own signature** with `gpg` and `sqv`, as a user would.

   ```sh
   gpg --verify SHA256SUMS.asc SHA256SUMS
   ```

4. **Publish the public key and its fingerprint.** The signature is worthless if users get the key from the same place an attacker could change. Publish in more than one place:

   - the **fingerprint**, in full (40 hexadecimal characters), on your project's own site over HTTPS, in the release notes, and in the repository;
   - the **public key**, as a file next to the release, and in a **keyring package** that a package manager installs ([keyring package](../reference/keyring-package.md));
   - for mail-based identities, a Web Key Directory entry;
   - a **keyserver**, if you list one. After the ceremony, `ritueel publish` (proposed, not built yet) sends the public key to the keyservers you list, after your typed confirmation. The release page and the how-to-verify page are your pipeline's.

   Also publish the revocation, if there ever is one, in the same places. Say in the instructions that users should check the fingerprint, and show how.

5. **Verify a download: give your users these steps.**

   1. **Get the key from the keyring package, or import it,** and check that its fingerprint is the one on the project's site.

      ```sh
      gpg --fingerprint <fingerprint>
      ```

   2. **Check the signature.** The safest way is `sqv`.

      ```sh
      sqv --keyring release-keyring.pgp SHA256SUMS.asc SHA256SUMS
      ```

      With `gpg`, run this:

      ```sh
      gpg --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS
      ```

      Accept the result only if it contains `GOODSIG` and `VALIDSIG` with your fingerprint and does not contain `REVKEYSIG` or `EXPKEYSIG`.

   3. **Check the file against the checksum.**

      ```sh
      sha256sum -c SHA256SUMS --ignore-missing
      ```

   **Never treat the exit status of `gpg --verify` as the decision.** `gpg` reports a good signature for a revoked key, and `gpgv` and apt ignore revocations. See [OpenPGP release keys](../learn/openpgp-release-keys.md#revocation). See [Sources](#sources).

## How others publish it

- **The Linux kernel** signs each release and tells users to find the signer's key through the Web Key Directory: `gpg2 --locate-keys user@kernel.org`.
- **Tor** tells users to import its key with `gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org`, and check with `gpgv --keyring ./tor.keyring file.asc file`.
- **Smaller tools** often use minisign or signify, with a short public key printed on the site. They are simpler, and no package manager reads them.

See [Sources](#sources).

Publish **version 4** certificates, as GitHub, GitLab, apt and rpm consumers need ([the OpenPGP chain](../learn/chain-openpgp.md)).

## Where the key lives

A release key that sits in a file on a build server can be copied. Prefer a subkey held in a card or a cloud key service. Then signing is a call that CI makes with its own identity and audit trail, and the private key cannot be taken. The key is replaced, not copied, when custody changes ([Rotate](../learn/rotate.md)). Compare the options in [Where a key lives](../learn/key-stores.md).

ritueel's own releases are planned to follow the same rule. The proof of a release of ritueel will be a checksum file. A release subkey that the project's root binds will sign it, with a keyless signature beside it. There will be no personal signature of the maintainer.

## Check that it worked

- A clean machine that has only the keyring package and the site's fingerprint verifies the release.
- A modified file fails the checksum, and a modified signature fails the check.
- After a revocation drill, a machine with the new keyring refuses the revoked key.

## Sources

- [Record 0009](../decisions/0009-release-keys-and-the-keyring.md): the package built from the keyring file, and ritueel's own releases.
- [Record 0009](../decisions/0009-release-keys-and-the-keyring.md), rule 26: `ritueel publish`, the release page and the how-to-verify page.
- Measured on 2026-11-01 and not repeated since: what `gpg`, `gpgv` and apt do with a revoked key.
- Read on 2026-11-01 and not repeated since: how the Linux kernel, Tor and smaller tools publish their keys.

Check again before you rely on one.

Checked against the repository: 2026-12-17.
