# Sign git commits and tags

This guide is for holders of a signing subkey on a card. At the end, git signs your commits and tags with it.

A signed commit says that the holder of a key made it. A signed tag says that the holder of a key blessed a release point. Neither says the code is good; both say who stood behind it.

These steps use `git` and `gpg`, which exist today. Making the subkey with ritueel is not built yet. Try the steps on a test key and a scratch repository first.

## Before you start

- A signing subkey (`S`) on a card, bound by your primary key, and its public key.
- `git` and `gpg`, and the card's PIN.
- A user ID on the key with an email address you also use in git and on your hosting platform.

## Steps

These steps use an OpenPGP subkey.

1. **Tell git which key to use.**

   ```sh
   git config --global user.signingkey <fingerprint>!
   ```

   The `!` makes `gpg` use that exact subkey and not some other signing subkey.

2. **Sign by default.**

   ```sh
   git config --global commit.gpgsign true
   git config --global tag.gpgsign true
   ```

   Without these settings, sign each commit or tag by hand:

   ```sh
   git commit -S
   git tag -s
   ```

3. **Make a commit and a tag in the scratch repository.** `gpg-agent` asks for the PIN, and the card may ask for a touch.

4. **Check them.**

   ```sh
   git log --show-signature -1
   git verify-commit HEAD
   git verify-tag <tag>
   ```

   All three commands read `gpg`'s verdict; they need the public key in your keyring.

5. **Upload the public key to your platform** (below) and push.

   Not built yet: ritueel is to print the key file, the link and the platform tool's command. For GitHub that command is `gh gpg-key add FILE`. The text it prints is proposed. It holds no token ([After a ceremony](after-a-ceremony.md)).

## How platforms decide a signature is verified

A platform cannot see your primary key or your card. It checks three things:

| Platform checks | What it means for you |
|---|---|
| The signature is valid and made by a key the platform has. | Upload your public key to your account, with the subkeys. |
| The key's user ID includes the email of the committer. | The email in the key must be one you also use in git. |
| That email is verified on the account. | Verify the email on the platform first. |

GitHub and GitLab show a "Verified" badge when all three hold. If you rotate the subkey, upload the new public key. What happens to old commits differs, so do not assume. Check these facts again before you rely on one: see [Sources](#sources).

| | GitHub | GitLab |
|---|---|---|
| When the check happens | At push time. The result is stored and never re-checked. | When the page is shown, against the keys on the account. |
| After a key expires, is revoked or is rotated | Old commits keep their status. Expired and revoked keys can be uploaded to keep old commits verified, and then show as expired or revoked. | Revoking a key in GitLab makes past and future commits unverified. Deleting a key leaves old commits verified. |
| Commits made in the web interface | Signed by GitHub's own key, which rotated on 2024-01-16, so older ones show an expired key. | Signed by a key configured on the instance. |

So a platform's badge is a convenience, not a record of trust. Choose a soft revocation reason (*superseded*) for retirement and a hard one (*compromised*) for theft ([Revoke](../learn/revoke.md)). Keep your own list of which keys signed which period.

Some platforms offer *vigilant mode*, which marks unsigned commits as unverified instead of leaving them unmarked. Turn it on: an attacker's commit in your name is then visible.

## SSH signing as an alternative

Git 2.34 and later can sign with an SSH key (`gpg.format ssh`). Both platforms show it as verified once the SSH public key is registered as a signing key. An authentication-only key does not verify on GitLab, which wants a key whose usage includes signing.

Locally, `ssh-keygen -Y verify` with an `allowed_signers` file checks a signature. Its options can limit a key to a namespace and a time window, which the platforms do not document.

SSH signing is simpler. It ties the signature to the key and not to an OpenPGP identity. Prefer OpenPGP when you use the same personal key for other work, such as SSH login. Prefer SSH signing when git is all you sign.

## Check that it worked

- `git verify-commit` says a good signature from the expected fingerprint.
- The platform shows the commit as verified.
- Unplug the card and try to commit: it fails.

## If something goes wrong

- **"Unverified" with a good local signature.** The email in the key does not match the commit's, or the email is not verified on the account.
- **Signing fails in an editor or in CI.** `gpg` has no terminal for the PIN prompt. Set `GPG_TTY=$(tty)`, or use a pinentry program that has a window.
- **The card asks for a touch you did not expect.** A background process is signing. Find it before you touch.

## Sources

- Making the subkey with ritueel: [issue #18](https://github.com/truvity/ritueel/issues/18).
- [Record 0008](../decisions/0008-a-persons-own-key.md), rule 9: why to prefer OpenPGP when the same key also serves SSH login.
- The second table above was read from the platforms' documentation on 2026-11-01 and not repeated since; check again before you rely on it.
- The GitLab web-interface cell was read from GitLab's documentation on 2026-12-17.

Checked against the repository: 2026-12-17.
