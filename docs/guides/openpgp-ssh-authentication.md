# An OpenPGP authentication subkey for SSH

An OpenPGP key can log you in to SSH servers, and this guide is for card holders. The key is a subkey with the *authentication* flag (`A`), kept on a card, so it cannot be copied off your computer. The PIN is typed once for each insertion of the card, and a touch is needed where the key's touch setting asks for one. The primary key stays offline.

These steps use `gpg` and `ssh`, which exist today. Making the subkey with ritueel, so an offline primary key binds a subkey born on the card, is not built yet ([issue #18](https://github.com/truvity/ritueel/issues/18)). See [Not built yet](#not-built-yet). Try everything on a test key first. To learn how the primary key and the subkeys fit, read [the OpenPGP custody chain](../learn/chain-openpgp.md).

## Before you start

- A card with an authentication subkey born on it, bound by your primary key. A signing and an encryption subkey may be on the same card.
- `gpg` 2.2 or later with `scdaemon`, and an `ssh` client.
- The card's PIN in your password manager.

## Steps

These steps are way 1: gpg-agent as the SSH agent. This is the usual way. `gpg-agent` speaks the SSH agent protocol and uses the card through `scdaemon`.

1. **Turn on SSH support.** Add `enable-ssh-support` to `~/.gnupg/gpg-agent.conf`. Then restart the agent:

   ```sh
   gpgconf --kill gpg-agent
   ```

2. **Point SSH at the agent.** In your shell profile, set `SSH_AUTH_SOCK` to the output of:

   ```sh
   gpgconf --list-dirs agent-ssh-socket
   ```

3. **List the key SSH sees.**

   ```sh
   ssh-add -L
   ```

   It should print one line for the authentication subkey. If it does not, plug the card in and run this once, so `gpg` learns the key:

   ```sh
   gpg --card-status
   ```

4. **Export the public half.**

   ```sh
   gpg --export-ssh-key <fingerprint>!
   ```

   This prints the line to put in `authorized_keys`, or to hand to the CA that signs SSH certificates ([SSH](../learn/chain-ssh.md)). The `!` selects that exact subkey.

5. **Log in.**

   ```sh
   ssh host
   ```

   The agent asks for the PIN, and touches follow your card's policy.

What `gpg-agent` offers over SSH: it uses the authentication (`A`) key. It speaks Ed25519, RSA, ECDSA (P-256, P-384, P-521) and certificates of those types. It does **not** speak the FIDO `sk-*` key types. Keys on an active OpenPGP card are used without listing them. The `sshcontrol` file that lists keygrips by hand is deprecated in favour of a `Use-for-ssh` attribute on the key. Check these facts again before you rely on one: see [Sources](#sources).

## Way 2: the card through PKCS#11

An SSH client can also load a PKCS#11 module that talks to the card directly, with `PKCS11Provider` in `~/.ssh/config` or `ssh -I`. Which module you need depends on the card. OpenSC's module reads OpenPGP cards. A YubiKey's PIV applet has its own module. The key then comes from whatever the module exposes, not from `gpg`.

For a YubiKey's PIV applet, the usual module is `libykcs11`. Use it:

- For one login:

  ```sh
  ssh -I libykcs11.so user@host
  ```

- To put the card's keys in the agent:

  ```sh
  ssh-add -s libykcs11.so
  ```

- To export the public keys:

  ```sh
  ssh-keygen -D libykcs11.so -e
  ```

For a YubiKey's PIV applet, PIV slot 9a asks for the PIN once for a session and slot 9c for every signature.

Choose this when you do not want `gpg-agent` in the loop. Know the cost: a module and `scdaemon` both want the card, and a program that holds it keeps the others out. Do not run both at once, and keep the root cards, which are used only at ceremonies, away from your daily card.

## A third way: a FIDO2 key

OpenSSH can also make a key on a FIDO2 token:

```sh
ssh-keygen -t ed25519-sk
```

It has options for a resident key and for requiring the PIN. It does not use your OpenPGP key at all, and `gpg-agent` cannot serve it. Choose it when you want an SSH key that is separate from your OpenPGP identity.

## Check that it worked

- `ssh -v host` says it offers the key by its fingerprint and the server accepts it.
- Unplug the card and the login fails. That is the point.

## If something goes wrong

- **The agent offers no key.** Another program holds the card. Close it, or restart `scdaemon`.
- **A wrong PIN three times blocks the PIN.** Do not retry guesses. The admin PIN unblocks it; see [recover](../learn/recover.md) if the card is lost instead.
- **The card is lost.** The key on it cannot be used by anyone without the PIN. Remove its public key from every `authorized_keys` and CA list, then revoke the subkey ([Revoke a key](revoke-a-key.md)).

## Drill

Do all of this on a test key and a throw-away server first. End the drill by removing the key from the server and checking that the login now fails.

## Not built yet

- Making the subkey with ritueel, so an offline primary key binds a subkey born on the card.

## Sources

- [Record 0008](../decisions/0008-a-persons-own-key.md), rule 11: PIN and touch.
- The `gpg-agent` facts were read from the GnuPG manual and source on 2026-11-01 and not repeated since; check again before you rely on one.

Checked against the repository: 2026-12-17.
