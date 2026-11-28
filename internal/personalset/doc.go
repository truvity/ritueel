// Package personalset judges the trust set of a personal bundle: the folder that an adoption writes under trust/, which
// holds the certificate of the adopted key and its armoured form and nothing else (record 0006, rule 12; record 0008, rule
// 5). It has no root list, no CA bundle and no keyring, so it has none of the checks of a set with a root list, and this
// package is where it is judged.
//
// The folder is trust/<number>-<8 characters of the SHA-256 of the certificate>. It holds exactly two plain files named
// <fingerprint>.pgp and <fingerprint>.asc, with the fingerprint of the key in 40 lower-case hexadecimal digits: the binary
// certificate, which is read as a later ceremony reads it against the digest that the caller holds for it, and the armoured
// form, which is exactly what [openpgp.ArmourPublicKey] writes for that certificate, byte for byte.
//
// The digest is the one that the caller holds: the entry for the .pgp file in the artifacts of the record that lists the
// set, or what the ceremony made. It is never taken from the file in the bundle, which would compare the file with itself.
//
// The package sits beside internal/trustset, and not in it, because internal/trustset imports internal/history, and the
// check of the history must use this one.
package personalset
