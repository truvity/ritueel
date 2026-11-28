package openpgp

import (
	"fmt"
	"slices"
)

// ErrCertificateNotExtended marks a certificate that is not the add-only extension of an older one: its primary key packet differs, or a packet of the
// older certificate is missing from it or stands in another order, or one of the two is too long or does not split into packets. The text says which rule
// broke and holds no byte of a packet. It is also an [ErrMerge].
var ErrCertificateNotExtended error = &kindError{"openpgp: the certificate does not extend the older one", ErrMerge}

// CertExtends holds the add-only rule between two certificates as plain bytes. An input longer than [MaxForeignKeyBytes] is refused before it is split.
// Both are split into packets, with no cryptography and no reading of what a packet holds; then the first packet of the two (the primary key) must be
// identical, and the packets of old must be a subsequence of the packets of newer: each of them byte for byte as it stands in old, and in the order that
// old has them. A packet that moved (a signature under another user ID) is not in its order, and two header encodings of one packet are two packets: it
// fails closed. No packet may stand in newer more often than the larger of its count in old and 1: a user ID packet that is copied, with a copy of an
// older self-certification after it, is a second live instance for another program, while a revocation stays with the first. What newer holds besides is
// not judged: it is the business of the caller. An empty input and one that does not split into packets are refused, never a panic. The error is an
// [ErrCertificateNotExtended].
func CertExtends(old, newer []byte) error {
	if len(old) > MaxForeignKeyBytes || len(newer) > MaxForeignKeyBytes {
		return fmt.Errorf("%w: a certificate is longer than MaxForeignKeyBytes (%d bytes)", ErrCertificateNotExtended, MaxForeignKeyBytes)
	}
	op, err := certPackets(old)
	if err != nil || len(op) == 0 {
		return fmt.Errorf("%w: the older certificate does not split into packets", ErrCertificateNotExtended)
	}
	np, err := certPackets(newer)
	if err != nil || len(np) == 0 {
		return fmt.Errorf("%w: the newer certificate does not split into packets", ErrCertificateNotExtended)
	}
	if string(op[0].raw) != string(np[0].raw) {
		return fmt.Errorf("%w: the primary key packet differs", ErrCertificateNotExtended)
	}
	// the places of each packet in newer
	at := make(map[string][]int, len(np))
	for i, p := range np {
		at[string(p.raw)] = append(at[string(p.raw)], i)
	}
	// the decision: old, after its key, is a subsequence of newer when each packet is found at the first place after the one that the packet before it took
	next, found := 1, true
	for _, p := range op[1:] {
		places := at[string(p.raw)]
		j, _ := slices.BinarySearch(places, next)
		if j == len(places) {
			found = false
			break
		}
		next = places[j] + 1
	}
	if found {
		return noNewDuplicates(op, np)
	}
	// the number: the packets of old that are not in the longest run of them that stands in order in newer. A packet that stands more than once in
	// old takes the places in the order that they stand.
	taken := make(map[string]int, len(op))
	var tails []int // tails[k] is the smallest place that ends a run of k+1 packets in order
	for _, p := range op[1:] {
		places := at[string(p.raw)]
		k := taken[string(p.raw)]
		taken[string(p.raw)]++
		if k >= len(places) {
			continue
		}
		j, _ := slices.BinarySearch(tails, places[k])
		if j == len(tails) {
			tails = append(tails, places[k])
		} else {
			tails[j] = places[k]
		}
	}
	missing := max(len(op)-1-len(tails), 1)
	switch {
	case missing == 1:
		return fmt.Errorf("%w: 1 packet of the older certificate is missing or out of its order", ErrCertificateNotExtended)
	case missing > 1:
		return fmt.Errorf("%w: %d packets of the older certificate are missing or out of their order", ErrCertificateNotExtended, missing)
	}
	return nil
}

// noNewDuplicates refuses a newer certificate in which a packet stands more often than it does in the older one (or once, when the older has it not at all):
// the number of packets that are too many is in the words.
func noNewDuplicates(op, np []certPacket) error {
	was := make(map[string]int, len(op))
	for _, p := range op {
		was[string(p.raw)]++
	}
	now := make(map[string]int, len(np))
	for _, p := range np {
		now[string(p.raw)]++
	}
	more := 0
	for raw, n := range now {
		if limit := max(was[raw], 1); n > limit {
			more += n - limit
		}
	}
	switch {
	case more == 1:
		return fmt.Errorf("%w: 1 packet stands more often in the newer certificate than in the older one", ErrCertificateNotExtended)
	case more > 1:
		return fmt.Errorf("%w: %d packets stand more often in the newer certificate than in the older one", ErrCertificateNotExtended, more)
	}
	return nil
}
