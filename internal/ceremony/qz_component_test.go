package ceremony_test

import (
	"crypto"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// Claims that were not counted, judged for EACH user ID and for the direct-key signature against what was counted for
// it, and not against the newest signature of the whole key. The case that this closes: a user ID with an ordinary
// self-signature at T1 and a NEWER one that cannot be counted at T2, while ANOTHER user ID has a counted signature
// newer than T2. The key-wide rule passes it, and the user ID would be signed again from the older signature.

const qzHour = time.Hour

// qzComponentKey is a key with the user ID A (a self-signature at the time of the spec, and a claim that cannot be
// counted at the offset), and the user ID B whose counted signature is two hours later.
func qzComponentKey(t *testing.T, offset time.Duration) (key []byte, aText string) {
	t.Helper()
	a := exporttest.Identity{Name: "Alpha One", Email: "alpha@example.org", Uncounted: true, UncountedOffset: offset}
	b := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, SignedOffset: 2 * qzHour}
	return exporttest.Make(t, aoSpec(a, b)).File, a.Text()
}

func TestAClaimNotOlderThanTheCountedSourceOfItsUserIDIsRefusedWhateverIsNewerElsewhere(t *testing.T) {
	retireAlpha := []qzWantedUser{{"Alpha One", "alpha@example.org", true}}
	for name, offset := range map[string]time.Duration{"one second after the source": time.Second, "at the time of the source": 0, "one hour after": qzHour, "just before the newest counted signature": 2*qzHour - time.Second} {
		for kind, want := range map[string]qzWant{"a kept user ID": {}, "a retired user ID": {Users: retireAlpha}} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				file, text := qzComponentKey(t, offset)
				_, err := qzPlan(t, file, want, qzNow)
				aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, "user ID 1 (digest "+ceremonyDigest(text)[:8]+") has 1 signature that claims", "carries no time or is as new as, or newer than, the signature that ritueel counted for it")
				if strings.Contains(err.Error(), "Alpha") {
					t.Errorf("the refusal shows the user ID: %v", err)
				}
			})
		}
	}
}

func TestAClaimOlderThanTheCountedSourceOfItsUserIDIsShownForThatUserIDAndPlanned(t *testing.T) {
	for name, offset := range map[string]time.Duration{"one second before the source": -time.Second, "an hour before": -qzHour} {
		for kind, want := range map[string]qzWant{"a kept user ID": {}, "a retired user ID": {Users: []qzWantedUser{{"Alpha One", "alpha@example.org", true}}}} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				file, text := qzComponentKey(t, offset)
				p := qzMustPlan(t, file, want, qzNow)
				var found bool
				for k, u := range p.Adoption.UserIDs {
					other := u.SHA256 != ceremonyDigest(text)
					if (u.Uncounted != 0) == other || (!other && u.Uncounted != 1) {
						t.Errorf("user ID %d: uncounted %d", k+1, u.Uncounted)
					}
					if !other {
						found = true
						line := "user ID " + qzItoa(int64(k+1)) + ": 1 signature that claims to be made by this key was not counted"
						if qzCountLines(p.Words(), line) != 1 {
							t.Errorf("the words lack %q", line)
						}
					}
				}
				if !found {
					t.Error("the user ID is not in the plan")
				}
				if p.Adoption.Counts.UncountedClaims != 1 {
					t.Errorf("the count of the key: %d", p.Adoption.Counts.UncountedClaims)
				}
				if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
					t.Errorf("the reader: %v", err)
				}
			})
		}
	}
}

func TestAClaimWithNoTimeOnAUserIDThatHasACountedSourceIsRefusedForThatUserID(t *testing.T) {
	keyID := qzEntity(t, exporttest.P384, 0, exporttest.NoSubkey).PrimaryKey.KeyId
	// B is signed two hours after A, so that the key-wide rule has a newer counted signature to compare with. A claim
	// with no time is refused by the key-wide rule first, because it makes the newest time of the claims unknown...
	alone := qzBase(qzUID{Raw: "Alpha One <alpha@example.org>", Extra: qzNoTimeClaim(keyID)}, qzUID{Raw: qzPerson, At: exporttest.Epoch.Add(2 * qzHour)})
	_, err := qzPlan(t, qzMake(t, alone).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, "it carries no time that can be compared")
	// ...and when another claim of the key has a time that is older, the key-wide rule passes and the rule of the user ID
	// refuses the one with no time, by place and digest.
	spec := qzBase(qzUID{Raw: "Alpha One <alpha@example.org>", Extra: qzNoTimeClaim(keyID)}, qzUID{Raw: "Gamma Three <gamma@example.org>", Hash: crypto.SHA224, At: exporttest.Epoch}, qzUID{Raw: qzPerson, At: exporttest.Epoch.Add(2 * qzHour)})
	_, err = qzPlan(t, qzMake(t, spec).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, "user ID 1 (digest "+ceremonyDigest("Alpha One <alpha@example.org>")[:8]+")", "carries no time")
	// The neighbour: the same key without the claim with no time.
	if _, err := qzPlan(t, qzMake(t, qzBase(qzUID{Raw: "Alpha One <alpha@example.org>"}, qzUID{Raw: qzPerson, At: exporttest.Epoch.Add(2 * qzHour)})).File, qzWant{}, qzNow); err != nil {
		t.Errorf("the neighbour: %v", err)
	}
}

func TestDirectKeyClaimsAreJudgedAgainstTheCountedDirectKeySource(t *testing.T) {
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, SignedOffset: 2 * qzHour}
	spec := func(counted bool, offset time.Duration) []byte {
		s := aoSpec(person)
		s.DirectKey, s.DirectUncounted, s.DirectUncountedOffset = counted, true, offset
		return exporttest.Make(t, s).File
	}
	for name, tc := range map[string]struct {
		counted bool
		offset  time.Duration
		refused bool
	}{
		"older by a second": {true, -time.Second, false},
		"equal in time":     {true, 0, true},
		"newer by a second": {true, time.Second, true},
		"newer by an hour, before the counted user ID": {true, qzHour, true},
		"no direct-key signature that counts, older":   {false, -time.Second, true},
		"no direct-key signature that counts, newer":   {false, time.Second, true},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := qzPlan(t, spec(tc.counted, tc.offset), qzWant{}, qzNow)
			if tc.refused {
				aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, "the direct-key signatures of the key include 1 signature that ritueel cannot count")
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !p.Adoption.DirectKey || p.Adoption.DirectUncounted != 1 {
				t.Errorf("the direct-key uncounted: %+v", p.Adoption)
			}
			if qzCountLines(p.Words(), "the direct-key signature: 1 signature that claims to be made by this key was not counted") != 1 {
				t.Error("the words lack the line of the direct-key claim")
			}
		})
	}
}
