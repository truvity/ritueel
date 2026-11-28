package ceremony_test

import (
	"errors"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// MakeAdoptionPlan as a whole: what it is given, what it refuses before it writes, and that the plan of a test root
// is as it was.

func TestMakeAdoptionPlanRefusesWhatIsNotAnAdoptionOrHasNoKey(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	x509 := pfMustFind(t, pfFiles())
	if _, err := ceremony.MakeAdoptionPlan(x509, k.File, aoClockEnv()); err == nil {
		t.Error("a plan of an adoption was made for the first apply of a test root")
	}
	if _, err := ceremony.MakeAdoptionPlan(nil, k.File, aoClockEnv()); err == nil {
		t.Error("a plan was made for no Found")
	}
	adopt := aoMustFind(t, aoFiles(k.Fingerprint))
	if _, err := ceremony.MakeAdoptionPlan(adopt, nil, aoClockEnv()); pfKind(err) != "usage" {
		t.Errorf("no export: %v (%s)", err, pfKind(err))
	}
	if _, err := ceremony.MakeAdoptionPlan(adopt, k.File, ceremony.Env{}); err == nil {
		t.Error("a plan was made with no clock")
	}
	// The plan of the first apply of a test root does not take an adoption, and it is not refused for being one.
	if _, err := ceremony.MakePlan(adopt, pfEnv()); !errors.Is(err, ceremony.ErrNotBuilt) {
		t.Errorf("MakePlan of an adoption: %v", err)
	}
	if p, err := ceremony.MakePlan(x509, pfEnv()); err != nil || p.Adopts() || len(p.Births) != 2 {
		t.Errorf("MakePlan of a test root: %v", err)
	}
}

func TestAFoundWhoseWantedFilesAreNotThoseOfTheReadersIsNotPlanned(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	f := aoMustFind(t, aoFiles(k.Fingerprint))
	f.Wanted[0].Data = append(f.Wanted[0].Data, '#') // a comment that no reader read
	if _, err := ceremony.MakeAdoptionPlan(f, k.File, aoClockEnv()); err == nil {
		t.Error("a plan was made from a file that is not the file that was read")
	}
	f = aoMustFind(t, aoFiles(k.Fingerprint))
	f.Applies[0].Object = "openpgp/B"
	if _, err := ceremony.MakeAdoptionPlan(f, k.File, aoClockEnv()); err == nil {
		t.Error("a plan was made for a key that the wanted file does not have")
	}
}

func TestARefusalThroughMakeAdoptionPlanWritesNothingAndHasItsReason(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	spec := aoSpec()
	spec.Variant = 1
	other := exporttest.Make(t, spec)
	dir := pfWrite(t, aoFiles(other.Fingerprint))
	before := tree(t, dir)
	f, err := ceremony.Find(t.Context(), ceremony.FindInput{FS: pfOpen(t, dir), Now: aoClockEnv().Now})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ceremony.MakeAdoptionPlan(f, k.File, aoClockEnv())
	var refused *ceremony.RefusedError
	if !errors.As(err, &refused) || len(refused.Reasons) != 1 || refused.Reasons[0] != ceremony.ReasonImportKeyDiffers {
		t.Fatalf("err = %v", err)
	}
	sameTree(t, "MakeAdoptionPlan", before, tree(t, dir))
}

func TestThePlanIsMadeAtTheCeremonyTimeOfTheClockOnceInWholeSeconds(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	reads := 0
	env := aoClockEnv()
	env.Now = func() time.Time { reads++; return aoClock.Add(123456789 * time.Nanosecond) }
	p, err := ceremony.MakeAdoptionPlan(aoMustFind(t, aoFiles(k.Fingerprint)), k.File, env)
	if err != nil || reads != 1 || !p.Time.Equal(aoClock) || p.Name != "20261126T120000Z-apply" {
		t.Errorf("%v: %d reads, time %v", err, reads, p.Time)
	}
}
