package ceremony

import "context"

// The seams of the tests of the run of an adoption before its attempt, which nothing else calls yet.

// PreparedAdoption is what the run holds before its attempt.
type PreparedAdoption = adoptionPrep

// Preparation is one run of the part before the attempt, which a test can look into after a panic.
type Preparation struct{ r *run }

// NewPreparation makes the run.
func NewPreparation(ctx context.Context, in RunIn) *Preparation {
	return &Preparation{r: &run{ctx: ctx, in: in}}
}

// Run runs it.
func (q *Preparation) Run() (*PreparedAdoption, error) { return q.r.prepareAdoption() }

// Held is what the run held, whatever happened.
func (q *Preparation) Held() *PreparedAdoption { return q.r.adopt }

// PrepareAdoption runs the part of the run of an adoption before its attempt. On an error it also returns what the run held,
// released, so that a test can look at what was let go.
func PrepareAdoption(ctx context.Context, in RunIn) (*PreparedAdoption, error) {
	r := &run{ctx: ctx, in: in}
	p, err := r.prepareAdoption()
	if err != nil {
		return r.adopt, err
	}
	return p, nil
}

// VerifiedWiped says whether the verified plan was wiped.
func VerifiedWiped(v *VerifiedAdoption) bool { return v.fk.Wiped() }
