package software

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// More tests of the session source. Every name starts with sm. The inner source here records every
// ask and the slice that it gave, so that a test counts the asks and looks at the memory.

// smSource answers each ask with a made-up passphrase that names the role and the number of the ask
// of that role, so that a test sees which ask an answer came from.
type smSource struct {
	mu       sync.Mutex
	asked    []Purpose
	gave     [][]byte
	fail     error // returned instead of an answer
	withErr  bool  // with fail: the answer is returned beside the error, as a sloppy source does
	answerFn func(p Purpose, n int) []byte
	gate     chan struct{} // when set, every ask waits for it to be closed
}

func (s *smSource) Passphrase(_ context.Context, p Purpose) ([]byte, error) {
	if s.gate != nil {
		<-s.gate
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 1
	for _, a := range s.asked {
		if a.Role == p.Role {
			n++
		}
	}
	s.asked = append(s.asked, p)
	var ans []byte
	if s.answerFn != nil {
		ans = s.answerFn(p, n)
	} else {
		ans = []byte(fmt.Sprintf("answer %d of role %d from the inner", n, p.Role))
	}
	s.gave = append(s.gave, ans)
	if s.fail != nil {
		if s.withErr {
			return ans, s.fail
		}
		return nil, s.fail
	}
	return ans, nil
}

func (s *smSource) count(role Role) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.asked {
		if a.Role == role {
			n++
		}
	}
	return n
}

func (s *smSource) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.asked)
}

var smRoles = []Role{KeyFile, Import, Choose}

var smModes = []struct {
	name string
	zero ZeroRole
}{
	{"ZeroPassesThrough", ZeroPassesThrough},
	{"ZeroIsRemembered", ZeroIsRemembered},
}

// smEff is the role that the inner source hears for an ask of role r: the one that was asked.
func smEff(_ ZeroRole, r Role) Role { return r }

// smRemembered says whether an ask of role r has a memory in a mode.
func smRemembered(zero ZeroRole, r Role) bool {
	return r != KeyFile || zero != ZeroPassesThrough
}

// smWord is the answer that an inner source gives to its n-th ask of a role.
func smWord(role Role, n int) string {
	return fmt.Sprintf("answer %d of role %d from the inner", n, role)
}

func smSession(t *testing.T, in PassphraseSource, zero ZeroRole) *Session {
	t.Helper()
	s, err := NewSession(in, zero)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSmHowOftenTheInnerSourceIsAskedForEachModeAndRole(t *testing.T) {
	labels := []string{"A", "B", "C", "D", "E"}
	files := []FileKind{FileOpenPGP, FileRevocation, FileX509, FileRemoval, FileOpenPGP}
	for _, m := range smModes {
		for _, role := range smRoles {
			for _, asks := range []int{1, 2, 5} {
				t.Run(fmt.Sprintf("%s/role%d/%dasks", m.name, role, asks), func(t *testing.T) {
					in := &smSource{}
					s := smSession(t, in, m.zero)
					eff := smEff(m.zero, role)
					for i := 0; i < asks; i++ {
						p := Purpose{Label: labels[i], File: files[i], Role: role}
						got, err := s.Passphrase(context.Background(), p)
						if err != nil {
							t.Fatalf("ask %d: %v", i+1, err)
						}
						if smRemembered(m.zero, role) {
							if string(got) != smWord(eff, 1) {
								t.Fatalf("ask %d answered %q, want the first answer of the inner source", i+1, got)
							}
						} else if string(got) != smWord(eff, i+1) {
							t.Fatalf("ask %d answered %q, want the answer %d of the inner source", i+1, got, i+1)
						}
					}
					want := asks
					if smRemembered(m.zero, role) {
						want = 1
					}
					if in.total() != want || in.count(eff) != want {
						t.Fatalf("the inner source was asked %d times (%d as role %d), want %d", in.total(), in.count(eff), eff, want)
					}
					// The inner source hears the label and the file as they were asked, and the role of the
					// session's answer.
					if in.asked[0] != (Purpose{Label: labels[0], File: files[0], Role: eff}) {
						t.Fatalf("the inner source heard %+v", in.asked[0])
					}
				})
			}
		}
	}
}

// An ask of one role is never answered from the memory of another, unless the mode says that the
// two are one memory (there is none now).
func TestSmAnAskIsNeverAnsweredFromAnotherRolesMemory(t *testing.T) {
	for _, m := range smModes {
		for _, a := range smRoles {
			for _, b := range smRoles {
				if a == b {
					continue
				}
				t.Run(fmt.Sprintf("%s/role%d_then_role%d", m.name, a, b), func(t *testing.T) {
					in := &smSource{}
					s := smSession(t, in, m.zero)
					for i := 0; i < 3; i++ {
						if _, err := s.Passphrase(context.Background(), Purpose{Role: a}); err != nil {
							t.Fatal(err)
						}
					}
					got, err := s.Passphrase(context.Background(), Purpose{Role: b})
					if err != nil {
						t.Fatal(err)
					}
					wantEff := smEff(m.zero, b)
					if !strings.HasPrefix(string(got), "answer ") || !strings.Contains(string(got), fmt.Sprintf("of role %d from", wantEff)) {
						t.Fatalf("the ask of role %d got %q, which is not an answer of the inner role %d", b, got, wantEff)
					}
					if smEff(m.zero, a) != wantEff && in.count(wantEff) != 1 {
						t.Fatalf("the inner source was asked %d times for role %d: the other role's memory answered", in.count(wantEff), wantEff)
					}
					// And the other way: the ask of b did not change what a is answered with.
					again, _ := s.Passphrase(context.Background(), Purpose{Role: a})
					if smRemembered(m.zero, a) && !strings.Contains(string(again), fmt.Sprintf("of role %d from", smEff(m.zero, a))) {
						t.Fatalf("after the ask of role %d the ask of role %d got %q", b, a, again)
					}
				})
			}
		}
	}
}

func TestSmEveryAnswerIsAFreshCopy(t *testing.T) {
	for _, m := range smModes {
		for _, role := range smRoles {
			if !smRemembered(m.zero, role) {
				continue
			}
			t.Run(fmt.Sprintf("%s/role%d", m.name, role), func(t *testing.T) {
				s := smSession(t, &smSource{}, m.zero)
				var held [][]byte
				want := smWord(smEff(m.zero, role), 1)
				for i := 0; i < 4; i++ {
					got, err := s.Passphrase(context.Background(), Purpose{Role: role})
					if err != nil {
						t.Fatal(err)
					}
					if string(got) != want {
						t.Fatalf("ask %d: %q after the earlier answers were cleared, want %q", i+1, got, want)
					}
					for _, prev := range held {
						if &prev[0] == &got[0] {
							t.Fatalf("ask %d shares its slice with an earlier answer", i+1)
						}
					}
					held = append(held, got)
					clear(got) // the store clears what it is given
				}
			})
		}
	}
}

func TestSmForgetSendsExactlyTheNextAskOfThatRoleToTheInnerSource(t *testing.T) {
	for _, m := range smModes {
		for _, forgotten := range smRoles {
			t.Run(fmt.Sprintf("%s/forget%d", m.name, forgotten), func(t *testing.T) {
				in := &smSource{}
				s := smSession(t, in, m.zero)
				ctx := context.Background()
				for _, r := range smRoles {
					if _, err := s.Passphrase(ctx, Purpose{Role: r}); err != nil {
						t.Fatal(err)
					}
				}
				before := map[Role]int{}
				for _, r := range smRoles {
					before[r] = in.count(r)
				}
				err := s.Forget(forgotten)
				if forgotten == Choose {
					// A new passphrase is never wrong: forgetting it is a refusal that changes nothing.
					if !errors.Is(err, ErrParams) {
						t.Fatalf("Forget(Choose): %v", err)
					}
				} else if err != nil {
					t.Fatalf("Forget: %v", err)
				}
				// Ask each role twice: only the forgotten memory may reach the inner source, and once.
				for _, r := range smRoles {
					for i := 0; i < 2; i++ {
						if _, err := s.Passphrase(ctx, Purpose{Role: r}); err != nil {
							t.Fatal(err)
						}
					}
				}
				for _, r := range smRoles {
					want := before[r]
					switch {
					case r == forgotten && forgotten != Choose && smRemembered(m.zero, r):
						want++ // exactly one more
					case r == KeyFile && !smRemembered(m.zero, KeyFile):
						want += 2 // a role without memory is always asked
					}
					if got := in.count(r); got != want {
						t.Errorf("the inner source was asked %d times as role %d, want %d", got, r, want)
					}
				}
			})
		}
	}
}

func TestSmForgetOfNothingAsksNobodyAndABadRoleIsRefused(t *testing.T) {
	in := &smSource{}
	s := smSession(t, in, ZeroIsRemembered)
	for _, r := range []Role{Import, KeyFile} {
		if err := s.Forget(r); err != nil {
			t.Fatalf("Forget(%d) of nothing: %v", r, err)
		}
	}
	for _, r := range []Role{Choose, Role(3), Role(200)} {
		if err := s.Forget(r); !errors.Is(err, ErrParams) {
			t.Fatalf("Forget(%d): %v, want ErrParams", r, err)
		}
	}
	if in.total() != 0 {
		t.Fatalf("a Forget asked the inner source %d times", in.total())
	}
	var none *Session
	if err := none.Forget(Import); !errors.Is(err, ErrParams) {
		t.Fatalf("Forget of a nil session: %v", err)
	}
	if err := none.Close(); err != nil {
		t.Fatalf("Close of a nil session: %v", err)
	}
}

// Forget(Choose) leaves the memory as it was, byte for byte, and does not drop the slot.
func TestSmForgetOfChooseForgetsNothing(t *testing.T) {
	in := &smSource{}
	s := smSession(t, in, ZeroIsRemembered)
	first, err := s.Passphrase(context.Background(), Purpose{Role: Choose})
	if err != nil {
		t.Fatal(err)
	}
	mem := s.mem[Choose]
	if err := s.Forget(Choose); !errors.Is(err, ErrParams) {
		t.Fatal(err)
	}
	if allZero(mem) || s.mem[Choose] == nil {
		t.Fatal("Forget(Choose) cleared the memory")
	}
	again, _ := s.Passphrase(context.Background(), Purpose{Role: Choose})
	if string(again) != string(first) || in.count(Choose) != 1 {
		t.Fatalf("the second answer %q differs from %q or the inner source was asked again", again, first)
	}
}

func TestSmForgetClearsTheOldAnswerInPlace(t *testing.T) {
	in := &smSource{}
	s := smSession(t, in, ZeroIsRemembered)
	if _, err := s.Passphrase(context.Background(), Purpose{Role: KeyFile}); err != nil {
		t.Fatal(err)
	}
	old := s.mem[KeyFile]
	if len(old) == 0 || allZero(old) {
		t.Fatal("nothing is remembered before Forget")
	}
	if err := s.Forget(KeyFile); err != nil {
		t.Fatal(err)
	}
	if !allZero(old) || s.mem[KeyFile] != nil {
		t.Fatal("Forget left the old answer in memory")
	}
}

func TestSmCloseClearsEveryMemory(t *testing.T) {
	for _, m := range []struct {
		name string
		zero ZeroRole
	}{{"remembered", ZeroIsRemembered}, {"passes through", ZeroPassesThrough}} {
		t.Run(m.name, func(t *testing.T) {
			in := &smSource{}
			s := smSession(t, in, m.zero)
			for _, r := range smRoles {
				if _, err := s.Passphrase(context.Background(), Purpose{Role: r}); err != nil {
					t.Fatal(err)
				}
			}
			var mems [][]byte
			for _, b := range s.mem {
				if b != nil {
					if allZero(b) {
						t.Fatal("a memory is zero before Close")
					}
					mems = append(mems, b)
				}
			}
			if len(mems) == 0 {
				t.Fatal("nothing is remembered")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			for i, b := range mems {
				if !allZero(b) {
					t.Fatalf("memory %d is not cleared by Close", i)
				}
			}
			for i, b := range s.mem {
				if b != nil {
					t.Fatalf("slot %d still points at memory", i)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatalf("a second Close: %v", err)
			}
			before := in.total()
			for _, r := range smRoles {
				if _, err := s.Passphrase(context.Background(), Purpose{Role: r}); !errors.Is(err, ErrParams) {
					t.Fatalf("an ask of role %d after Close: %v", r, err)
				}
			}
			if in.total() != before {
				t.Fatal("the inner source was asked after Close")
			}
			if err := s.Forget(Import); err != nil {
				t.Fatalf("Forget after Close: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatalf("a third Close: %v", err)
			}
		})
	}
}

func TestSmCloseDoesNotTouchTheInnerSource(t *testing.T) {
	in := &smSource{}
	s := smSession(t, in, ZeroIsRemembered)
	got, _ := s.Passphrase(context.Background(), Purpose{Role: Choose})
	_ = s.Close()
	// The answer that the caller holds is its own copy: Close does not clear it.
	if string(got) != smWord(Choose, 1) {
		t.Fatalf("Close changed an answer that the caller holds: %q", got)
	}
}

func TestSmAnInnerSourceThatFailsLeavesNothingRemembered(t *testing.T) {
	boom := errors.New("script: the entry was interrupted")
	for _, m := range smModes {
		for _, role := range smRoles {
			t.Run(fmt.Sprintf("%s/role%d", m.name, role), func(t *testing.T) {
				for _, withErr := range []bool{false, true} {
					in := &smSource{fail: boom, withErr: withErr}
					s := smSession(t, in, m.zero)
					for i := 0; i < 2; i++ {
						got, err := s.Passphrase(context.Background(), Purpose{Role: role})
						if !errors.Is(err, boom) || got != nil {
							t.Fatalf("ask %d: %q, %v", i+1, got, err)
						}
					}
					if in.total() != 2 {
						t.Fatalf("%d asks, want 2: a failure is not remembered", in.total())
					}
					for _, g := range in.gave {
						if withErr && !allZero(g) {
							t.Fatal("an answer that came with an error was not cleared")
						}
					}
					for i, b := range s.mem {
						if b != nil {
							t.Fatalf("slot %d holds memory after a failure", i)
						}
					}
					// The source recovers: the next ask goes to it and is remembered from then on.
					in.mu.Lock()
					in.fail = nil
					in.mu.Unlock()
					for i := 0; i < 2; i++ {
						if _, err := s.Passphrase(context.Background(), Purpose{Role: role}); err != nil {
							t.Fatal(err)
						}
					}
					want := 4
					if smRemembered(m.zero, role) {
						want = 3
					}
					if in.total() != want {
						t.Fatalf("%d asks after the recovery, want %d", in.total(), want)
					}
				}
			})
		}
	}
}

func TestSmAnAnswerThatBreaksTheRuleOfItsRoleIsClearedAndNotRemembered(t *testing.T) {
	cases := []struct {
		role   Role
		answer string
	}{
		{Choose, "zzqxw"},
		{Choose, "has a control\tcharacter in it"},
		{KeyFile, "zzqxw"}, // under ZeroIsRemembered the session judges it
		{Import, ""},
		{Import, strings.Repeat("x", 4097)},
	}
	for _, tc := range cases {
		in := &smSource{answerFn: func(Purpose, int) []byte { return []byte(tc.answer) }}
		s := smSession(t, in, ZeroIsRemembered)
		got, err := s.Passphrase(context.Background(), Purpose{Role: tc.role})
		if !errors.Is(err, ErrPassphrase) || got != nil {
			t.Fatalf("role %d %q: %q, %v", tc.role, tc.answer, got, err)
		}
		if tc.answer != "" && (strings.Contains(err.Error(), tc.answer)) {
			t.Fatalf("the error holds the answer: %v", err)
		}
		for _, g := range in.gave {
			if len(g) > 0 && !allZero(g) {
				t.Fatalf("role %d: the refused answer was not cleared", tc.role)
			}
		}
		if s.mem[tc.role] != nil {
			t.Fatalf("role %d: a refused answer is remembered", tc.role)
		}
	}
	// An Import answer of one character is a good one: the rule of 15 characters is not its rule.
	in := &smSource{answerFn: func(Purpose, int) []byte { return []byte("x") }}
	s := smSession(t, in, ZeroPassesThrough)
	if got, err := s.Passphrase(context.Background(), Purpose{Role: Import}); err != nil || string(got) != "x" {
		t.Fatalf("a one-character export passphrase: %q, %v", got, err)
	}
}

// Pins what the session does for the zero role when it passes through: it does not judge the answer
// (the store does), and it hands the slice of the inner source on as it came.
func TestSmAPassedThroughAskIsNotJudgedBySession(t *testing.T) {
	in := &smSource{answerFn: func(Purpose, int) []byte { return []byte("short") }}
	s := smSession(t, in, ZeroPassesThrough)
	got, err := s.Passphrase(context.Background(), Purpose{Role: KeyFile})
	if err != nil || string(got) != "short" {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestSmAskedOnceWhenManyGoroutinesAskEveryRole(t *testing.T) {
	for _, m := range []struct {
		name string
		zero ZeroRole
		want int
	}{{"remembered", ZeroIsRemembered, 3}} {
		t.Run(m.name, func(t *testing.T) {
			in := &smSource{gate: make(chan struct{})}
			s := smSession(t, in, m.zero)
			var wg sync.WaitGroup
			var mu sync.Mutex
			answers := map[Role]map[string]bool{}
			for i := 0; i < 48; i++ {
				role := smRoles[i%3]
				wg.Add(1)
				go func() {
					defer wg.Done()
					got, err := s.Passphrase(context.Background(), Purpose{Role: role})
					if err != nil {
						t.Errorf("%v", err)
						return
					}
					mu.Lock()
					eff := smEff(m.zero, role)
					if answers[eff] == nil {
						answers[eff] = map[string]bool{}
					}
					answers[eff][string(got)] = true
					mu.Unlock()
					clear(got)
				}()
			}
			close(in.gate)
			wg.Wait()
			if in.total() != m.want {
				t.Fatalf("the inner source was asked %d times, want %d", in.total(), m.want)
			}
			for eff, set := range answers {
				if len(set) != 1 {
					t.Fatalf("role %d got %d different answers", eff, len(set))
				}
			}
		})
	}
}

func TestSmForgetAndCloseBesideAsksUnderTheRaceDetector(t *testing.T) {
	in := &smSource{}
	s := smSession(t, in, ZeroIsRemembered)
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		role := smRoles[i%3]
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := s.Passphrase(context.Background(), Purpose{Role: role})
			if err != nil && !errors.Is(err, ErrParams) {
				t.Errorf("%v", err)
			}
			clear(got)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Forget(role) // Choose is refused: only the races matter here
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = s.Close()
	}()
	wg.Wait()
	if _, err := s.Passphrase(context.Background(), Purpose{Role: Choose}); !errors.Is(err, ErrParams) {
		t.Fatalf("an ask after the Close: %v", err)
	}
	for i, b := range s.mem {
		if b != nil {
			t.Fatalf("slot %d holds memory after Close", i)
		}
	}
}

func TestSmAnAskedContextThatEndedIsNotAnAskOfTheInnerSource(t *testing.T) {
	in := &smSource{}
	s := smSession(t, in, ZeroIsRemembered)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Passphrase(ctx, Purpose{Role: Choose}); !errors.Is(err, context.Canceled) || in.total() != 0 {
		t.Fatalf("%v, %d asks", err, in.total())
	}
}

// The roles of a real store. Every write of a new encrypted file asks with Choose and an opening asks
// with the zero role. A few real saves, at the low work factor.
type smFiles struct {
	fk   *openpgp.ForeignKey
	key  *Key
	revs map[string][]byte
}

func smMakeFiles(t *testing.T) smFiles {
	t.Helper()
	k := mustGenerate(t)
	return smFiles{
		fk:  adoptedNamed(t, "ed25519").foreign(t, exportPass),
		key: k,
		revs: map[string][]byte{
			"compromised": revocationFor(t, k, openpgp.Compromised),
			"superseded":  revocationFor(t, k, openpgp.Superseded),
		},
	}
}

// smWriteAll writes an adopted key file, two revocation files and an X.509 key file to the store.
func smWriteAll(t *testing.T, st *Store, f smFiles) {
	t.Helper()
	if err := st.SaveAdopted(bg(), "A", f.fk); err != nil {
		t.Fatalf("SaveAdopted: %v", err)
	}
	for _, reason := range []string{"compromised", "superseded"} {
		if err := st.SaveRevocation("A", reason, f.revs[reason]); err != nil {
			t.Fatalf("SaveRevocation %s: %v", reason, err)
		}
	}
	if err := st.SaveX509("B", f.key); err != nil {
		t.Fatalf("SaveX509: %v", err)
	}
}

func smCount(ps []Purpose, role Role) int {
	n := 0
	for _, p := range ps {
		if p.Role == role {
			n++
		}
	}
	return n
}

// smOpenAll opens the four files of smWriteAll with a source and returns the purposes it was asked.
func smOpenAll(t *testing.T, bundle, keys string, src PassphraseSource, f smFiles) {
	t.Helper()
	st, err := Open(Config{KeyDir: keys, BundleDir: bundle, Mode: ModePassphrase, Passphrases: src})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ak, err := st.OpenAdopted(bg(), "A", expectOf(f.fk))
	if err != nil {
		t.Fatalf("the adopted key file does not open: %v", err)
	}
	_ = ak.Close()
	for reason, want := range f.revs {
		got, err := st.ReadRevocation(bg(), "A", reason)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("the revocation file %s does not open: %v", reason, err)
		}
	}
	xk, err := st.OpenX509(bg(), "B")
	if err != nil {
		t.Fatalf("the X.509 key file does not open: %v", err)
	}
	_ = xk.Close()
}

// One session around a recording source: the adopted key file, the two revocations and the X.509
// key file are written with ONE ask for the new passphrase (and one for the export), and all four
// open with it.
func TestSmOneAskForTheNewPassphraseServesEveryWriteInTheRealStore(t *testing.T) {
	lowWork(t)
	f := smMakeFiles(t)
	rec := adoptedSource(exportPass)
	sess := smSession(t, rec, ZeroPassesThrough)
	st, bundle, keys := openPassStore(t, sess)
	smWriteAll(t, st, f)
	_ = sess.Close()
	ps := rec.purposes()
	if smCount(ps, Import) != 1 || smCount(ps, Choose) != 1 || smCount(ps, KeyFile) != 0 || len(ps) != 2 {
		t.Fatalf("the inner source was asked %v, want one Import and one Choose and nothing else", ps)
	}
	smOpenAll(t, bundle, keys, newPassSource(testPass), f)
	wrong := newPassSource(testPass2)
	st3, err := Open(Config{KeyDir: keys, BundleDir: bundle, Mode: ModePassphrase, Passphrases: wrong})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st3.Close() }()
	if _, err := st3.OpenAdopted(bg(), "A", expectOf(f.fk)); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("another passphrase opened the key file: %v", err)
	}
}

// Without a session every write asks for a new passphrase on its own, with the role Choose and the
// label and the kind of file, and never with the zero role. The export is asked for once.
func TestSmWithoutASessionEveryWriteAsksForANewPassphraseOnItsOwn(t *testing.T) {
	lowWork(t)
	f := smMakeFiles(t)
	rec := adoptedSource(exportPass)
	st, _, _ := openPassStore(t, rec)
	smWriteAll(t, st, f)
	want := []Purpose{
		{Label: "A", File: FileOpenPGP, Role: Import},
		{Label: "A", File: FileOpenPGP, Role: Choose},
		{Label: "A", File: FileRevocation, Role: Choose},
		{Label: "A", File: FileRevocation, Role: Choose},
		{Label: "B", File: FileX509, Role: Choose},
	}
	got := rec.purposes()
	if len(got) != len(want) {
		t.Fatalf("asked %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("ask %d is %+v, want %+v", i, got[i], want[i])
		}
	}
}

// Opening asks with the zero role, once for each file; a session built with ZeroIsRemembered turns
// the four into one ask.
func TestSmOpeningAsksTheZeroRoleAndOneRememberedAskOpensEveryFile(t *testing.T) {
	lowWork(t)
	f := smMakeFiles(t)
	st, bundle, keys := openPassStore(t, adoptedSource(exportPass))
	smWriteAll(t, st, f)

	plain := newPassSource(testPass)
	smOpenAll(t, bundle, keys, plain, f)
	ps := plain.purposes()
	if len(ps) != 4 || smCount(ps, KeyFile) != 4 {
		t.Fatalf("opening four files asked %v, want four asks with the zero role", ps)
	}
	if ps[0] != (Purpose{Label: "A", File: FileOpenPGP}) {
		t.Fatalf("the first opening asked %+v", ps[0])
	}

	rec := newPassSource(testPass)
	sess := smSession(t, rec, ZeroIsRemembered)
	smOpenAll(t, bundle, keys, sess, f)
	_ = sess.Close()
	if rec.calls() != 1 || rec.purposes()[0].Role != KeyFile {
		t.Fatalf("with ZeroIsRemembered the inner source was asked %v, want one ask with the zero role", rec.purposes())
	}
}

// A wrong passphrase that a remembered session gave is dropped with Forget(KeyFile) and the next
// open asks again; the new passphrase of a write is never offered for forgetting.
func TestSmAWrongRememberedPassphraseIsForgottenAndAskedAgain(t *testing.T) {
	lowWork(t)
	f := smMakeFiles(t)
	st, bundle, keys := openPassStore(t, adoptedSource(exportPass))
	smWriteAll(t, st, f)
	in := &smSource{answerFn: func(_ Purpose, n int) []byte {
		if n == 1 {
			return []byte(testPass2) // wrong
		}
		return []byte(testPass)
	}}
	sess := smSession(t, in, ZeroIsRemembered)
	st2, err := Open(Config{KeyDir: keys, BundleDir: bundle, Mode: ModePassphrase, Passphrases: sess})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	if _, err := st2.OpenAdopted(bg(), "A", expectOf(f.fk)); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("a wrong passphrase: %v", err)
	}
	if err := sess.Forget(KeyFile); err != nil {
		t.Fatal(err)
	}
	ak, err := st2.OpenAdopted(bg(), "A", expectOf(f.fk))
	if err != nil {
		t.Fatalf("after Forget: %v", err)
	}
	_ = ak.Close()
	if in.count(KeyFile) != 2 {
		t.Fatalf("the inner source was asked %d times, want 2", in.count(KeyFile))
	}
	if err := sess.Forget(Choose); !errors.Is(err, ErrParams) {
		t.Fatalf("Forget(Choose): %v", err)
	}
}
