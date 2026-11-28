package files_test

import (
	"reflect"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func TestChangesReadsTheAppliedMemberIntoItsTypedForm(t *testing.T) {
	applied := func(entries ...any) func(map[string]any) { return set("applied", entries) }
	one := func(change, object string) any { return map[string]any{"change": change, "object": object} }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want []files.AppliedChange
		bad  bool
	}{
		"no applied":         {edit: nil, want: []files.AppliedChange{}},
		"one adoption":       {edit: applied(one("adopt", "openpgp/A")), want: []files.AppliedChange{{Change: files.ChangeAdopt, Object: "openpgp/A"}}},
		"an identity change": {edit: applied(one("identity", "openpgp/A")), want: []files.AppliedChange{{Change: files.ChangeIdentity, Object: "openpgp/A"}}},
		"two entries in order": {edit: applied(one("create", "x509/A"), one("create", "x509/B")),
			want: []files.AppliedChange{{Change: "create", Object: "x509/A"}, {Change: "create", Object: "x509/B"}}},
		"an entry that is text":    {edit: applied("adopt"), bad: true},
		"a member that is a count": {edit: applied(map[string]any{"change": "adopt", "object": 1}), bad: true},
		"a third member":           {edit: applied(map[string]any{"change": "adopt", "object": "x", "why": "y"}), bad: true},
		"no object":                {edit: applied(map[string]any{"change": "adopt"}), bad: true},
	} {
		t.Run(name, func(t *testing.T) {
			rec, err := files.ReadRecord(encode(t, applyDoc(), c.edit))
			if err != nil {
				t.Fatalf("ReadRecord: %v", err)
			}
			got, err := rec.Changes()
			if c.bad {
				if err == nil || got != nil {
					t.Fatalf("Changes = %v, %v, want an error and no list", got, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, c.want) {
				t.Errorf("Changes = %#v, %v, want %#v", got, err, c.want)
			}
		})
	}
}
