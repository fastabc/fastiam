package identity

import (
	"slices"
	"testing"
)

func TestRealmSetIsolation(t *testing.T) {
	var empty RealmSet
	if !empty.Empty() || empty.Has("staff") || !AnyRealm().Has("staff") || AnyRealm().Has("") {
		t.Fatal("unexpected realm defaults")
	}
	ids := []string{"staff", "staff", " system ", ""}
	set := NewRealmSet(ids...)
	ids[0] = "other"
	next := set.With("app")
	if set.Has("other") || set.Has("app") || !slices.Equal(slices.Collect(next.Candidates()), []string{"app", "staff", "system"}) {
		t.Fatal("realm set mutation or ordering error")
	}
}
