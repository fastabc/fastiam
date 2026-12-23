package identity

import (
	"iter"
	"slices"
	"strings"
)

// RealmSet is immutable and safe to share across request handlers.
// Its zero value denies all realms.
type RealmSet struct {
	one  string
	many []string
	any  bool
}

// AnyRealm explicitly permits a token to select its own realm.
func AnyRealm() RealmSet { return RealmSet{any: true} }

// NewRealmSet constructs an immutable RealmSet from ids.
func NewRealmSet(ids ...string) RealmSet {
	if len(ids) == 1 {
		return RealmSet{one: strings.TrimSpace(ids[0])}
	}
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			unique = append(unique, id)
		}
	}
	slices.Sort(unique)
	unique = slices.Compact(unique)
	if len(unique) == 1 {
		return RealmSet{one: unique[0]}
	}
	return RealmSet{many: unique}
}

func (s RealmSet) Has(id string) bool {
	if id == "" {
		return false
	}
	if s.any || s.one == id {
		return true
	}
	_, ok := slices.BinarySearch(s.many, id)
	return ok
}

// With returns the union without changing the original set.
func (s RealmSet) With(id string) RealmSet {
	id = strings.TrimSpace(id)
	if id == "" || s.Has(id) {
		return s
	}
	if s.one != "" {
		return NewRealmSet(s.one, id)
	}
	if len(s.many) == 0 {
		return NewRealmSet(id)
	}
	out := make([]string, len(s.many)+1)
	i, _ := slices.BinarySearch(s.many, id)
	copy(out, s.many[:i])
	out[i] = id
	copy(out[i+1:], s.many[i:])
	return RealmSet{many: out}
}

func (s RealmSet) Empty() bool { return !s.any && s.one == "" && len(s.many) == 0 }

// Candidates yields only concrete cookie candidates, in lexical order.
func (s RealmSet) Candidates() iter.Seq[string] {
	return func(yield func(string) bool) {
		if s.one != "" {
			yield(s.one)
			return
		}
		for _, id := range s.many {
			if !yield(id) {
				return
			}
		}
	}
}
