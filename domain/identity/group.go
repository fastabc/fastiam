package identity

import (
	"slices"
	"time"
)

// Group is a realm-scoped, optionally nested collection of accounts attached to a ScopeNode.
type Group struct {
	ID          string    `json:"id"`
	RealmID     string    `json:"realm_id"`
	ScopeID     string    `json:"scope_id"`
	ParentID    string    `json:"parent_id,omitempty"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	MemberIDs   []string  `json:"member_ids,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Clone returns a deep copy of Group.
func (g Group) Clone() Group {
	g.MemberIDs = slices.Clone(g.MemberIDs)
	return g
}
