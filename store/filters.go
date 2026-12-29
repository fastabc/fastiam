package store

import (
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

// AccountFilter narrows realm account directory queries before counting and paging.
type AccountFilter struct {
	RealmID     string
	Search      string
	AdminState  domainid.AdminState
	Kind        domainid.AccountKind
	IDs         []string
	ExcludeIDs  []string
	EligibleAt  *time.Time
	DisplayOnly bool
	Limit       int
	Offset      int
}

// ScopeFilter narrows Typed Scope Tree queries.
type ScopeFilter struct {
	ParentID       string
	Kind           authz.ScopeKind
	RootPath       string
	IncludeDeleted bool
	DeletedOnly    bool
}

// GroupFilter narrows group directory queries.
type GroupFilter struct {
	RealmID string
	ScopeID string
	Search  string
}

// RoleFilter narrows policy role queries.
type RoleFilter struct {
	RealmID         string
	IncludeShared   bool
	ScopeID         string
	SystemRealmOnly *bool
}

// BindingFilter narrows paginated policy binding queries.
type BindingFilter struct {
	RealmID     string
	ScopeID     string
	ScopeIDs    []string
	SubjectType authz.SubjectType
	SubjectID   string
	RoleID      string
	Limit       int
	Offset      int
}

// GrantFilter narrows paginated resource grant queries.
type GrantFilter struct {
	RealmID      string
	ScopeID      string
	ScopeIDs     []string
	ResourceType string
	ResourceID   string
	SubjectType  authz.SubjectType
	SubjectID    string
	Action       string
	Limit        int
	Offset       int
}

// InvitationFilter narrows paginated invitation queries.
type InvitationFilter struct {
	RealmID   string
	ScopeID   string
	AccountID string
	Status    domainid.InvitationStatus
	Limit     int
	Offset    int
}

// AuditEventFilter narrows paginated operational audit trail queries.
type AuditEventFilter struct {
	RealmID      string
	ScopeID      string
	ScopeIDs     []string
	ResourceType string
	ResourceID   string
	ActorID      string
	Action       string
	IP           string
	Result       domainaudit.Outcome
	Search       string
	Since        *time.Time
	Until        *time.Time
	Limit        int
	Offset       int
}

// LoginEventFilter narrows paginated login event queries.
type LoginEventFilter struct {
	RealmID   string
	AccountID string
	IP        string
	Method    string
	Result    domainaudit.LoginOutcome
	Since     *time.Time
	Until     *time.Time
	Limit     int
	Offset    int
}
