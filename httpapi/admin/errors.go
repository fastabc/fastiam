package admin

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastkit/httpx"
)

var (
	errPolicyVersionConflict = errors.New("admin: policy version conflict")
	errDuplicateEmail        = errors.New("admin: duplicate email")
	errDuplicateUsername     = errors.New("admin: duplicate username")
)

type fieldError struct {
	status  int
	code    string
	msg     string
	field   string
	reason  string
	wrapped error
}

func (e *fieldError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	if e.wrapped != nil {
		return e.wrapped.Error()
	}
	return e.code
}

func (e *fieldError) Unwrap() error { return e.wrapped }

func invalidField(field, reason string) error {
	return &fieldError{
		status:  http.StatusBadRequest,
		code:    "ERR_INVALID",
		msg:     "invalid " + field,
		field:   field,
		reason:  reason,
		wrapped: domain.ErrInvalid,
	}
}

type mappedError struct {
	status  int
	code    string
	msg     string
	details map[string]any
}

func mapAdminError(err error) mappedError {
	var fe *fieldError
	if errors.As(err, &fe) {
		var details map[string]any
		if fe.field != "" || fe.reason != "" {
			details = map[string]any{}
			if fe.field != "" {
				details["field"] = fe.field
			}
			if fe.reason != "" {
				details["reason"] = fe.reason
			}
		}
		return mappedError{status: fe.status, code: fe.code, msg: fe.msg, details: details}
	}
	is := func(es ...error) bool {
		for _, e := range es {
			if errors.Is(err, e) {
				return true
			}
		}
		return false
	}
	switch {
	case is(iam.ErrUnauthorized, iam.ErrSessionExpired):
		return mappedError{status: 401, code: "ERR_UNAUTHORIZED", msg: "authentication required"}
	case is(iam.ErrStepUpTOTPRequired):
		return mappedError{status: 403, code: "STEP_UP_TOTP_REQUIRED", msg: "totp step-up required"}
	case is(iam.ErrStepUpRequired, iam.ErrStepUpInvalid):
		return mappedError{status: 403, code: "STEP_UP_REQUIRED", msg: "step-up required"}
	case is(iam.ErrLastSystemAdmin):
		return mappedError{status: 409, code: "LAST_SYSTEM_ADMIN", msg: "last system administrator"}
	case is(policy.ErrPrivilegeEscalation):
		return mappedError{status: 403, code: "ERR_PRIVILEGE_ESCALATION", msg: "privilege escalation denied", details: map[string]any{"reason": "privilege_escalation"}}
	case is(policy.ErrOutsideRealmScope):
		return mappedError{status: 403, code: "ERR_OUTSIDE_REALM_SCOPE", msg: "target scope is outside realm root scope", details: map[string]any{"field": "scope_id"}}
	case is(errPolicyVersionConflict):
		return mappedError{status: 409, code: "ERR_POLICY_VERSION_CONFLICT", msg: "policy version conflict; refresh and retry", details: map[string]any{"field": "expected_policy_version"}}
	case is(errDuplicateEmail):
		return mappedError{status: 409, code: "ERR_DUPLICATE_EMAIL", msg: "email already exists", details: map[string]any{"field": "email"}}
	case is(errDuplicateUsername):
		return mappedError{status: 409, code: "ERR_DUPLICATE_USERNAME", msg: "username already exists", details: map[string]any{"field": "username"}}
	case is(authz.ErrScopeAnchored):
		return mappedError{status: 409, code: "ERR_SCOPE_ANCHORED", msg: "scope is anchored to a realm", details: map[string]any{"field": "scope_id"}}
	case is(authz.ErrScopeMoveBlocked):
		return mappedError{status: 409, code: "ERR_SCOPE_MOVE_BLOCKED", msg: "scope move blocked", details: map[string]any{"field": "new_parent_id"}}
	case is(iam.ErrForbidden, domain.ErrForbidden, iam.ErrRealmDisabled, iam.ErrSystemRealmImmutable, policy.ErrRealmDisabled, policy.ErrRealmMismatch, policy.ErrOutsideRoleScope, policy.ErrSystemRoleImmutable, domain.ErrPlatformReservedPermission, authz.ErrRootImmutable):
		return mappedError{status: 403, code: "ERR_FORBIDDEN", msg: "action forbidden"}
	case is(domain.ErrNotFound, iam.ErrRealmNotFound, iam.ErrClientNotFound, iam.ErrIdPNotFound):
		return mappedError{status: 404, code: "ERR_NOT_FOUND", msg: "resource not found"}
	case is(domain.ErrConflict, iam.ErrInvitationUnavailable):
		return mappedError{status: 409, code: "ERR_CONFLICT", msg: "conflicting resource or policy version"}
	case is(iam.ErrRateLimited):
		return mappedError{status: http.StatusTooManyRequests, code: "ERR_RATE_LIMITED", msg: "too many requests"}
	case is(httpx.ErrBodyTooLarge):
		return mappedError{status: 413, code: "ERR_PAYLOAD_TOO_LARGE", msg: "request body too large"}
	case is(policy.ErrScopeKindDisallowed):
		return mappedError{status: 400, code: "ERR_SCOPE_KIND_DISALLOWED", msg: "role cannot be bound to this scope kind", details: map[string]any{"field": "scope_id"}}
	case is(policy.ErrInvalidCondition):
		return mappedError{status: 400, code: "ERR_INVALID_CONDITION", msg: "invalid condition expression", details: map[string]any{"field": "condition"}}
	case is(policy.ErrRoleCycle):
		return mappedError{status: 400, code: "ERR_ROLE_CYCLE", msg: "role inheritance cycle detected", details: map[string]any{"field": "inherits_from"}}
	case is(policy.ErrRoleScopeImmutable):
		return mappedError{status: 400, code: "ERR_ROLE_SCOPE_IMMUTABLE", msg: "role scope cannot be changed", details: map[string]any{"field": "scope_id"}}
	case is(iam.ErrInvalidPassword):
		return mappedError{status: 400, code: "ERR_INVALID_PASSWORD", msg: "password does not meet policy requirements", details: map[string]any{"field": "password"}}
	case is(iam.ErrInvalidRedirectURI):
		return mappedError{status: 400, code: "ERR_INVALID_REDIRECT_URI", msg: "invalid redirect URI", details: map[string]any{"field": "redirect_uris"}}
	case is(iam.ErrInvalidSPIFFEURI):
		return mappedError{status: 400, code: "ERR_INVALID_SPIFFE_URI", msg: "invalid SPIFFE URI", details: map[string]any{"field": "workload_spiffe_uri"}}
	case is(authz.ErrInvalidScopeKind):
		return mappedError{status: 400, code: "ERR_INVALID_SCOPE_KIND", msg: "invalid scope kind", details: map[string]any{"field": "kind"}}
	case is(authz.ErrScopeCycle):
		return mappedError{status: 400, code: "ERR_SCOPE_CYCLE", msg: "scope cycle detected", details: map[string]any{"field": "new_parent_id"}}
	case is(authz.ErrMaxDepthExceeded):
		return mappedError{status: 400, code: "ERR_MAX_DEPTH_EXCEEDED", msg: "maximum scope depth exceeded", details: map[string]any{"field": "parent_id"}}
	case is(domain.ErrInvalid, httpx.ErrInvalidJSON, iam.ErrInvalidInvitation, iam.ErrInvalidClient, iam.ErrInvalidIdP, iam.ErrInvalidRealm, iam.ErrInvalidBoundary, policy.ErrInvalidPolicyWrite, authz.ErrInvalidScopeID, authz.ErrInvalidScopePath):
		return mappedError{status: 400, code: "ERR_INVALID", msg: "invalid request"}
	default:
		return mappedError{status: 503, code: "ERR_SERVICE_UNAVAILABLE", msg: "service unavailable"}
	}
}

func writeError(w http.ResponseWriter, err error) {
	if errors.Is(err, iam.ErrRateLimited) {
		var rl iam.RateLimitError
		if errors.As(err, &rl) && rl.Retry > 0 {
			secs := int((rl.Retry + time.Second - 1) / time.Second)
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
	}
	m := mapAdminError(err)
	middleware.WriteErrorDetails(w, m.status, m.code, m.msg, m.details)
}
