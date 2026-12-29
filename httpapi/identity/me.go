package identity

import (
	"net/http"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastkit/httpx"
)

// meResponse is the HTTP read contract, not a general serialization of the
// Principal. In particular, CredentialID is deliberately not exposed.
type meResponse struct {
	RealmID        string                               `json:"realm_id"`
	AccountID      string                               `json:"account_id"`
	Kind           domainid.AccountKind                 `json:"kind"`
	CredentialKind domainid.AuthenticatedCredentialKind `json:"credential_kind"`
	Username       string                               `json:"username,omitempty"`
	DisplayName    string                               `json:"display_name,omitempty"`
	Email          string                               `json:"email,omitempty"`
	AvatarURL      string                               `json:"avatar_url,omitempty"`
	ClientID       string                               `json:"client_id,omitempty"`
	SessionID      string                               `json:"session_id,omitempty"`
	BindingKey     string                               `json:"binding_key,omitempty"`
	Ceiling        *meCeiling                           `json:"ceiling,omitempty"`
	TOTPEnabled    *bool                                `json:"totp_enabled,omitempty"`
}

type meCeiling struct {
	OwnerID     string   `json:"owner_id,omitempty"`
	ScopeID     string   `json:"scope_id,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	ExactScope  bool     `json:"exact_scope,omitempty"`
}

func (h *Handler) handleMe(w http.ResponseWriter, r *http.Request) {
	p, ok := domainid.PrincipalFrom(r.Context())
	if !ok {
		middleware.WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
		return
	}
	if p.RealmID == "" || p.AccountID == "" || !p.Kind.Valid() {
		middleware.WriteError(w, http.StatusInternalServerError, "ERR_INTERNAL", "invalid authenticated identity")
		return
	}
	switch p.CredentialKind {
	case domainid.AuthenticatedSession, domainid.AuthenticatedPAT, domainid.AuthenticatedServiceKey, domainid.AuthenticatedClientCredentials:
	default:
		middleware.WriteError(w, http.StatusInternalServerError, "ERR_INTERNAL", "invalid authenticated identity")
		return
	}
	view := meResponse{
		RealmID: p.RealmID, AccountID: p.AccountID, Kind: p.Kind,
		CredentialKind: p.CredentialKind, DisplayName: p.DisplayName,
		Email: p.Email, AvatarURL: p.AvatarURL, ClientID: p.ClientID,
		SessionID: p.SessionID, BindingKey: p.BindingKey,
	}
	if c := p.Ceiling; c != nil {
		view.Ceiling = &meCeiling{OwnerID: c.OwnerID, ScopeID: c.ScopeID, Permissions: c.Permissions, ExactScope: c.ExactScope}
	}
	// A false value is evidence of an unenrolled interactive account. Other
	// credential families do not receive enrollment information at all.
	if p.Kind == domainid.AccountKindHuman && p.CredentialKind == domainid.AuthenticatedSession {
		view.Username = p.Username
		enabled, err := h.auth.HasActiveTOTP(r.Context(), p.RealmID, p.AccountID)
		if err != nil {
			writeIAMError(w, err)
			return
		}
		view.TOTPEnabled = &enabled
	}
	_ = httpx.WriteJSON(w, http.StatusOK, view)
}
