package iam

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// CheckLastSystemAdmin protects the system Realm against administrative self-lockout:
// at least one active, non-expiring, unlocked human Account in the "system" Realm must
// retain a permanent binding to SystemOwnerRoleID at RootScopeID — either directly or
// via a system-realm group (including nested child groups).
//
// excludeAccountID and excludeBindingID simulate removing/disabling that account or binding
// before committing the mutation.
func CheckLastSystemAdmin(ctx context.Context, st storage.Store, excludeAccountID, excludeBindingID string) error {
	return CheckLastSystemAdminAt(ctx, st, excludeAccountID, excludeBindingID, "", "", time.Now().UTC())
}

// CheckLastSystemAdminExcludingGroup checks the last-system-admin invariant while simulating
// deleting excludeGroupID or removing excludeMemberID from excludeGroupID.
func CheckLastSystemAdminExcludingGroup(ctx context.Context, st storage.Store, excludeGroupID, excludeMemberID string) error {
	return CheckLastSystemAdminAt(ctx, st, "", "", excludeGroupID, excludeMemberID, time.Now().UTC())
}

// CheckLastSystemAdminAt evaluates the last-system-admin invariant at an explicit timestamp.
func CheckLastSystemAdminAt(
	ctx context.Context,
	st storage.Store,
	excludeAccountID string,
	excludeBindingID string,
	excludeGroupID string,
	excludeGroupMemberID string,
	now time.Time,
) error {
	// Conditional system owner roles do not guarantee unconditional administrative recovery.
	if role, err := st.GetRole(ctx, domainid.SystemOwnerRoleID); err == nil {
		if strings.TrimSpace(role.ConditionJSON) != "" {
			return ErrLastSystemAdmin
		}
	} else if !errors.Is(err, domain.ErrNotFound) {
		return err
	}

	bindings, err := st.ListBindingsByScopes(ctx, domainid.SystemRealmID, []string{authz.RootScopeID})
	if err != nil {
		return err
	}

	var expandedGroupMembers map[string][]string
	accountCache := make(map[string]domainid.Account)

	for _, b := range bindings {
		if b.ID == excludeBindingID {
			continue
		}
		if b.RealmID != domainid.SystemRealmID || b.ScopeID != authz.RootScopeID || b.RoleID != domainid.SystemOwnerRoleID {
			continue
		}
		// Only permanent, currently effective bindings qualify as last-admin protection.
		if b.ExpiresAt != nil || (b.StartsAt != nil && now.Before(*b.StartsAt)) {
			continue
		}

		var candidateIDs []string
		switch b.SubjectType {
		case authz.SubjectTypeAccount:
			candidateIDs = []string{b.SubjectID}
		case authz.SubjectTypeGroup:
			if excludeGroupID != "" && excludeGroupMemberID == "" && b.SubjectID == excludeGroupID {
				continue
			}
			if expandedGroupMembers == nil {
				groups, err := st.ListGroups(ctx, storage.GroupFilter{RealmID: domainid.SystemRealmID})
				if err != nil {
					return err
				}
				expandedGroupMembers = expandSystemGroupMembers(groups, excludeGroupID, excludeGroupMemberID)
			}
			candidateIDs = expandedGroupMembers[b.SubjectID]
		default:
			continue
		}

		for _, accID := range candidateIDs {
			if accID == "" || accID == excludeAccountID {
				continue
			}
			acc, ok := accountCache[accID]
			if !ok {
				acc, err = st.GetAccount(ctx, domainid.SystemRealmID, accID)
				if errors.Is(err, domain.ErrNotFound) {
					accountCache[accID] = domainid.Account{}
					continue
				}
				if err != nil {
					return err
				}
				accountCache[accID] = acc
			}
			if isPermanentActiveSystemOwner(acc, now) {
				return nil
			}
		}
	}

	return ErrLastSystemAdmin
}

func isPermanentActiveSystemOwner(acc domainid.Account, now time.Time) bool {
	if acc.ID == "" || acc.RealmID != domainid.SystemRealmID {
		return false
	}
	if acc.Kind != domainid.AccountKindHuman || acc.ExpiresAt != nil {
		return false
	}
	if acc.EffectiveAdminState() != domainid.AccountAdminEnabled {
		return false
	}
	return domainid.EvaluateAccountAvailability(acc, now).Available
}

// expandSystemGroupMembers propagates child group members upward to all ancestor groups
// within the system realm (cycle-safe). When excludeGroupID != "" and excludeMemberID == "",
// the entire group is excluded; when both are set, only that member is excluded from that group.
func expandSystemGroupMembers(groups []domainid.Group, excludeGroupID, excludeMemberID string) map[string][]string {
	byID := make(map[string]domainid.Group, len(groups))
	for _, g := range groups {
		if g.RealmID != domainid.SystemRealmID {
			continue
		}
		if excludeGroupID != "" && excludeMemberID == "" && g.ID == excludeGroupID {
			continue
		}
		byID[g.ID] = g
	}

	membersByGroup := make(map[string][]string, len(byID))
	for _, g := range byID {
		directMembers := g.MemberIDs
		if excludeGroupID != "" && excludeMemberID != "" && g.ID == excludeGroupID {
			filtered := make([]string, 0, len(directMembers))
			for _, mid := range directMembers {
				if mid != excludeMemberID {
					filtered = append(filtered, mid)
				}
			}
			directMembers = filtered
		}
		if len(directMembers) == 0 {
			continue
		}
		seen := make(map[string]bool)
		for curID := g.ID; curID != "" && !seen[curID]; {
			cur, ok := byID[curID]
			if !ok {
				break
			}
			seen[curID] = true
			membersByGroup[curID] = append(membersByGroup[curID], directMembers...)
			curID = cur.ParentID
		}
	}
	return membersByGroup
}
