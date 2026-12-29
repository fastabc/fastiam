package policy

import (
	"fmt"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
)

type lazyEvalContext struct {
	account domainid.Account
	node    authz.ScopeNode
	res     *authz.ResourceRef
	env     map[string]string
	now     time.Time
	built   bool
	ctx     EvalContext
}

func (l *lazyEvalContext) get() EvalContext {
	if !l.built {
		l.ctx = EvalContext{
			Env:       l.env,
			Now:       l.now,
			account:   &l.account,
			scopeNode: &l.node,
			resource:  l.res,
		}
		l.built = true
	}
	return l.ctx
}

type roleEvalOutcome struct {
	effect       authz.Effect
	roleID       string
	detailSuffix string
	condErrs     []string
}

// walkRoleChain traverses startID and its InheritsFrom ancestors in a cycle-safe,
// zero-allocation-for-small-chains manner, invoking visit for each compatible role.
// Returning false from visit stops traversal immediately.
func (snap *policySnapshot) walkRoleChain(
	overrides map[string]compiledRole,
	startID, bindingNodePath string,
	realmSystem bool,
	realmID string,
	visit func(cr compiledRole) bool,
) {
	var (
		visitedBuf [8]string
		visitedN   int
		visitedMap map[string]bool
	)
	curID := startID
	for curID != "" {
		if visitedN > 0 {
			if visitedMap != nil {
				if visitedMap[curID] {
					break
				}
				visitedMap[curID] = true
			} else {
				seen := false
				for i := range visitedN {
					if visitedBuf[i] == curID {
						seen = true
						break
					}
				}
				if seen {
					break
				}
				if visitedN < len(visitedBuf) {
					visitedBuf[visitedN] = curID
					visitedN++
				} else {
					visitedMap = make(map[string]bool, len(visitedBuf)+4)
					for _, id := range visitedBuf {
						visitedMap[id] = true
					}
					visitedMap[curID] = true
				}
			}
		} else {
			visitedBuf[0] = curID
			visitedN = 1
		}

		cr, ok := snap.roleByID(curID, overrides)
		if !ok {
			break
		}
		if cr.raw.SystemRealmOnly != realmSystem {
			break
		}
		if cr.raw.RealmID != "" && cr.raw.RealmID != realmID {
			break
		}
		if bindingNodePath != "" {
			roleScope, rsOK := snap.scopesByID[cr.raw.ScopeID]
			if !rsOK || !scope.IsWithinSubtree(bindingNodePath, roleScope.Path) {
				break
			}
		}
		if !visit(cr) {
			return
		}
		curID = cr.raw.InheritsFrom
	}
}

func evaluateRoleChain(
	snap *policySnapshot,
	overrides map[string]compiledRole,
	startID, bindingNodePath string,
	realmSystem bool,
	realmID, perm string,
	evalCtx *lazyEvalContext,
	collectCondErrs bool,
) roleEvalOutcome {
	var out roleEvalOutcome
	snap.walkRoleChain(overrides, startID, bindingNodePath, realmSystem, realmID, func(cr compiledRole) bool {
		if cr.condErr != nil {
			if collectCondErrs {
				out.condErrs = append(out.condErrs, fmt.Sprintf("role %s: %v", cr.raw.ID, cr.condErr))
			}
			// Fail-closed on malformed DENY condition: never allow a broken condition to disable a DENY rule.
			if cr.matchesDenyRule(perm) {
				out.effect = authz.EffectDeny
				out.roleID = cr.raw.ID
				out.detailSuffix = " [fail-closed malformed condition]"
				return false
			}
			return true
		}
		if cr.condition != nil {
			if !cr.matchesAnyRule(perm) {
				return true
			}
			if !cr.condition.matches(evalCtx.get()) {
				return true
			}
		}
		for _, r := range cr.rules {
			if !MatchPattern(r.pattern, perm) {
				continue
			}
			if r.isDeny {
				out.effect = authz.EffectDeny
				out.roleID = cr.raw.ID
				return false
			}
			if r.isAllow && out.effect == "" {
				out.effect = authz.EffectAllow
				out.roleID = cr.raw.ID
			}
		}
		return true
	})
	return out
}
