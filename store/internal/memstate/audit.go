package memstate

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

func (st *State) AppendAudit(ev domainaudit.Event) error {
	for _, other := range st.Audits {
		if other.ID == ev.ID {
			return domain.ErrConflict
		}
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	st.cowAudits()
	st.Audits = append(st.Audits, ev)
	st.emit("audits", ev.ID, false)
	return nil
}

func (st *State) PageAudits(f store.AuditEventFilter) pagex.Page[domainaudit.Event] {
	var list []domainaudit.Event
	for _, ev := range st.Audits {
		if f.RealmID != "" && ev.RealmID != f.RealmID {
			continue
		}
		if f.ScopeID != "" && ev.ScopeID != f.ScopeID {
			continue
		}
		if f.ScopeIDs != nil && !slices.Contains(f.ScopeIDs, ev.ScopeID) {
			continue
		}
		if f.ResourceType != "" && ev.ResourceType != f.ResourceType {
			continue
		}
		if f.ResourceID != "" && ev.ResourceID != f.ResourceID {
			continue
		}
		if f.ActorID != "" && ev.ActorID != f.ActorID {
			continue
		}
		if f.Action != "" && ev.Action != f.Action {
			continue
		}
		if f.IP != "" && ev.IP != f.IP {
			continue
		}
		if f.Result != "" && ev.Result != f.Result {
			continue
		}
		if f.Since != nil && ev.OccurredAt.Before(*f.Since) {
			continue
		}
		if f.Until != nil && ev.OccurredAt.After(*f.Until) {
			continue
		}
		if search := strings.TrimSpace(f.Search); search != "" && !(containsFold(ev.Action, search) || containsFold(ev.Target, search) || containsFold(ev.ActorName, search) || containsFold(ev.ActorID, search) || containsFold(ev.IP, search)) {
			continue
		}
		list = append(list, ev)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].OccurredAt.Equal(list[j].OccurredAt) {
			return list[i].OccurredAt.After(list[j].OccurredAt)
		}
		return list[i].ID > list[j].ID
	})
	items, total := SlicePage(list, f.Limit, f.Offset)
	p := pagex.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = max(0, f.Offset)
	return p
}

func (st *State) PruneAudits(before time.Time) int64 {
	st.cowAudits()
	kept := st.Audits[:0]
	var pruned int64
	for _, ev := range st.Audits {
		if ev.OccurredAt.Before(before) {
			pruned++
			st.emit("audits", ev.ID, true)
		} else {
			kept = append(kept, ev)
		}
	}
	clear(st.Audits[len(kept):])
	st.Audits = kept
	return pruned
}

func (st *State) AppendLoginEvent(ev domainaudit.LoginEvent) error {
	for _, other := range st.LoginEvents {
		if other.ID == ev.ID {
			return domain.ErrConflict
		}
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	st.cowLoginEvents()
	st.LoginEvents = append(st.LoginEvents, ev)
	st.emit("login_events", ev.ID, false)
	return nil
}

func (st *State) PageLoginEvents(f store.LoginEventFilter) pagex.Page[domainaudit.LoginEvent] {
	var list []domainaudit.LoginEvent
	for _, ev := range st.LoginEvents {
		if f.RealmID != "" && ev.RealmID != f.RealmID {
			continue
		}
		if f.AccountID != "" && ev.AccountID != f.AccountID {
			continue
		}
		if f.IP != "" && ev.IP != f.IP {
			continue
		}
		if f.Method != "" && ev.Method != f.Method {
			continue
		}
		if f.Result != "" && ev.Result != f.Result {
			continue
		}
		if f.Since != nil && ev.OccurredAt.Before(*f.Since) {
			continue
		}
		if f.Until != nil && ev.OccurredAt.After(*f.Until) {
			continue
		}
		list = append(list, ev)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].OccurredAt.Equal(list[j].OccurredAt) {
			return list[i].OccurredAt.After(list[j].OccurredAt)
		}
		return list[i].ID > list[j].ID
	})
	items, total := SlicePage(list, f.Limit, f.Offset)
	p := pagex.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = max(0, f.Offset)
	return p
}

func (st *State) PruneLoginEvents(before time.Time) int64 {
	st.cowLoginEvents()
	kept := st.LoginEvents[:0]
	var pruned int64
	for _, ev := range st.LoginEvents {
		if ev.OccurredAt.Before(before) {
			pruned++
			st.emit("login_events", ev.ID, true)
		} else {
			kept = append(kept, ev)
		}
	}
	clear(st.LoginEvents[len(kept):])
	st.LoginEvents = kept
	return pruned
}
