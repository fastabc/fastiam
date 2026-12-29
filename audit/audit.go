// Package audit records immutable operational audit trails and authentication
// login events against SSOT storage ports.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/netx"
	"github.com/fastabc/fastkit/pagex"
)

var _ domainaudit.Writer = (*Recorder)(nil)

// Config customizes Recorder context extraction without coupling audit to host tenancy types.
type Config struct {
	ScopeFromContext func(context.Context) string
}

type sinkHub struct {
	mu    sync.RWMutex
	sinks []domainaudit.Sink
}

// Recorder persists operational audit events and login events,
// directly implementing domain/audit.Writer.
type Recorder struct {
	store            storage.AuditStore
	dirStore         storage.DirectoryStore
	scopeFromContext func(context.Context) string
	now              func() time.Time
	hub              *sinkHub
}

// NewRecorder creates a Recorder backed by st. If st also implements storage.DirectoryStore,
// actor display-name resolution is automatically enabled.
func NewRecorder(st storage.AuditStore, cfgs ...Config) *Recorder {
	r := &Recorder{
		store: st,
		now:   time.Now,
		hub:   &sinkHub{},
	}
	if len(cfgs) > 0 && cfgs[0].ScopeFromContext != nil {
		r.scopeFromContext = cfgs[0].ScopeFromContext
	}
	if ds, ok := st.(storage.DirectoryStore); ok {
		r.dirStore = ds
	}
	return r
}

// WithNow overrides the clock used for event timestamps (primarily for testing).
// The returned Recorder shares the same sink hub so sinks registered before or
// after WithNow are delivered consistently.
func (r *Recorder) WithNow(fn func() time.Time) *Recorder {
	if r == nil || fn == nil {
		return r
	}
	hub := r.hub
	if hub == nil {
		hub = &sinkHub{}
	}
	return &Recorder{
		store:            r.store,
		dirStore:         r.dirStore,
		scopeFromContext: r.scopeFromContext,
		now:              fn,
		hub:              hub,
	}
}

// AddSink registers a post-commit AuditSink invoked whenever an operational audit event commits.
func (r *Recorder) AddSink(sink domainaudit.Sink) {
	if r == nil || sink == nil {
		return
	}
	if r.hub == nil {
		r.hub = &sinkHub{}
	}
	r.hub.mu.Lock()
	r.hub.sinks = append(r.hub.sinks, sink)
	r.hub.mu.Unlock()
}

// NotifySinks delivers a committed AuditEvent to all registered AuditSinks.
// Each sink runs inside a panic-isolated wrapper so a misbehaving sink never crashes
// the caller or prevents subsequent sinks from receiving the event.
func (r *Recorder) NotifySinks(ctx context.Context, ev domainaudit.Event) {
	if r == nil || r.hub == nil {
		return
	}
	r.hub.mu.RLock()
	sinks := slices.Clone(r.hub.sinks)
	r.hub.mu.RUnlock()
	for i, sink := range sinks {
		if sink == nil {
			continue
		}
		func(idx int, s domainaudit.Sink) {
			defer func() {
				if rec := recover(); rec != nil {
					slog.Default().Error("audit: sink panicked during OnAuditEvent",
						"sink_index", idx,
						"event_id", ev.ID,
						"action", ev.Action,
					)
				}
			}()
			s.OnAuditEvent(ctx, ev)
		}(i, sink)
	}
}

// Record persists an operational audit event to the Recorder's default store and
// notifies registered AuditSinks once persistence succeeds.
func (r *Recorder) Record(ctx context.Context, in domainaudit.Input) error {
	if r == nil || r.store == nil {
		return nil
	}
	ev, err := r.RecordOnTxEvent(ctx, r.store, in)
	if err != nil {
		return err
	}
	r.NotifySinks(ctx, ev)
	return nil
}

// RecordFromContext enriches in with the authenticated Principal, active Site/Tenant scope,
// actor display name, and request metadata from ctx, then persists the event.
func (r *Recorder) RecordFromContext(ctx context.Context, in domainaudit.Input) error {
	if r == nil || r.store == nil {
		return nil
	}
	realmID := strings.TrimSpace(in.RealmID)
	if realmID == "" {
		realmID = domainid.SystemRealmID
	}
	actorID := strings.TrimSpace(in.ActorID)
	actorName := strings.TrimSpace(in.ActorName)
	actorRealm := realmID
	if p, ok := domainid.PrincipalFrom(ctx); ok {
		if strings.TrimSpace(in.RealmID) == "" && p.RealmID != "" {
			realmID = p.RealmID
		}
		actorRealm = realmID
		if actorID == "" {
			actorID = p.AccountID
		}
		// The event realm can differ from the authenticated actor realm. Resolve
		// a principal-derived actor against its own realm; never enrich an
		// explicitly different actor ID using the authenticated principal.
		if actorID == p.AccountID && p.RealmID != "" {
			actorRealm = p.RealmID
		}
	}
	if actorName == "" && actorID != "" {
		actorName = actorID
		if r.dirStore != nil {
			if acc, err := r.dirStore.GetAccount(ctx, actorRealm, actorID); err == nil {
				if name := preferredAccountName(acc.DisplayName, acc.Username, acc.Email); name != "" {
					actorName = name
				}
			}
		}
	}
	if actorID == "" && in.Source != "" {
		actorID = in.Source
		if actorName == "" {
			actorName = in.Source
		}
	}
	scopeID := r.resolveAuditScopeID(ctx, in.ScopeID)
	target := strings.TrimSpace(in.Target)
	if target == "" {
		target = strings.TrimSpace(in.ResourceID)
	}
	meta := domain.RequestMetaFrom(ctx)
	ip := in.IP
	if strings.TrimSpace(ip) == "" {
		ip = meta.IP
	}
	reqID := in.RequestID
	if strings.TrimSpace(reqID) == "" {
		reqID = meta.RequestID
	}
	return r.Record(ctx, domainaudit.Input{
		RealmID:      realmID,
		ActorID:      actorID,
		ActorName:    actorName,
		IP:           ip,
		RequestID:    reqID,
		Source:       in.Source,
		ScopeID:      scopeID,
		ResourceType: in.ResourceType,
		ResourceID:   in.ResourceID,
		Action:       in.Action,
		Target:       target,
		Result:       in.Result,
		Before:       in.Before,
		BeforeJSON:   in.BeforeJSON,
		After:        in.After,
		AfterJSON:    in.AfterJSON,
		Detail:       in.Detail,
		OccurredAt:   in.OccurredAt,
	})
}

func (r *Recorder) resolveAuditScopeID(ctx context.Context, explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	if r != nil && r.scopeFromContext != nil {
		if s := strings.TrimSpace(r.scopeFromContext(ctx)); s != "" {
			return s
		}
	}
	return authz.RootScopeID
}

func mergeAuditAfter(after any, detail map[string]any, source string) any {
	src := strings.TrimSpace(source)
	if after == nil && len(detail) == 0 {
		if src == "" {
			return nil
		}
		return map[string]any{"source": src}
	}
	if after == nil {
		out := maps.Clone(detail)
		if src != "" {
			if _, exists := out["source"]; !exists {
				out["source"] = src
			}
		}
		return out
	}
	if m, ok := after.(map[string]any); ok {
		out := maps.Clone(m)
		if out == nil {
			out = make(map[string]any)
		}
		for k, v := range detail {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
		if src != "" {
			if _, exists := out["source"]; !exists {
				out["source"] = src
			}
		}
		return out
	}
	if len(detail) == 0 && src == "" {
		return after
	}
	envelope := map[string]any{"after": after}
	if len(detail) > 0 {
		envelope["detail"] = maps.Clone(detail)
	}
	if src != "" {
		envelope["source"] = src
	}
	return envelope
}

// RecordOnTx persists an operational audit event inside the caller's transaction store.
func (r *Recorder) RecordOnTx(ctx context.Context, tx storage.AuditStore, in domainaudit.Input) error {
	_, err := r.RecordOnTxEvent(ctx, tx, in)
	return err
}

// RecordOnTxEvent persists an operational audit event inside the caller's transaction store
// and returns the constructed Event for post-commit sink notification.
func (r *Recorder) RecordOnTxEvent(ctx context.Context, tx storage.AuditStore, in domainaudit.Input) (domainaudit.Event, error) {
	if tx == nil {
		return domainaudit.Event{}, nil
	}
	if strings.TrimSpace(in.ActorName) == "" {
		name, err := r.resolveTxActorName(ctx, tx, in.RealmID, in.ActorID)
		if err != nil {
			return domainaudit.Event{}, err
		}
		in.ActorName = name
	}
	ev, err := r.buildAuditEvent(ctx, r.clock(), in)
	if err != nil {
		return domainaudit.Event{}, err
	}
	if err := tx.AppendAudit(ctx, ev); err != nil {
		return domainaudit.Event{}, err
	}
	return ev, nil
}

func (r *Recorder) resolveTxActorName(ctx context.Context, tx storage.AuditStore, realmID, actorID string) (string, error) {
	actorID = strings.TrimSpace(actorID)
	if actorID == "" {
		return "", nil
	}
	actorRealm := strings.TrimSpace(realmID)
	if p, ok := domainid.PrincipalFrom(ctx); ok && p.AccountID == actorID {
		if name := preferredAccountName(p.DisplayName, p.Username, p.Email); name != "" {
			return name, nil
		}
		if p.RealmID != "" {
			actorRealm = p.RealmID
		}
	}
	// Never fall back to out-of-transaction r.dirStore: on single-connection SQLite
	// write transactions that would self-deadlock.
	txDS, ok := tx.(storage.DirectoryStore)
	if !ok || actorRealm == "" {
		return "", nil
	}
	lookup := func(rm string) (string, bool, error) {
		acc, err := txDS.GetAccount(ctx, rm, actorID)
		if errors.Is(err, domain.ErrNotFound) {
			return "", false, nil
		}
		if err != nil {
			return "", false, err
		}
		return preferredAccountName(acc.DisplayName, acc.Username, acc.Email), true, nil
	}
	if name, found, err := lookup(actorRealm); err != nil || found {
		return name, err
	}
	if actorRealm != domainid.SystemRealmID {
		name, _, err := lookup(domainid.SystemRealmID)
		return name, err
	}
	return "", nil
}

func preferredAccountName(displayName, username, email string) string {
	for _, candidate := range []string{displayName, username, email} {
		if v := strings.TrimSpace(candidate); v != "" {
			return v
		}
	}
	return ""
}

// Page returns paginated operational audit events matching filter.
func (r *Recorder) Page(ctx context.Context, filter storage.AuditEventFilter) (pagex.Page[domainaudit.Event], error) {
	if r == nil || r.store == nil {
		p := pagex.NewPage[domainaudit.Event](nil)
		p.Limit, p.Offset = filter.Limit, filter.Offset
		return p, nil
	}
	return r.store.PageAudits(ctx, filter)
}

// Prune deletes operational audit events strictly older than before.
func (r *Recorder) Prune(ctx context.Context, before time.Time) (int64, error) {
	if r == nil || r.store == nil {
		return 0, nil
	}
	return r.store.PruneAudits(ctx, before.UTC())
}

// AppendLoginEvent records a login event on the Recorder's configured store.
func (r *Recorder) AppendLoginEvent(ctx context.Context, in domainaudit.LoginEventInput) error {
	if r == nil || r.store == nil {
		return nil
	}
	return r.AppendLoginEventOnTx(ctx, r.store, in)
}

// AppendLoginEventOnTx records a login event inside the caller's transaction store.
func (r *Recorder) AppendLoginEventOnTx(ctx context.Context, tx storage.AuditStore, in domainaudit.LoginEventInput) error {
	if tx == nil {
		return nil
	}
	ev, err := buildLoginEvent(ctx, r.clock(), in)
	if err != nil {
		return err
	}
	return tx.AppendLoginEvent(ctx, ev)
}

// PageLoginEvents returns paginated login events matching filter.
func (r *Recorder) PageLoginEvents(ctx context.Context, filter storage.LoginEventFilter) (pagex.Page[domainaudit.LoginEvent], error) {
	if r == nil || r.store == nil {
		p := pagex.NewPage[domainaudit.LoginEvent](nil)
		p.Limit, p.Offset = filter.Limit, filter.Offset
		return p, nil
	}
	return r.store.PageLoginEvents(ctx, filter)
}

// PruneLoginEvents deletes login events strictly older than before.
func (r *Recorder) PruneLoginEvents(ctx context.Context, before time.Time) (int64, error) {
	if r == nil || r.store == nil {
		return 0, nil
	}
	return r.store.PruneLoginEvents(ctx, before.UTC())
}

// PruneRetention enforces both operational audit and login event retention durations.
func (r *Recorder) PruneRetention(ctx context.Context, opRetention, loginRetention time.Duration) (auditsPruned, loginsPruned int64, err error) {
	if r == nil || r.store == nil {
		return 0, 0, nil
	}
	now := r.clock().UTC()
	if opRetention > 0 {
		auditsPruned, err = r.store.PruneAudits(ctx, now.Add(-opRetention))
		if err != nil {
			return auditsPruned, 0, err
		}
	}
	if loginRetention > 0 {
		loginsPruned, err = r.store.PruneLoginEvents(ctx, now.Add(-loginRetention))
		if err != nil {
			return auditsPruned, loginsPruned, err
		}
	}
	return auditsPruned, loginsPruned, nil
}

func (r *Recorder) clock() time.Time {
	if r != nil && r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

func (r *Recorder) buildAuditEvent(ctx context.Context, now time.Time, e domainaudit.Input) (domainaudit.Event, error) {
	meta := domain.RequestMetaFrom(ctx)
	var ip string
	if addr, err := netx.ParseRemoteAddr(e.IP); err == nil {
		ip = addr.String()
	}
	if ip == "" {
		ip = meta.IP
	}
	reqID := strings.TrimSpace(e.RequestID)
	if reqID == "" {
		reqID = meta.RequestID
	}
	result := domainaudit.Outcome(strings.TrimSpace(string(e.Result)))
	if result == "" {
		result = domainaudit.OutcomeSuccess
	} else if !domainaudit.ValidOutcome(result) {
		return domainaudit.Event{}, fmt.Errorf("%w: invalid audit outcome %q", domain.ErrInvalid, e.Result)
	}
	ts := e.OccurredAt.UTC()
	if ts.IsZero() {
		ts = now
	}
	beforeStr := e.BeforeJSON
	if beforeStr == "" && e.Before != nil {
		b, err := json.Marshal(e.Before)
		if err != nil {
			return domainaudit.Event{}, errors.New("audit: failed to marshal before payload")
		}
		beforeStr = string(b)
	}
	afterStr := e.AfterJSON
	if afterStr == "" {
		afterPayload := mergeAuditAfter(e.After, e.Detail, e.Source)
		if afterPayload != nil {
			b, err := json.Marshal(afterPayload)
			if err != nil {
				return domainaudit.Event{}, errors.New("audit: failed to marshal after payload")
			}
			afterStr = string(b)
		}
	}
	scopeID := strings.TrimSpace(e.ScopeID)
	if scopeID == "" && r != nil && r.scopeFromContext != nil {
		scopeID = strings.TrimSpace(r.scopeFromContext(ctx))
	}
	id, err := cryptox.RandomID("aud")
	if err != nil {
		return domainaudit.Event{}, err
	}
	return domainaudit.Event{
		ID:           id,
		OccurredAt:   ts,
		RealmID:      strings.TrimSpace(e.RealmID),
		ActorID:      strings.TrimSpace(e.ActorID),
		ActorName:    strings.TrimSpace(e.ActorName),
		IP:           ip,
		RequestID:    reqID,
		ScopeID:      scopeID,
		ResourceType: strings.TrimSpace(e.ResourceType),
		ResourceID:   strings.TrimSpace(e.ResourceID),
		Action:       strings.TrimSpace(e.Action),
		Target:       strings.TrimSpace(e.Target),
		Result:       result,
		BeforeJSON:   beforeStr,
		AfterJSON:    afterStr,
	}, nil
}

func buildLoginEvent(ctx context.Context, now time.Time, e domainaudit.LoginEventInput) (domainaudit.LoginEvent, error) {
	meta := domain.RequestMetaFrom(ctx)
	var ip string
	if addr, err := netx.ParseRemoteAddr(e.IP); err == nil {
		ip = addr.String()
	}
	if ip == "" {
		ip = meta.IP
	}
	ua := e.UserAgent
	if ua == "" {
		ua = meta.UserAgent
	}
	result := domainaudit.LoginOutcome(strings.TrimSpace(string(e.Result)))
	if result == "" {
		result = domainaudit.LoginOutcomeSuccess
	} else if !domainaudit.ValidLoginOutcome(result) {
		return domainaudit.LoginEvent{}, fmt.Errorf("%w: invalid login outcome %q", domain.ErrInvalid, e.Result)
	}
	ts := e.OccurredAt.UTC()
	if ts.IsZero() {
		ts = now
	}
	id, err := cryptox.RandomID("login")
	if err != nil {
		return domainaudit.LoginEvent{}, err
	}
	return domainaudit.LoginEvent{
		ID:            id,
		RealmID:       strings.TrimSpace(e.RealmID),
		AccountID:     strings.TrimSpace(e.AccountID),
		SessionID:     strings.TrimSpace(e.SessionID),
		Identifier:    truncateUTF8(stripControlChars(strings.TrimSpace(e.Identifier)), 255),
		OccurredAt:    ts,
		IP:            ip,
		Method:        strings.TrimSpace(e.Method),
		Result:        result,
		FailureReason: strings.TrimSpace(e.FailureReason),
		UserAgent:     CleanUserAgent(ua),
	}, nil
}

func stripControlChars(raw string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// CleanUserAgent strips ASCII/Unicode control characters and truncates safely on a UTF-8 rune boundary.
func CleanUserAgent(raw string) string {
	return truncateUTF8(stripControlChars(raw), 256)
}
