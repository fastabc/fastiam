package kv

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/syncx"
)

func (s *Store) acquireWriter(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.writer.Acquire(ctx)
}

func (s *Store) TouchSession(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := s.acquireWriter(ctx); err != nil {
		return err
	}
	defer s.writer.Release()
	if id == "" {
		return nil
	}
	epoch, err := s.readTransactionEpoch(ctx)
	if err != nil {
		return err
	}
	if epoch.version == 0 {
		_, err := s.writeLocked(ctx, writeRegular, func(tx store.Store) error {
			return tx.TouchSession(ctx, id, at, cutoff)
		})
		if definiteConflict(err) {
			return nil
		}
		return err
	}
	key := s.prefix + "sessions/" + id
	entry, err := s.backend.Get(ctx, key)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	sess, err := decodeSession(entry.Value)
	if err != nil {
		return err
	}
	if sess.RevokedAt != nil || !at.Before(sess.ExpiresAt) {
		return nil
	}
	if sess.LastSeenAt != nil && !sess.LastSeenAt.Before(cutoff) {
		return nil
	}
	ts := at.UTC()
	sess.LastSeenAt = &ts
	raw, err := encodeSession(sess)
	if err != nil {
		return err
	}
	err = s.commitAtEpoch(ctx, epoch, map[string]int64{key: entry.Version}, map[string][]byte{key: raw})
	if definiteConflict(err) {
		// A concurrent mutation won; session activity is best-effort.
		return nil
	}
	return err
}

func (s *Store) TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := s.acquireWriter(ctx); err != nil {
		return err
	}
	defer s.writer.Release()
	if id == "" {
		return nil
	}
	epoch, err := s.readTransactionEpoch(ctx)
	if err != nil {
		return err
	}
	if epoch.version == 0 {
		_, err := s.writeLocked(ctx, writeRegular, func(tx store.Store) error {
			return tx.TouchCredentialUsage(ctx, id, at, cutoff)
		})
		if definiteConflict(err) {
			return nil
		}
		return err
	}
	key := s.prefix + "credentials/" + id
	entry, err := s.backend.Get(ctx, key)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	cred, err := decodeCredential(entry.Value)
	if err != nil {
		return err
	}
	if cred.RevokedAt != nil || (cred.ExpiresAt != nil && !at.Before(*cred.ExpiresAt)) {
		return nil
	}
	if cred.LastUsedAt != nil && !cred.LastUsedAt.Before(cutoff) {
		return nil
	}
	ts := at.UTC()
	cred.LastUsedAt = &ts
	raw, err := json.Marshal(credentialRecord{cred, cred.SecretHash})
	if err != nil {
		return err
	}
	err = s.commitAtEpoch(ctx, epoch, map[string]int64{key: entry.Version}, map[string][]byte{key: raw})
	if definiteConflict(err) {
		return nil
	}
	return err
}

func validEventID(id string) bool {
	return id != "" && !strings.Contains(id, "/")
}

func (s *Store) AppendAudit(ctx context.Context, ev domainaudit.Event) error {
	if !validEventID(ev.ID) {
		return domain.ErrInvalid
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.appendEvent(ctx, s.prefix+"audits/"+ev.ID, raw, func(tx store.Store) error {
		return tx.AppendAudit(ctx, ev)
	})
}

func (s *Store) AppendLoginEvent(ctx context.Context, ev domainaudit.LoginEvent) error {
	if !validEventID(ev.ID) {
		return domain.ErrInvalid
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.appendEvent(ctx, s.prefix+"login_events/"+ev.ID, raw, func(tx store.Store) error {
		return tx.AppendLoginEvent(ctx, ev)
	})
}

func definiteConflict(err error) bool {
	return errors.Is(err, domain.ErrConflict) && !objstore.IsFenceRejected(err)
}

// Append events are pure immutable writes. Retry only known failed CAS
// assertions (no partial effects); do not retry arbitrary transaction
// callbacks, duplicate event IDs, fence loss or ambiguous commit errors.
func (s *Store) appendEvent(ctx context.Context, key string, raw []byte, initialize func(store.Store) error) error {
	if err := s.acquireWriter(ctx); err != nil {
		return err
	}
	defer s.writer.Release()

	const attempts = 8
	backoff := syncx.Backoff{Base: time.Millisecond, Max: 20 * time.Millisecond}
	for i := range attempts {
		epoch, err := s.readTransactionEpoch(ctx)
		if err != nil {
			return err
		}
		if epoch.version == 0 {
			// The first effective write also persists the platform root;
			// never initialize just the epoch on an empty namespace.
			_, err = s.writeLocked(ctx, writeRegular, initialize)
		} else {
			err = s.commitAtEpoch(ctx, epoch, map[string]int64{key: 0}, map[string][]byte{key: raw})
		}
		if !definiteConflict(err) || i == attempts-1 {
			return err
		}
		// A duplicate ID is definitive, not contention worth retrying.
		if _, err := s.backend.Get(ctx, key); err == nil {
			return domain.ErrConflict
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if err := backoff.Wait(ctx); err != nil {
			return err
		}
	}
	return domain.ErrConflict
}
