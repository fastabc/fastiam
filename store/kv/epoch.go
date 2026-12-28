package kv

import (
	"context"
	"encoding/binary"
	"errors"
	"math"

	"github.com/fastabc/fastiam/domain"
)

const transactionEpochSuffix = "meta/transaction_epoch"

var errTransactionEpoch = errors.New("kv: invalid transaction epoch")
var errTransactionEpochExhausted = errors.New("kv: transaction epoch exhausted")

// transactionEpoch is separate from IAM PolicyVersion. Its value identifies
// all namespace mutations and its backend version is the exact CAS precondition.
type transactionEpoch struct {
	value, version int64
}

func parseTransactionEpoch(e Entry) (transactionEpoch, error) {
	if e.Version <= 0 || len(e.Value) != 8 {
		return transactionEpoch{}, errTransactionEpoch
	}
	value := int64(binary.BigEndian.Uint64(e.Value))
	if value <= 0 {
		return transactionEpoch{}, errTransactionEpoch
	}
	return transactionEpoch{value: value, version: e.Version}, nil
}

func (s *Store) epochKey() string { return s.prefix + transactionEpochSuffix }

// readTransactionEpoch is used only for O(1) direct writes. It must precede
// every dependent read, and commitAtEpoch protects that view until commit.
func (s *Store) readTransactionEpoch(ctx context.Context) (transactionEpoch, error) {
	entry, err := s.backend.Get(ctx, s.epochKey())
	if errors.Is(err, domain.ErrNotFound) {
		// New and quiesced legacy namespaces initialize on the first
		// effective write. Old and new writers must not operate together.
		return transactionEpoch{}, nil
	}
	if err != nil {
		return transactionEpoch{}, err
	}
	return parseTransactionEpoch(entry)
}

func (s *Store) commitAtEpoch(ctx context.Context, epoch transactionEpoch, expected map[string]int64, changes map[string][]byte) error {
	if len(changes) == 0 {
		return nil
	}
	if epoch.value == math.MaxInt64 {
		return errTransactionEpochExhausted
	}
	key := s.epochKey()
	expected[key] = epoch.version
	changes[key] = encodeRevision(epoch.value + 1)
	// The additional epoch key is part of the same atomic batch and
	// consumes one of the backend's transaction slots.
	return s.backend.CommitCAS(ctx, s.prefix, expected, changes)
}
