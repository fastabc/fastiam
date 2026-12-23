package memory_test

import (
	"testing"

	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
	"github.com/fastabc/fastiam/store/storetest"
)

func TestMemoryStoreConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store {
		return memory.New()
	})
}
