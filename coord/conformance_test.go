package coord_test

import (
	"testing"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/coord/coordtest"
)

func TestMemoryConformanceSuite(t *testing.T) {
	coordtest.Run(t, func(t *testing.T) coord.Coordinator {
		m := coord.NewMemory(64)
		t.Cleanup(func() { _ = m.Close() })
		return m
	})
}
