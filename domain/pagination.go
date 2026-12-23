package domain

import "github.com/fastabc/fastkit/pagex"

// Page aliases fastkit/pagex.Page so pagination envelopes remain uniform across packages.
type Page[T any] = pagex.Page[T]

// NewPage returns a Page whose Items slice is never nil.
func NewPage[T any](items []T) Page[T] {
	return pagex.NewPage(items)
}
