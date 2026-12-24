package domain

// Page is a generic pagination response envelope whose Items slice is never nil
// when created with NewPage.
type Page[T any] struct {
	Items      []T    `json:"items"`
	Total      int    `json:"total,omitempty"`
	Limit      int    `json:"limit,omitempty"`
	Offset     int    `json:"offset,omitempty"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// NewPage returns a Page whose Items slice is never nil.
func NewPage[T any](items []T) Page[T] {
	if items == nil {
		items = make([]T, 0)
	}
	return Page[T]{Items: items}
}
