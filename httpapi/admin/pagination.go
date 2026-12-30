package admin

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastkit/pagex"
)

const adminCursorTTL = 24 * time.Hour

func cursorBinding(realmID, action string) []byte {
	return []byte(realmID + ":" + action)
}

func decodeCursorOffset(codec *pagex.CursorCodec, cursor, realmID, action string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	if codec == nil {
		return 0, domain.ErrInvalid
	}
	raw, err := codec.Decode(cursor, cursorBinding(realmID, action))
	if err != nil {
		return 0, domain.ErrInvalid
	}
	offset, err := strconv.Atoi(string(raw))
	if err != nil || offset < 0 {
		return 0, domain.ErrInvalid
	}
	return offset, nil
}

func encodeCursorOffset(codec *pagex.CursorCodec, offset int, realmID, action string) string {
	if codec == nil || offset <= 0 {
		return ""
	}
	tok, err := codec.Encode([]byte(strconv.Itoa(offset)), cursorBinding(realmID, action), adminCursorTTL)
	if err != nil {
		return ""
	}
	return tok
}

func (c *request) setNextCursor(total, offset, count int) string {
	if offset+count >= total {
		return ""
	}
	return encodeCursorOffset(c.cursorCodec, offset+count, c.realm.ID, c.op.action)
}

func slicePage[T any](c *request, all []T) pagex.Page[T] {
	total := len(all)
	offset := c.page.Offset
	limit := c.page.Limit
	if limit <= 0 {
		limit = 50
	}
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	items := make([]T, end-offset)
	copy(items, all[offset:end])
	return pagex.Page[T]{
		Items:      items,
		Total:      total,
		Limit:      limit,
		Offset:     offset,
		NextCursor: c.setNextCursor(total, offset, len(items)),
	}
}

func parseSort(q url.Values, defaultBy, defaultDir string, allowed ...string) (string, string, error) {
	by := strings.TrimSpace(q.Get("sort_by"))
	dir := strings.ToLower(strings.TrimSpace(q.Get("sort_dir")))
	if raw := strings.TrimSpace(q.Get("sort")); raw != "" && by == "" {
		if strings.HasPrefix(raw, "-") {
			by = strings.TrimPrefix(raw, "-")
			if dir == "" {
				dir = "desc"
			}
		} else if field, d, ok := strings.Cut(raw, ":"); ok {
			by = strings.TrimSpace(field)
			if dir == "" {
				dir = strings.ToLower(strings.TrimSpace(d))
			}
		} else {
			by = raw
		}
	}
	if by == "" {
		by = defaultBy
	}
	if dir == "" {
		dir = defaultDir
	}
	if dir != "asc" && dir != "desc" {
		return "", "", invalidField("sort_dir", "must be asc or desc")
	}
	if len(allowed) > 0 && !slices.Contains(allowed, by) {
		return "", "", invalidField("sort_by", "unsupported sort field")
	}
	return by, dir, nil
}

func parseBoolParam(q url.Values, key string) (*bool, error) {
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return nil, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return nil, invalidField(key, "must be boolean")
	}
	return &v, nil
}
