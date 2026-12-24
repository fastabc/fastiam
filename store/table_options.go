package store

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/fastabc/fastiam/domain"
)

// DefaultTablePrefix is the default SQL table name prefix for IAM tables.
const DefaultTablePrefix = "iam_"

var (
	tablePrefixPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}_$`)
	sqlSchemaPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// TableOptions configures SQL schema and table name prefixing for multi-service data classification.
type TableOptions struct {
	// Schema is an optional SQL schema name (for example "iam" on PostgreSQL).
	// When empty, the connection default schema is used.
	Schema string
	// Prefix is the table name prefix (defaults to "iam_"). Any non-empty prefix
	// without a trailing "_" is automatically normalized with a trailing "_"
	// (for example "app_auth" -> "app_auth_"), capped at 32 lowercase ASCII bytes.
	Prefix string
	// NoPrefix disables table name prefixing when Prefix is empty (useful together
	// with Schema to produce tables such as "iam"."realms").
	NoPrefix bool
}

// NormalizedTableOptions holds validated SQL schema and table prefix values.
type NormalizedTableOptions struct {
	Schema string
	Prefix string
}

// Resolve validates and normalizes o into a NormalizedTableOptions.
func (o TableOptions) Resolve() (NormalizedTableOptions, error) {
	schema := strings.TrimSpace(o.Schema)
	if schema != "" && !sqlSchemaPattern.MatchString(schema) {
		return NormalizedTableOptions{}, fmt.Errorf("%w: invalid sql schema %q", domain.ErrInvalid, o.Schema)
	}
	rawPrefix := strings.TrimSpace(o.Prefix)
	if rawPrefix == "" {
		if o.NoPrefix {
			return NormalizedTableOptions{Schema: schema, Prefix: ""}, nil
		}
		return NormalizedTableOptions{Schema: schema, Prefix: DefaultTablePrefix}, nil
	}
	if o.NoPrefix {
		return NormalizedTableOptions{}, fmt.Errorf("%w: cannot set both Prefix and NoPrefix", domain.ErrInvalid)
	}
	if !strings.HasSuffix(rawPrefix, "_") {
		rawPrefix += "_"
	}
	if !tablePrefixPattern.MatchString(rawPrefix) {
		return NormalizedTableOptions{}, fmt.Errorf("%w: invalid table prefix %q (max 32 lowercase ASCII bytes)", domain.ErrInvalid, o.Prefix)
	}
	return NormalizedTableOptions{Schema: schema, Prefix: rawPrefix}, nil
}

// Normalize validates and returns the effective table prefix, defaulting empty strings to DefaultTablePrefix.
func (o TableOptions) Normalize() (string, error) {
	resolved, err := o.Resolve()
	if err != nil {
		return "", err
	}
	return resolved.Prefix, nil
}
