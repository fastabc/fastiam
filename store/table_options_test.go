package store_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/store"
)

func TestTableOptionsResolveAndNormalize(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options store.TableOptions
		want    store.NormalizedTableOptions
	}{
		{"default", store.TableOptions{}, store.NormalizedTableOptions{Prefix: "iam_"}},
		{"prefix", store.TableOptions{Prefix: "app_auth"}, store.NormalizedTableOptions{Prefix: "app_auth_"}},
		{"schema", store.TableOptions{Schema: " app ", Prefix: " app_ "}, store.NormalizedTableOptions{Schema: "app", Prefix: "app_"}},
		{"no-prefix", store.TableOptions{Schema: "iam", NoPrefix: true}, store.NormalizedTableOptions{Schema: "iam"}},
		{"max-prefix", store.TableOptions{Prefix: strings.Repeat("a", 31)}, store.NormalizedTableOptions{Prefix: strings.Repeat("a", 31) + "_"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.options.Resolve()
			if err != nil || got != tc.want {
				t.Fatalf("Resolve = (%+v, %v), want %+v", got, err, tc.want)
			}
			prefix, err := tc.options.Normalize()
			if err != nil || prefix != tc.want.Prefix {
				t.Fatalf("Normalize = (%q, %v), want %q", prefix, err, tc.want.Prefix)
			}
		})
	}
	for _, opts := range []store.TableOptions{
		{Schema: "invalid-schema"}, {Schema: strings.Repeat("a", 64)},
		{Prefix: "ABC"}, {Prefix: strings.Repeat("a", 32)},
		{Prefix: "app", NoPrefix: true},
	} {
		if _, err := opts.Resolve(); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("Resolve(%+v) = %v, want ErrInvalid", opts, err)
		}
		if _, err := opts.Normalize(); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("Normalize(%+v) = %v, want ErrInvalid", opts, err)
		}
	}
}
