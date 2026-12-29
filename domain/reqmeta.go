package domain

import "context"

// RequestMeta carries normalized request origin and transport metadata without
// tying domain services to any HTTP framework or proxy configuration package.
type RequestMeta struct {
	IP        string
	HTTPS     bool
	Authority string
	UserAgent string
	RequestID string
}

type requestMetaContextKey struct{}

// WithRequestMeta attaches normalized request metadata to ctx.
func WithRequestMeta(ctx context.Context, m RequestMeta) context.Context {
	return context.WithValue(ctx, requestMetaContextKey{}, m)
}

// RequestMetaFrom returns metadata stored in ctx, or the zero value.
func RequestMetaFrom(ctx context.Context) RequestMeta {
	if ctx == nil {
		return RequestMeta{}
	}
	m, _ := ctx.Value(requestMetaContextKey{}).(RequestMeta)
	return m
}
