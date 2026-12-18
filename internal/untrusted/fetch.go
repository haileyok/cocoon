package untrusted

import "context"

type mayFetch struct{}

// LimitFetches returns a context in which may is asked before each document that has to
// be fetched, and refuses it with an error.
func LimitFetches(ctx context.Context, may func() error) context.Context {
	return context.WithValue(ctx, mayFetch{}, may)
}

// MayFetch asks whether another document may be fetched, see LimitFetches.
func MayFetch(ctx context.Context) error {
	if may, ok := ctx.Value(mayFetch{}).(func() error); ok {
		return may()
	}
	return nil
}
