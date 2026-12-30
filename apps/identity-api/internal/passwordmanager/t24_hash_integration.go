//go:build integration

package passwordmanager

import (
	"context"
	"testing"
)

// WithDerivationChecksForTest instruments a private copy for the SQL HTTP fixture.
// Neither the password nor either verifier crosses the test callback boundary.
func (s *Service) WithDerivationChecksForTest(t *testing.T, beforeVerify, beforeHash, afterHash func(context.Context)) *Service {
	t.Helper()
	if s.deps.Primary == nil {
		t.Fatal("expected SQL password management")
	}
	observed := *s
	observed.verify = func(ctx context.Context, secret, encoded string) (bool, error) {
		beforeVerify(ctx)
		return s.verify(ctx, secret, encoded)
	}
	observed.hash = func(ctx context.Context, secret string) (string, error) {
		beforeHash(ctx)
		encoded, err := s.hash(ctx, secret)
		if err == nil {
			afterHash(ctx)
		}
		return encoded, err
	}
	return &observed
}
