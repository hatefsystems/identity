package session

import (
	"bytes"
	"context"
	"io"
	"os"
)

// MountedFence reads the external controller's mount while the
// expected writer is exclusively admitted. Removing it withdraws readiness.
// This process has no operation to mint, renew, or reestablish the fence.
func MountedFence(path, expected string) func(context.Context) error {
	return func(ctx context.Context) error {
		if ctx.Err() != nil || path == "" || len(expected) < 32 || len(expected) > 256 {
			return ErrStoreUnavailable
		}
		f, err := os.Open(path) // #nosec G304 G703 -- operator-selected fence mount; untrusted HTTP input never supplies the path
		if err != nil {
			return ErrStoreUnavailable
		}
		defer func() { _ = f.Close() }()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 257 {
			return ErrStoreUnavailable
		}
		data, err := io.ReadAll(io.LimitReader(f, 258))
		if err != nil || !bytes.Equal(data, []byte(expected+"\n")) {
			return ErrStoreUnavailable
		}
		return nil
	}
}
