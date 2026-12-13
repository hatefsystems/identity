//go:build integration

// Package fixturefault drives transport faults on owned, disposable test logins.
package fixturefault

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"

	"github.com/jackc/pgx/v5/pgxpool"
)

// CommitPool warms one physical connection and loses the acknowledgement of its
// next COMMIT. The returned observer confirms whether that fault took effect.
func CommitPool(ctx context.Context, source *pgxpool.Pool, deliver bool) (*pgxpool.Pool, func() bool, error) {
	cfg := source.Config()
	if cfg.ConnConfig.TLSConfig != nil || cfg.ConnConfig.Host != "127.0.0.1" {
		return nil, nil, errors.New("commit fixture requires an owned loopback login")
	}
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	var armed atomic.Bool
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &commitConn{Conn: conn, armed: &armed, deliverCommit: deliver}, nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, err
	}
	armed.Store(true)
	return pool, func() bool { return !armed.Load() }, nil
}

type commitConn struct {
	net.Conn
	armed         *atomic.Bool
	deliverCommit bool
	dropResponse  atomic.Bool
}

func (c *commitConn) Write(data []byte) (int, error) {
	if len(data) > 5 && data[0] == 'Q' && bytes.EqualFold(data[5:], []byte("commit\x00")) && c.armed.CompareAndSwap(true, false) {
		if !c.deliverCommit {
			_ = c.Close()
			return len(data), nil
		}
		c.dropResponse.Store(true)
	}
	return c.Conn.Write(data)
}

func (c *commitConn) Read(out []byte) (int, error) {
	n, err := c.Conn.Read(out)
	if n > 0 && c.dropResponse.Load() {
		_ = c.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}
