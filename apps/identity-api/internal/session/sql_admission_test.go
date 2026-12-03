package session

import (
	"errors"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestClassifySQLCommit(t *testing.T) {
	constraint := &pgconn.PgError{Severity: "ERROR", Code: "23514"}
	for _, tc := range []struct {
		name string
		in   error
		want error
	}{
		{"acknowledged commit", nil, nil},
		{"acknowledged rollback", pgx.ErrTxCommitRollback, pgx.ErrTxCommitRollback},
		{"server proved rollback", constraint, constraint},
		{"server reported uncertainty", &pgconn.PgError{Severity: "ERROR", Code: "40003"}, ErrSQLCommitUnknown},
		{"connection terminated", &pgconn.PgError{Severity: "FATAL", Code: "57P01"}, ErrSQLCommitUnknown},
		{"acknowledgement lost", io.ErrUnexpectedEOF, ErrSQLCommitUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifySQLCommit(tc.in); !errors.Is(got, tc.want) {
				t.Fatalf("classifySQLCommit(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
