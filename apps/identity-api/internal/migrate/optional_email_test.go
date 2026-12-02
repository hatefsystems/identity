package migrate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestEmailWhitespaceMigrationPreservesNullableReaderAndQueuedBytes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	database := openTestDB(ctx, t)
	provider, err := NewProvider(database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 12); err != nil {
		t.Fatal(err)
	}
	execFixture(ctx, t, database, `
		INSERT INTO users (email, display_name) VALUES
		  (NULL, 'Absent fixture'), ('مالک@example.test', 'Present fixture'), (E'\t', 'Blank fixture');
		WITH request AS (
		  INSERT INTO deletion_requests (user_id, token_hash, expires_at)
		    SELECT id, repeat('a',64), '2035-01-01T00:00:00Z' FROM users WHERE display_name = 'Present fixture'
		    RETURNING id, user_id, expires_at
		)
		INSERT INTO deletion_notifications (id, user_id, request_id, recipient_role, payload_encrypted, expires_at)
		  SELECT uuid_generate_v4(), user_id, id, 'primary', decode('0123abcd00ff','hex'), expires_at FROM request;
	`)
	// The pre-constraint SQL reader uses the same nullable email projection.
	readAccounts := func() {
		t.Helper()
		var absent, present *string
		err := database.QueryRowContext(ctx, `SELECT
		  (SELECT email FROM users WHERE display_name='Absent fixture'),
		  (SELECT email FROM users WHERE display_name='Present fixture')`).Scan(&absent, &present)
		if err != nil || absent != nil || present == nil || *present != "مالک@example.test" {
			t.Fatal("existing nullable reader lost presence or present bytes", err)
		}
	}
	readQueue := func() string {
		t.Helper()
		var snapshot string
		if err := database.QueryRowContext(ctx, `SELECT to_jsonb(n)::text FROM deletion_notifications n`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	readAccounts()
	before := readQueue()
	if _, err := provider.UpTo(ctx, 13); err == nil || !strings.Contains(err.Error(), "users_email_not_blank") {
		t.Fatal("migration accepted an existing whitespace-only value", err)
	}
	if version, err := provider.GetDBVersion(ctx); err != nil || version != 12 {
		t.Fatal("failed migration advanced lineage", version, err)
	}
	var blank string
	if err := database.QueryRowContext(ctx, `SELECT email FROM users WHERE display_name='Blank fixture'`).Scan(&blank); err != nil || blank != "\t" {
		t.Fatal("migration rewrote the invalid fixture", err)
	}
	execFixture(ctx, t, database, `DELETE FROM users WHERE display_name='Blank fixture'`)
	if _, err := provider.UpTo(ctx, 13); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", " ", "\t\n", "\u0085", "\u00a0\u2003\u3000"} {
		for _, statement := range []string{
			`INSERT INTO users (email) VALUES ($1)`,
			`UPDATE users SET email=$1 WHERE display_name='Present fixture'`,
		} {
			_, err := database.ExecContext(ctx, statement, value)
			var violation *pgconn.PgError
			if !errors.As(err, &violation) || violation.Code != "23514" {
				t.Fatal("database admitted a blank supplied email", err)
			}
		}
	}
	if _, err := provider.Down(ctx); err == nil || !strings.Contains(err.Error(), "forward-only") {
		t.Fatal("database allowed a destructive rollback", err)
	}
	if version, err := provider.GetDBVersion(ctx); err != nil || version != 13 {
		t.Fatal("lineage changed after rollback refusal", version, err)
	}
	readAccounts()
	if before != readQueue() {
		t.Fatal("installation or rollback attempt rewrote queued bytes or routing metadata")
	}
}
