//go:build integration

package securitynotice

import (
	"bytes"
	"context"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSecurityNoticeNativeRestoreKeepsFencedWorkIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	for _, check := range []*exec.Cmd{exec.CommandContext(f.ctx, "pg_dump", "--version"), exec.CommandContext(f.ctx, "pg_restore", "--version")} {
		version, err := check.Output()
		if err != nil || !strings.Contains(string(version), "(PostgreSQL) 16.") {
			t.Fatal("security notice restore requires the matching PostgreSQL 16 clients")
		}
	}

	account := f.user(t, "notice-restore@example.test", "")
	marked := f.recordSQL(t, f.writer, account, "queued")
	attempt := f.startSQL(t, f.email, f.claimOneSQL(t, f.email, f.mailRoute, marked.ID), true)
	if !noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, marked.ID, attempt, "submission_unconfirmed", nil) {
		t.Fatal("could not stage the unresolved provider outcome")
	}
	f.recordSQL(t, f.writer, f.user(t, "notice-restore-queued@example.test", ""), "queued")
	f.underNoticeAccountLock(t, account, `INSERT INTO public.legal_holds(account_ref,applied_by,details_encrypted)
		VALUES ($1,$2,$3)`, account, uuid.New(), []byte{1})

	const inventorySQL = `SELECT sha256(convert_to(jsonb_build_object(
		'lineage', (SELECT jsonb_agg(to_jsonb(v) ORDER BY v.id) FROM public.identity_schema_version v),
		'intents', (SELECT jsonb_agg(jsonb_build_array(n,o) ORDER BY n.id) FROM public.security_notices n
			JOIN public.event_outbox o ON o.id=n.source_event_id),
		'policies', (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.revision) FROM public.security_notice_policies p),
		'routes', (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM public.security_notice_routes r),
		'charges', (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.channel,c.marked_at) FROM public.security_notice_charges c),
		'holds', (SELECT jsonb_agg(to_jsonb(h) ORDER BY h.id) FROM public.legal_holds h)
		)::text,'UTF8'))`
	want := noticeValue[[]byte](f.ctx, t, f.owner, inventorySQL)
	cfg := f.owner.Config().ConnConfig
	dump := exec.CommandContext(f.ctx, "pg_dump", "--format=custom")
	dump.Env = noticeRestoreToolEnv(cfg)
	archive, err := dump.Output()
	defer clear(archive)
	if err != nil || len(archive) == 0 {
		t.Fatal("owned security notice PostgreSQL backup failed")
	}

	cfg.Database = "notice_restore_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	database := pgx.Identifier{cfg.Database}.Sanitize()
	noticeExec(f.ctx, t, f.owner, "CREATE DATABASE "+database+" TEMPLATE template0")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := f.owner.Exec(ctx, "DROP DATABASE "+database+" WITH (FORCE)"); err != nil {
			t.Error("owned security notice restore teardown failed")
			return
		}
		if exists := noticeValue[bool](ctx, t, f.owner, `SELECT EXISTS (SELECT FROM pg_database WHERE datname=$1)`, cfg.Database); exists {
			t.Error("owned security notice restore remained after teardown")
		}
	})
	// Keep restored worker and producer capabilities offline even if their
	// source-database object grants are present in the archive.
	noticeExec(f.ctx, t, f.owner, "REVOKE ALL ON DATABASE "+database+" FROM PUBLIC")
	restore := exec.CommandContext(f.ctx, "pg_restore", "--exit-on-error", "--single-transaction", "--dbname=")
	restore.Env = noticeRestoreToolEnv(cfg)
	restore.Stdin = bytes.NewReader(archive)
	if err := restore.Run(); err != nil {
		t.Fatal("owned security notice PostgreSQL restore failed")
	}
	restored, err := pgx.ConnectConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal("owned security notice restore witness unavailable")
	}
	t.Cleanup(func() { _ = restored.Close(context.Background()) })
	if got := noticeValue[[]byte](f.ctx, t, restored, inventorySQL); !bytes.Equal(got, want) {
		t.Fatal("restored notice bytes, markers, charges, deadlines, holds or lineage differ")
	}
	for _, pool := range []*pgxpool.Pool{f.producer, f.email, f.sms, f.maintenance} {
		if noticeValue[bool](f.ctx, t, restored, `SELECT has_database_privilege($1,current_database(),'CONNECT')`, pool.Config().ConnConfig.User) {
			t.Fatal("restore opened runtime access")
		}
	}
}

func noticeRestoreToolEnv(cfg *pgx.ConnConfig) []string {
	return []string{
		"PGHOST=" + cfg.Host, "PGPORT=" + strconv.Itoa(int(cfg.Port)), "PGUSER=" + cfg.User,
		"PGPASSWORD=" + cfg.Password, "PGDATABASE=" + cfg.Database, "PGSSLMODE=disable", "PGCONNECT_TIMEOUT=5",
	}
}
