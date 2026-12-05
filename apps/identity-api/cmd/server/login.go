package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

func buildLoginService(environment string, pool *pgxpool.Pool, client *redis.Client, users *username.Store, factor *mfa.Service) (*login.Service, bool, error) {
	cfg, err := config.LoadLogin(environment)
	if err != nil {
		return nil, false, err
	}
	if pool == nil || client == nil || factor == nil {
		if cfg.Enabled {
			return nil, false, errors.New("main: enabled login requires database, Redis and MFA verifier")
		}
		return nil, false, nil
	}
	if cfg.Enabled && users == nil {
		return nil, false, errors.New("main: username login requires admitted username authority")
	}
	sc, err := config.LoadStepUp(environment)
	if err != nil {
		return nil, false, err
	}
	if len(sc.ReplayHMACKey) == 0 {
		if cfg.Enabled {
			return nil, false, errors.New("main: login requires shared TOTP replay HMAC key")
		}
		return nil, false, nil
	}
	guard, err := stepup.NewRedisReplayGuard(client, sc.ReplayHMACKey)
	if err != nil {
		return nil, false, err
	}
	pending, err := login.NewRedisPending(client)
	if err != nil {
		return nil, false, err
	}
	limiter, err := ratelimit.NewRedisLimiter(client)
	if err != nil {
		return nil, false, err
	}
	deps := login.Deps{Users: db.New(pool), Pending: pending, TOTP: factor, Replay: guard, Accounts: session.NewDBAccountState(pool), Limiter: limiter}
	if users != nil {
		deps.Usernames = users
	}
	svc, err := login.New(deps)
	return svc, cfg.Enabled, err
}
