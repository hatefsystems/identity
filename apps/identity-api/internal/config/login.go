package config

import (
	"errors"
	"os"
)

// LoginConfig gates password sign-in independently of passkey MFA and session enforcement.
type LoginConfig struct {
	Enabled bool
}

// LoadLogin validates the password sign-in gate without reading delivery settings.
func LoadLogin(environment string) (LoginConfig, error) {
	var cfg LoginConfig
	if err := ValidateEnvironment(environment); err != nil {
		return cfg, err
	}
	raw := os.Getenv("LOGIN_ENABLED")
	if raw != "" && raw != "true" && raw != "false" {
		return cfg, errors.New("config: LOGIN_ENABLED must be true or false")
	}
	cfg.Enabled = raw == "true"
	return cfg, nil
}
