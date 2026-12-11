package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// GitHubAppConfig holds the GitHub authentication settings for one organization, passed via GITHUB_APPS.
// Each organization uses either a static token secret from Spec.Secrets (token_secret_ref) or
// a GitHub App whose private key lives in Cloud KMS.
type GitHubAppConfig struct {
	TokenSecretRef       string `json:"token_secret_ref,omitempty"`
	AppID                int64  `json:"app_id,omitempty"`
	InstallationID       int64  `json:"installation_id,omitempty"`
	PrivateKeyKMSKeyName string `json:"private_key_kms_key_name,omitempty"`
}

// ParseGitHubApps parses the GitHub auth config per organization from JSON.
// Organization names are lowercased because GitHub treats them case-insensitively.
func ParseGitHubApps(raw string) (map[string]GitHubAppConfig, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("no GitHub Apps configured")
	}

	var apps map[string]GitHubAppConfig
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&apps); err != nil {
		return nil, fmt.Errorf("invalid GitHub Apps configuration: %w", err)
	}

	if len(apps) == 0 {
		return nil, errors.New("no GitHub Apps configured")
	}

	appsByOrg := make(map[string]GitHubAppConfig, len(apps))
	for org, app := range apps {
		if strings.TrimSpace(org) == "" {
			return nil, errors.New("organization name must not be empty")
		}
		if err := app.validate(); err != nil {
			return nil, fmt.Errorf("GitHub config of organization %q: %w", org, err)
		}
		appsByOrg[strings.ToLower(org)] = app
	}

	return appsByOrg, nil
}

func (a GitHubAppConfig) validate() error {
	hasToken := a.TokenSecretRef != ""
	hasAppFields := a.AppID != 0 || a.InstallationID != 0 || a.PrivateKeyKMSKeyName != ""

	if hasToken && hasAppFields {
		return errors.New("token_secret_ref cannot be combined with app_id, installation_id, or private_key_kms_key_name")
	}
	if hasToken {
		return nil
	}

	var errs []error
	if a.AppID <= 0 {
		errs = append(errs, errors.New("app_id is required"))
	}
	if a.InstallationID <= 0 {
		errs = append(errs, errors.New("installation_id is required"))
	}
	if a.PrivateKeyKMSKeyName == "" {
		errs = append(errs, errors.New("private_key_kms_key_name is required"))
	}
	return errors.Join(errs...)
}

func usesKMS(apps map[string]GitHubAppConfig) bool {
	for _, app := range apps {
		if app.PrivateKeyKMSKeyName != "" {
			return true
		}
	}
	return false
}

// parseGithubOrg returns the lowercased organization (owner) from REPO_FULL_NAME ("<owner>/<repo>").
func parseGithubOrg(repoFullName string) (string, error) {
	parts := strings.Split(repoFullName, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("invalid GitHub repository name %q: expected <owner>/<repo>", repoFullName)
	}
	return strings.ToLower(parts[0]), nil
}

type tokenTransport struct {
	base  http.RoundTripper
	token string
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	cloned := req.Clone(req.Context())
	if t.token != "" {
		cloned.Header.Set("Authorization", fmt.Sprintf("token %s", t.token))
	}
	return base.RoundTrip(cloned)
}
