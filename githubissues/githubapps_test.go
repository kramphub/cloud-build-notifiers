package main

import (
	"strings"
	"testing"
)

func TestParseGitHubApps(t *testing.T) {
	t.Run("organizations with token secret ref and KMS GitHub App", func(t *testing.T) {
		// GIVEN
		raw := `{
			"org-one": {"token_secret_ref": "github-token"},
			"Org-Two": {"app_id": 123456, "installation_id": 987654, "private_key_kms_key_name": "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"}
		}`

		// WHEN
		apps, err := ParseGitHubApps(raw)

		// THEN
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(apps) != 2 {
			t.Fatalf("expected 2 entries, got %d", len(apps))
		}
		if got := apps["org-one"]; got.TokenSecretRef != "github-token" || got.AppID != 0 {
			t.Errorf("unexpected org-one config: %+v", got)
		}
		// organization names are lowercased
		if got := apps["org-two"]; got.AppID != 123456 || got.InstallationID != 987654 || got.PrivateKeyKMSKeyName == "" {
			t.Errorf("unexpected org-two config: %+v", got)
		}
	})

	t.Run("JSON from Terraform jsonencode with nulls for optional fields", func(t *testing.T) {
		// GIVEN
		raw := `{"org-two":{"app_id":123456,"installation_id":987654,"private_key_kms_key_name":"projects/x/cryptoKeyVersions/1","token_secret_ref":null},"org-one":{"app_id":null,"installation_id":null,"private_key_kms_key_name":null,"token_secret_ref":"github-token"}}`

		// WHEN
		apps, err := ParseGitHubApps(raw)

		// THEN
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if apps["org-one"].TokenSecretRef != "github-token" || apps["org-one"].PrivateKeyKMSKeyName != "" {
			t.Errorf("unexpected org-one config: %+v", apps["org-one"])
		}
		if apps["org-two"].AppID != 123456 || apps["org-two"].TokenSecretRef != "" {
			t.Errorf("unexpected org-two config: %+v", apps["org-two"])
		}
	})

	invalid := []struct {
		name        string
		raw         string
		errContains string
	}{
		{"empty string", "", "no GitHub Apps configured"},
		{"empty map", "{}", "no GitHub Apps configured"},
		{"invalid JSON", "{", "invalid GitHub Apps configuration"},
		{"unknown field (typo)", `{"org-one": {"token_secret_ref": "github-token", "unknown": 1}}`, "unknown field"},
		{"empty org name", `{"": {"token_secret_ref": "github-token"}}`, "organization name must not be empty"},
		{"mixed token and app fields", `{"org-one": {"token_secret_ref": "github-token", "app_id": 1}}`, "cannot be combined"},
		{"no app id", `{"org-two": {"installation_id": 2, "private_key_kms_key_name": "K"}}`, "app_id is required"},
		{"no installation id", `{"org-two": {"app_id": 1, "private_key_kms_key_name": "K"}}`, "installation_id is required"},
		{"no kms key name", `{"org-two": {"app_id": 1, "installation_id": 2}}`, "private_key_kms_key_name is required"},
	}
	for _, tc := range invalid {
		t.Run("invalid: "+tc.name, func(t *testing.T) {
			// WHEN
			_, err := ParseGitHubApps(tc.raw)

			// THEN
			if err == nil || !strings.Contains(err.Error(), tc.errContains) {
				t.Errorf("expected error containing %q, got %v", tc.errContains, err)
			}
		})
	}
}

func TestParseGithubOrg(t *testing.T) {
	t.Run("extracts lowercased organization from REPO_FULL_NAME", func(t *testing.T) {
		// WHEN
		org, err := parseGithubOrg("Example-Org/example-repo")

		// THEN
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if org != "example-org" {
			t.Errorf("got %q, want %q", org, "example-org")
		}
	})

	for _, repo := range []string{"", "no-slash", "org/", "/repo", "a/b/c"} {
		t.Run("invalid: "+repo, func(t *testing.T) {
			// WHEN
			_, err := parseGithubOrg(repo)

			// THEN
			if err == nil {
				t.Errorf("expected an error for %q", repo)
			}
		})
	}
}
