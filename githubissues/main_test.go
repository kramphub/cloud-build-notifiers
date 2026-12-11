// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"text/template"

	cbpb "cloud.google.com/go/cloudbuild/apiv1/v2/cloudbuildpb"
	"github.com/GoogleCloudPlatform/cloud-build-notifiers/lib/notifiers"
	jwt "github.com/golang-jwt/jwt/v4"
)

const githubToken = "ghtABC="

type fakeSecretGetter struct{}

func (f *fakeSecretGetter) GetSecret(_ context.Context, _ string) (string, error) {
	return githubToken, nil
}

const issuePayload = `
{
    "title": "Cloud Build [{{.Build.ProjectId}}]: {{.Build.Status}}",
    "body": "Cloud Build {{.Build.ProjectId}} {{.Build.BuildTriggerId}} status: **{{.Build.Status}}**\n\n[View Logs]({{.Build.LogUrl}})"
}`

func TestDefaultIssueTemplate(t *testing.T) {

	tmpl, err := template.New("issue_template").Parse(issuePayload)
	if err != nil {
		t.Fatalf("template.Parse failed: %v", err)
	}
	build := &cbpb.Build{
		ProjectId: "my-project-id",
		Id:        "some-build-id",
		Status:    cbpb.Build_SUCCESS,
		LogUrl:    "https://some.example.com/log/url?foo=bar",
	}

	view := &notifiers.TemplateView{
		Build: &notifiers.BuildView{
			Build: build,
		},
		Params: map[string]string{"buildStatus": "SUCCESS"},
	}

	body := new(bytes.Buffer)
	if err := tmpl.Execute(body, view); err != nil {
		t.Fatalf("failed to execute template: %v", err)
	}

	if !strings.Contains(body.String(), `SUCCESS`) {
		t.Error("missing status")
	}

}

func TestConfigs(t *testing.T) {
	const repo = "somename/somerepo"
	goodDelivery := map[string]interface{}{
		"githubToken": map[interface{}]interface{}{"secretRef": "mytoken"},
		"githubRepo":  repo,
	}
	goodSecret := []*notifiers.Secret{{LocalName: "mytoken", ResourceName: "mysekrit"}}

	for _, tc := range []struct {
		name    string
		cfg     *notifiers.Config
		wantErr bool
	}{{
		name: "valid config",
		cfg: &notifiers.Config{
			Spec: &notifiers.Spec{
				Notification: &notifiers.Notification{
					Filter:   `build.status == Build.Status.SUCCESS`,
					Delivery: goodDelivery,
				},
				Secrets: goodSecret,
			},
		},
	}, {
		name: "missing filter",
		cfg: &notifiers.Config{
			Spec: &notifiers.Spec{
				Notification: &notifiers.Notification{
					Delivery: goodDelivery,
				},
				Secrets: goodSecret,
			},
		},
		wantErr: true,
	}, {
		name: "bad filter",
		cfg: &notifiers.Config{
			Spec: &notifiers.Spec{
				Notification: &notifiers.Notification{
					Filter:   "blah-#B A D#-",
					Delivery: goodDelivery,
				},
				Secrets: goodSecret,
			},
		},
		wantErr: true,
	}, {
		name: "missing delivery repo",
		cfg: &notifiers.Config{
			Spec: &notifiers.Spec{
				Notification: &notifiers.Notification{
					Filter: `build.status == Build.Status.SUCCESS`,
					Delivery: map[string]interface{}{
						"githubToken": map[interface{}]interface{}{"secretRef": "mytoken"},
					},
				},
				Secrets: goodSecret,
			},
		},
		wantErr: true,
	}, {
		name: "missing secret",
		cfg: &notifiers.Config{
			Spec: &notifiers.Spec{
				Notification: &notifiers.Notification{
					Filter: `build.status == Build.Status.SUCCESS`,
					Delivery: map[string]interface{}{
						"githubRepo": repo,
					},
				},
			},
		},
		wantErr: true,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			n := new(githubissuesNotifier)
			err := n.SetUp(context.Background(), tc.cfg, "", new(fakeSecretGetter), nil)
			if err != nil {
				if tc.wantErr {
					t.Logf("got expected error: %v", err)
					return
				}
				t.Fatalf("SetUp(%v) got unexpected error: %v", tc.cfg, err)
			}

			if tc.wantErr {
				t.Error("unexpected success")
			}
		})
	}
}

func TestGetGithubRepo(t *testing.T) {
	for _, tc := range []struct {
		name     string
		build    *cbpb.Build
		expected string
	}{{
		name: "REPO_FULL_NAME is set",
		// test GetGithubRepo method
		build: &cbpb.Build{
			Substitutions: map[string]string{"REPO_FULL_NAME": "somename/somerepo"},
		},
		expected: "somename/somerepo",
	}, {
		name: "REPO_FULL_NAME is not set",
		// test GetGithubRepo method
		build: &cbpb.Build{
			Substitutions: map[string]string{},
		},
		expected: "",
	},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actual := GetGithubRepo(tc.build)
			if actual != tc.expected {
				t.Errorf("expected %q, got %q", tc.expected, actual)
			}
		})
	}
}

func TestGetAndSetCommitterInfo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/kramphub/repo/") {
			t.Errorf("Expected to request '/kramphub/repo/*', got: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		if strings.Contains(r.URL.Path, "commits") {
			w.Write([]byte(`{"commit": {"author": {"name": "human-committer"}}}`))
		} else if strings.Contains(r.URL.Path, "releases") {
			w.Write([]byte(`{"author": {"login": "human-tagger", "type": "User"}}`))
		}
	}))
	defer server.Close()

	build := &cbpb.Build{
		Substitutions: map[string]string{
			"REVISION_ID":    "main",
			"REPO_FULL_NAME": "kramphub/repo",
			"BRANCH_NAME":    "main",
		},
	}
	g := githubissuesNotifier{
		filter:      nil,
		tmpl:        nil,
		githubToken: "",
		githubRepo:  "",
		br:          nil,
		tmplView:    nil,
	}
	GetAndSetCommitterInfo(context.Background(), build, &g, server.URL)
	if build.Substitutions["GH_COMMITTER_LOGIN"] != "human-committer" {
		t.Errorf("Failed to get committer login")
	}
	build = &cbpb.Build{
		Substitutions: map[string]string{
			"REVISION_ID":    "tag",
			"REPO_FULL_NAME": "kramphub/repo",
			"TAG_NAME":       "main",
		},
	}
	GetAndSetCommitterInfo(context.Background(), build, &g, server.URL)
	if build.Substitutions["GH_COMMITTER_LOGIN"] != "human-tagger" {
		t.Errorf("Failed to get tagger login")
	}
}

type fakeBindingResolver struct{}

func (f *fakeBindingResolver) Resolve(_ context.Context, _ notifiers.SecretGetter, _ *cbpb.Build) (map[string]string, error) {
	return map[string]string{}, nil
}

func TestOrgAwareSendNotification(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	const sendIssueTemplate = `{"assignee":"{{.Build.Substitutions.GH_COMMITTER_LOGIN}}","title":"Build {{.Build.Status}}","body":"Logs: {{.Build.LogUrl}}"}`

	makeCfg := func() *notifiers.Config {
		return &notifiers.Config{
			Spec: &notifiers.Spec{
				Notification: &notifiers.Notification{
					Filter: `build.status in [Build.Status.FAILURE, Build.Status.TIMEOUT]`,
					Delivery: map[string]interface{}{
						"githubToken": map[interface{}]interface{}{"secretRef": "github-token"},
						"githubRepo":  "not-used",
					},
				},
				Secrets: []*notifiers.Secret{{LocalName: "github-token", ResourceName: "projects/p/secrets/github-token-secret/versions/1"}},
			},
		}
	}

	t.Run("routes token org to secret token and app org to KMS-signed GitHub App", func(t *testing.T) {
		// GIVEN a fake GitHub server tracking auth headers and API calls per repo
		var gotAuths []string
		var gotPaths []string
		var server *httptest.Server
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPaths = append(gotPaths, r.Method+" "+r.URL.Path)
			if r.Method == http.MethodPost && r.URL.Path == "/app/installations/987654/access_tokens" {
				claims := &jwt.RegisteredClaims{}
				_, err := jwt.ParseWithClaims(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), claims, func(tok *jwt.Token) (interface{}, error) {
					return &key.PublicKey, nil
				}, jwt.WithValidMethods([]string{"RS256"}))
				if err != nil || claims.Issuer != "123456" {
					http.Error(w, "invalid jwt", http.StatusUnauthorized)
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"token":"app-inst-token","expires_at":"2099-01-01T00:00:00Z"}`))
				return
			}

			gotAuths = append(gotAuths, r.Header.Get("Authorization"))
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/commits/abc123"):
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"author":{"type":"User","login":"octocat"}}`))
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues"):
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"state": "open",
					"url":   server.URL + "/repos" + r.URL.Path + "/1",
				})
			case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/issues/1"):
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"state":"closed"}`))
			default:
				http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
			}
		}))
		defer server.Close()

		t.Setenv("GITHUB_APPS", `{"org-one":{"token_secret_ref":"github-token"},"org-two":{"app_id":123456,"installation_id":987654,"private_key_kms_key_name":"projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"}}`)

		n := &githubissuesNotifier{
			apiEndpoint: server.URL + "/repos",
			ghBaseURL:   server.URL,
			kmsClient:   &fakeKMS{key: key},
		}
		if err := n.SetUp(context.Background(), makeCfg(), sendIssueTemplate, new(fakeSecretGetter), new(fakeBindingResolver)); err != nil {
			t.Fatalf("SetUp failed: %v", err)
		}

		// WHEN builds fail in org-one and org-two
		tokenOrgBuild := &cbpb.Build{
			Id:     "build-org-one",
			Status: cbpb.Build_FAILURE,
			LogUrl: "https://console.cloud.google.com/logs",
			Substitutions: map[string]string{
				"REPO_FULL_NAME": "org-one/example-repo",
				"REVISION_ID":    "abc123",
			},
		}
		appOrgBuild := &cbpb.Build{
			Id:     "build-org-two",
			Status: cbpb.Build_FAILURE,
			LogUrl: "https://console.cloud.google.com/logs",
			Substitutions: map[string]string{
				"REPO_FULL_NAME": "org-two/example-repo",
				"REVISION_ID":    "abc123",
			},
		}
		if err := n.SendNotification(context.Background(), tokenOrgBuild); err != nil {
			t.Fatalf("org-one SendNotification failed: %v", err)
		}
		if err := n.SendNotification(context.Background(), appOrgBuild); err != nil {
			t.Fatalf("org-two SendNotification failed: %v", err)
		}

		// THEN org-one used the static secret token and org-two used the minted installation token for commit, create, and close
		wantAuths := []string{
			"token " + githubToken,
			"token " + githubToken,
			"token " + githubToken,
			"token app-inst-token",
			"token app-inst-token",
			"token app-inst-token",
		}
		if strings.Join(gotAuths, ",") != strings.Join(wantAuths, ",") {
			t.Errorf("got auths %v, want %v", gotAuths, wantAuths)
		}
		if len(gotPaths) != 7 { // 3 org-one + 1 token exchange + 3 org-two
			t.Errorf("unexpected API call sequence: %v", gotPaths)
		}
	})

	t.Run("unknown organization logs error and acks without calling GitHub", func(t *testing.T) {
		// GIVEN
		called := false
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		t.Setenv("GITHUB_APPS", `{"org-one":{"token_secret_ref":"github-token"}}`)
		n := &githubissuesNotifier{apiEndpoint: server.URL + "/repos"}
		if err := n.SetUp(context.Background(), makeCfg(), sendIssueTemplate, new(fakeSecretGetter), new(fakeBindingResolver)); err != nil {
			t.Fatalf("SetUp failed: %v", err)
		}

		// WHEN
		err := n.SendNotification(context.Background(), &cbpb.Build{
			Id:     "build-unknown",
			Status: cbpb.Build_FAILURE,
			LogUrl: "https://console.cloud.google.com/logs",
			Substitutions: map[string]string{
				"REPO_FULL_NAME": "unknown-org/some-repo",
			},
		})

		// THEN
		if err != nil {
			t.Errorf("expected nil (ack), got %v", err)
		}
		if called {
			t.Errorf("expected no GitHub API call for unconfigured org")
		}
	})

	t.Run("falls back to delivery.githubToken when GITHUB_APPS is unset", func(t *testing.T) {
		// GIVEN GITHUB_APPS is unset
		var gotAuth string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"state":"closed"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"author":{"type":"User","login":"octocat"}}`))
		}))
		defer server.Close()

		n := &githubissuesNotifier{apiEndpoint: server.URL + "/repos"}
		if err := n.SetUp(context.Background(), makeCfg(), sendIssueTemplate, new(fakeSecretGetter), new(fakeBindingResolver)); err != nil {
			t.Fatalf("SetUp failed: %v", err)
		}

		// WHEN
		err := n.SendNotification(context.Background(), &cbpb.Build{
			Id:     "build-legacy",
			Status: cbpb.Build_FAILURE,
			LogUrl: "https://console.cloud.google.com/logs",
			Substitutions: map[string]string{
				"REPO_FULL_NAME": "org-one/example-repo",
				"REVISION_ID":    "abc123",
			},
		})

		// THEN
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotAuth != "token "+githubToken {
			t.Errorf("got auth %q, want %q", gotAuth, "token "+githubToken)
		}
	})
}
