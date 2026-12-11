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
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"text/template"

	cbpb "cloud.google.com/go/cloudbuild/apiv1/v2/cloudbuildpb"
	kms "cloud.google.com/go/kms/apiv1"
	"github.com/GoogleCloudPlatform/cloud-build-notifiers/lib/notifiers"
	"github.com/bradleyfalzon/ghinstallation/v2"
	log "github.com/golang/glog"
)

const (
	githubTokenSecretName = "githubToken"
	githubApiEndpoint     = "https://api.github.com/repos"
)

func main() {
	if err := notifiers.Main(new(githubissuesNotifier)); err != nil {
		log.Fatalf("fatal error: %v", err)
	}
}

type githubissuesNotifier struct {
	filter        notifiers.EventFilter
	tmpl          *template.Template
	githubToken   string
	githubRepo    string
	clientsByOrg  map[string]*http.Client
	defaultClient *http.Client
	apiEndpoint   string
	ghBaseURL     string
	kmsClient     kmsAsymmetricSigner

	br       notifiers.BindingResolver
	tmplView *notifiers.TemplateView
}

type githubissuesMessage struct {
	Title string              `json:"title"`
	Body  *notifiers.Template `json:"body"`
}

func (g *githubissuesNotifier) endpoint() string {
	if g.apiEndpoint != "" {
		return g.apiEndpoint
	}
	return githubApiEndpoint
}

func (g *githubissuesNotifier) SetUp(ctx context.Context, cfg *notifiers.Config, issueTemplate string, sg notifiers.SecretGetter, br notifiers.BindingResolver) error {
	prd, err := notifiers.MakeCELPredicate(cfg.Spec.Notification.Filter)
	if err != nil {
		return fmt.Errorf("failed to make a CEL predicate: %w", err)
	}
	g.filter = prd
	g.br = br

	repo, ok := cfg.Spec.Notification.Delivery["githubRepo"].(string)
	if !ok {
		return fmt.Errorf("expected delivery config %v to have string field `githubRepo`", cfg.Spec.Notification.Delivery)
	}
	g.githubRepo = repo

	tmpl, err := template.New("issue_template").Parse(issueTemplate)
	if err != nil {
		return fmt.Errorf("failed to parse issue body template: %w", err)
	}
	g.tmpl = tmpl

	if rawApps, hasGitHubApps := notifiers.GetEnv("GITHUB_APPS"); hasGitHubApps {
		apps, err := ParseGitHubApps(rawApps)
		if err != nil {
			return fmt.Errorf("failed to parse GITHUB_APPS: %w", err)
		}

		if usesKMS(apps) && g.kmsClient == nil {
			kmsClient, err := kms.NewKeyManagementClient(ctx)
			if err != nil {
				return fmt.Errorf("failed to create Cloud KMS client: %w", err)
			}
			g.kmsClient = kmsClient
		}

		orgs := make([]string, 0, len(apps))
		for org := range apps {
			orgs = append(orgs, org)
		}
		sort.Strings(orgs)

		g.clientsByOrg = make(map[string]*http.Client, len(apps))
		for _, org := range orgs {
			app := apps[org]
			if app.TokenSecretRef != "" {
				wuResource, err := notifiers.FindSecretResourceName(cfg.Spec.Secrets, app.TokenSecretRef)
				if err != nil {
					return fmt.Errorf("failed to find Secret for organization %q ref %q: %w", org, app.TokenSecretRef, err)
				}
				wu, err := sg.GetSecret(ctx, wuResource)
				if err != nil {
					return fmt.Errorf("failed to get token secret for organization %q: %w", org, err)
				}
				g.clientsByOrg[org] = &http.Client{Transport: &tokenTransport{token: wu}}
				log.Infof("GitHub token configured for organization %q (secret_ref=%q)", org, app.TokenSecretRef)
				continue
			}

			appsTransport, err := ghinstallation.NewAppsTransportWithOptions(
				http.DefaultTransport,
				app.AppID,
				ghinstallation.WithSigner(NewKMSSigner(g.kmsClient, app.PrivateKeyKMSKeyName)),
			)
			if err != nil {
				return fmt.Errorf("failed to create GitHub App transport for organization %q: %w", org, err)
			}
			if g.ghBaseURL != "" {
				appsTransport.BaseURL = g.ghBaseURL
			}
			tr := ghinstallation.NewFromAppsTransport(appsTransport, app.InstallationID)
			g.clientsByOrg[org] = &http.Client{Transport: tr}
			log.Infof("GitHub App configured for organization %q (app_id=%d, installation_id=%d, kms_key=%q)", org, app.AppID, app.InstallationID, app.PrivateKeyKMSKeyName)
		}
		return nil
	}

	wuRef, err := notifiers.GetSecretRef(cfg.Spec.Notification.Delivery, githubTokenSecretName)
	if err != nil {
		return fmt.Errorf("failed to get Secret ref from delivery config (%v) field %q: %w", cfg.Spec.Notification.Delivery, githubTokenSecretName, err)
	}
	wuResource, err := notifiers.FindSecretResourceName(cfg.Spec.Secrets, wuRef)
	if err != nil {
		return fmt.Errorf("failed to find Secret for ref %q: %w", wuRef, err)
	}
	wu, err := sg.GetSecret(ctx, wuResource)
	if err != nil {
		return fmt.Errorf("failed to get token secret: %w", err)
	}
	g.githubToken = wu
	g.defaultClient = &http.Client{Transport: &tokenTransport{token: wu}}
	log.Infof("GitHub token configured from delivery.%s (GITHUB_APPS not set)", githubTokenSecretName)

	return nil
}

func (g *githubissuesNotifier) clientForRepo(repo string) (*http.Client, error) {
	if g.clientsByOrg != nil {
		org, err := parseGithubOrg(repo)
		if err != nil {
			return nil, err
		}
		client, ok := g.clientsByOrg[org]
		if !ok {
			return nil, fmt.Errorf("no GitHub App or token configured for organization %q", org)
		}
		return client, nil
	}
	if g.defaultClient != nil {
		return g.defaultClient, nil
	}
	return &http.Client{Transport: &tokenTransport{token: g.githubToken}}, nil
}

func (g *githubissuesNotifier) SendNotification(ctx context.Context, build *cbpb.Build) error {
	if !g.filter.Apply(ctx, build) {
		log.V(2).Infof("not sending response for event (build id = %s, status = %v)", build.Id, build.Status)
		return nil
	}

	repo := GetGithubRepo(build)
	if repo == "" {
		log.Warningf("could not determine GitHub repository from build, skipping notification")
		return nil
	}

	client, err := g.clientForRepo(repo)
	if err != nil {
		log.Errorf("%v (build id = %s, repo = %q), skipping notification", err, build.Id, repo)
		return nil
	}

	webhookURL := fmt.Sprintf("%s/%s/issues", g.endpoint(), repo)

	log.Infof("sending GitHub Issue webhook for Build %q (status: %q) to url %q", build.Id, build.Status, webhookURL)

	bindings, err := g.br.Resolve(ctx, nil, build)
	if err != nil {
		log.Errorf("failed to resolve bindings :%v", err)
	}

	GetAndSetCommitterInfo(ctx, build, g, g.endpoint())

	g.tmplView = &notifiers.TemplateView{
		Build:  &notifiers.BuildView{Build: build},
		Params: bindings,
	}
	logURL, err := notifiers.AddUTMParams(build.LogUrl, notifiers.HTTPMedium)
	if err != nil {
		return fmt.Errorf("failed to add UTM params: %w", err)
	}
	build.LogUrl = logURL

	payload := new(bytes.Buffer)
	var buf bytes.Buffer
	if err := g.tmpl.Execute(&buf, g.tmplView); err != nil {
		return err
	}
	err = json.NewEncoder(payload).Encode(buf)
	if err != nil {
		return fmt.Errorf("failed to encode payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, strings.NewReader(buf.String()))
	if err != nil {
		return fmt.Errorf("failed to create a new HTTP request: %w", err)
	}

	setHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to make HTTP request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		log.Warningf("got a non-OK response status %q (%d) from %q", resp.Status, resp.StatusCode, webhookURL)
	}

	log.V(2).Infoln("send create issue HTTP request successfully")

	// If the issue is created, close it by default, unless disabled
	if val, ok := notifiers.GetEnv(fmt.Sprintf("DISABLE_AUTO_CLOSE__%s", repo)); (!ok || val != "true") && resp.StatusCode == http.StatusCreated {
		var data map[string]interface{}
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
			log.Warningf("failed to decode JSON response: %v", err)
		}
		if state, ok := data["state"].(string); ok && state == "open" {
			issueURL, ok := data["url"].(string)
			if !ok || issueURL == "" {
				log.Warningf("missing issue URL in GitHub response, skipping auto-close")
				return nil
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPatch, issueURL, strings.NewReader(`{"state": "closed"}`))
			if err != nil {
				return fmt.Errorf("failed to create auto-close HTTP request: %w", err)
			}
			setHeaders(req)
			resp, err := client.Do(req)
			if err != nil {
				return fmt.Errorf("failed to make HTTP request: %w", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				log.Warningf("got a non-OK response status %q (%d) from %q", resp.Status, resp.StatusCode, issueURL)
			}

			log.V(2).Infoln("send close issue HTTP request successfully")
		}
	}
	return nil
}

func setHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "GCB-Notifier/0.1 (http)")
}

func GetAndSetCommitterInfo(ctx context.Context, build *cbpb.Build, g *githubissuesNotifier, githubApiEndpoint string) {
	err2, committer := getCommitter(ctx, build, g, githubApiEndpoint)
	if err2 != nil {
		log.Warningf("failed to get committer from commit ref :%v", err2)
	}
	build.Substitutions["GH_COMMITTER_LOGIN"] = committer
}

func getCommitter(ctx context.Context, build *cbpb.Build, g *githubissuesNotifier, githubApiEndpoint string) (error, string) {
	// Lookup committer and set it to .Build.Substitutions.GH_COMMITTER_LOGIN
	refName := build.Substitutions["REVISION_ID"]
	if refName == "" {
		return fmt.Errorf("no ref name found in substitutions"), ""
	}
	repo := GetGithubRepo(build)
	client, err := g.clientForRepo(repo)
	if err != nil {
		return err, ""
	}
	webhookURL := ""
	// if tag, use /releases/tags/{tag} instead of /commits/{refName}
	if build.Substitutions["TAG_NAME"] != "" {
		webhookURL = fmt.Sprintf("%s/%s/releases/tags/%s", githubApiEndpoint, repo, refName)
	} else {
		webhookURL = fmt.Sprintf("%s/%s/commits/%s", githubApiEndpoint, repo, refName)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, webhookURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create a new HTTP request: %w", err), ""
	}
	setHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to make HTTP request: %w", err), ""
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("got a non-OK response status %q (%d) from %q", resp.Status, resp.StatusCode, webhookURL), ""
	}
	var data map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return fmt.Errorf("failed to decode JSON response: %w", err), ""
	}
	// Use author field from GitHub to avoid case where committer is "web-flow" which is assigned whenever someone edits on github.com
	if data != nil {
		if data["author"] != nil && data["author"].(map[string]interface{})["type"].(string) == "User" {
			return nil, data["author"].(map[string]interface{})["login"].(string)
		} else if data["commit"] != nil {
			if data["commit"].(map[string]interface{})["committer"] != nil {
				return nil, data["commit"].(map[string]interface{})["committer"].(map[string]interface{})["name"].(string)
			} else if data["commit"].(map[string]interface{})["author"] != nil {
				return nil, data["commit"].(map[string]interface{})["author"].(map[string]interface{})["name"].(string)
			}
		}
	}
	return nil, ""
}

func GetGithubRepo(build *cbpb.Build) string {
	if build.Substitutions != nil && build.Substitutions["REPO_FULL_NAME"] != "" {
		// return repo full name if it's available
		// e.g. "GoogleCloudPlatform/cloud-build-notifiers"
		return build.Substitutions["REPO_FULL_NAME"]
	}
	return ""
}
