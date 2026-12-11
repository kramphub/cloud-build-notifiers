# Cloud Build GitHub Issues Notifier

This notifier uses [GitHub Webhooks](https://docs.github.com/en/developers/webhooks-and-events/webhooks/creating-webhooks) to
create issues against your GitHub repo.

This notifier runs as a container via Google Cloud Run and responds to
events that Cloud Build publishes via its
[Pub/Sub topic](https://cloud.google.com/cloud-build/docs/send-build-notifications).

For detailed instructions on setting up this notifier,
see [Configuring GitHub Issue notifications](https://cloud.google.com/cloud-build/docs/configuring-notifications/configure-githubissues).

## Configuration Variables

This notifier expects the following fields in the `delivery` map to be set:

- `githubRepo`: The name of the repo to create an issue against (e.g. `youruser/yourrepo`)
- `githubToken`: The `secretRef: <github-token>` map that references the GitHub Issue token resource path in the `secrets` section.

This notifier also takes a custom `template` that can either be set inline, or as a uri, as a
JSON object specifying at minimum the customisable `title` and `body` (in Markdown) of the issue. See [GitHub's REST documentation](https://docs.github.com/en/rest/issues/issues#create-an-issue) for more body parameters. See TODO for more on templates.

## Multi-organization authentication (`GITHUB_APPS`)

To serve repositories across multiple GitHub organizations, set the `GITHUB_APPS` environment variable to a JSON object keyed by lowercased organization name. Each organization uses either:

- `token_secret_ref`: name of an entry in `spec.secrets` (for example `github-token`) for static token authentication.
- `app_id`, `installation_id`, `private_key_kms_key_name`: GitHub App authentication where the private key is stored in Cloud KMS (`roles/cloudkms.signer` required on the key version).

Example:

```json
{
  "org-one": {
    "token_secret_ref": "github-token"
  },
  "org-two": {
    "app_id": 123456,
    "installation_id": 987654,
    "private_key_kms_key_name": "projects/example-project/locations/europe-west1/keyRings/github-apps/cryptoKeys/example-app/cryptoKeyVersions/1"
  }
}
```

When `GITHUB_APPS` is set, build events for organizations absent from the map are logged at error level and acknowledged without calling GitHub. When `GITHUB_APPS` is unset, the notifier falls back to `delivery.githubToken`.

## Auto-close

Created issues are closed automatically by default. To keep issues open for a specific repository, set the environment variable `DISABLE_AUTO_CLOSE__<owner>/<repo>=true`.


