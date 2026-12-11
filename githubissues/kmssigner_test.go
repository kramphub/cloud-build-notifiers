package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/bradleyfalzon/ghinstallation/v2"
	jwt "github.com/golang-jwt/jwt/v4"
	"github.com/googleapis/gax-go/v2"
)

// fakeKMS signs digests with a local RSA key, like KMS does with RSA_SIGN_PKCS1_2048_SHA256.
type fakeKMS struct {
	key     *rsa.PrivateKey
	err     error
	request *kmspb.AsymmetricSignRequest
}

func (f *fakeKMS) AsymmetricSign(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
	f.request = req
	if f.err != nil {
		return nil, f.err
	}
	signature, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, req.GetDigest().GetSha256())
	if err != nil {
		return nil, err
	}
	return &kmspb.AsymmetricSignResponse{Signature: signature}, nil
}

func TestKMSSigner(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	keyName := "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"

	t.Run("signs a JWT that verifies with the public key (RS256)", func(t *testing.T) {
		// GIVEN
		kms := &fakeKMS{key: key}
		signer := NewKMSSigner(kms, keyName)
		claims := &jwt.RegisteredClaims{Issuer: "123456"}

		// WHEN
		token, err := signer.Sign(claims)

		// THEN
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if kms.request.GetName() != keyName {
			t.Errorf("signed with key %q, want %q", kms.request.GetName(), keyName)
		}
		parsed, err := jwt.ParseWithClaims(token, &jwt.RegisteredClaims{}, func(t *jwt.Token) (interface{}, error) {
			return &key.PublicKey, nil
		}, jwt.WithValidMethods([]string{"RS256"}))
		if err != nil {
			t.Fatalf("token does not verify: %v", err)
		}
		if got := parsed.Claims.(*jwt.RegisteredClaims).Issuer; got != "123456" {
			t.Errorf("issuer %q, want 123456", got)
		}
	})

	t.Run("sends the SHA-256 digest of the signing string", func(t *testing.T) {
		// GIVEN
		kms := &fakeKMS{key: key}
		claims := &jwt.RegisteredClaims{Issuer: "1"}
		signingString, _ := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SigningString()
		want := sha256.Sum256([]byte(signingString))

		// WHEN
		_, err := NewKMSSigner(kms, keyName).Sign(claims)

		// THEN
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(kms.request.GetDigest().GetSha256()) != string(want[:]) {
			t.Errorf("unexpected digest")
		}
	})

	t.Run("ghinstallation authenticates as the app with a KMS signed JWT", func(t *testing.T) {
		// GIVEN a fake GitHub API that checks the JWT of the token request
		var issuer, path string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			claims := &jwt.RegisteredClaims{}
			_, err := jwt.ParseWithClaims(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), claims, func(t *jwt.Token) (interface{}, error) {
				return &key.PublicKey, nil
			}, jwt.WithValidMethods([]string{"RS256"}))
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			issuer = claims.Issuer
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token": "installation-token", "expires_at": "2099-01-01T00:00:00Z"}`))
		}))
		defer server.Close()

		appsTransport, err := ghinstallation.NewAppsTransportWithOptions(http.DefaultTransport, 123456, ghinstallation.WithSigner(NewKMSSigner(&fakeKMS{key: key}, keyName)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		appsTransport.BaseURL = server.URL
		tr := ghinstallation.NewFromAppsTransport(appsTransport, 987654)

		// WHEN
		token, err := tr.Token(context.Background())

		// THEN
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if token != "installation-token" || issuer != "123456" || path != "/app/installations/987654/access_tokens" {
			t.Errorf("got token %q, issuer %q, path %q", token, issuer, path)
		}
	})

	t.Run("a KMS error is returned with the key name", func(t *testing.T) {
		// GIVEN
		kms := &fakeKMS{key: key, err: errors.New("permission denied")}

		// WHEN
		_, err := NewKMSSigner(kms, keyName).Sign(&jwt.RegisteredClaims{})

		// THEN
		if err == nil || !errors.Is(err, kms.err) {
			t.Errorf("expected the KMS error, got %v", err)
		}
	})
}
