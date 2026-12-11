package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	jwt "github.com/golang-jwt/jwt/v4"
	"github.com/googleapis/gax-go/v2"
)

// The key material never leaves KMS, so signing a request can't be done locally.
const kmsSignTimeout = 10 * time.Second

type kmsAsymmetricSigner interface {
	AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error)
}

// KMSSigner signs the JWT of a GitHub App with its private key in Cloud KMS (RS256), so the key itself can't be read.
// It implements ghinstallation.Signer: https://pkg.go.dev/github.com/bradleyfalzon/ghinstallation/v2#Signer
type KMSSigner struct {
	client  kmsAsymmetricSigner
	keyName string
}

func NewKMSSigner(client kmsAsymmetricSigner, keyName string) *KMSSigner {
	return &KMSSigner{client: client, keyName: keyName}
}

func (s *KMSSigner) Sign(claims jwt.Claims) (string, error) {
	signingString, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SigningString()
	if err != nil {
		return "", fmt.Errorf("failed to build JWT: %w", err)
	}

	digest := sha256.Sum256([]byte(signingString))

	ctx, cancel := context.WithTimeout(context.Background(), kmsSignTimeout)
	defer cancel()

	resp, err := s.client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name:   s.keyName,
		Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest[:]}},
	})
	if err != nil {
		return "", fmt.Errorf("failed to sign JWT with KMS key %s: %w", s.keyName, err)
	}
	if len(resp.GetSignature()) == 0 {
		return "", errors.New("failed to sign JWT with KMS key " + s.keyName + ": empty signature")
	}

	return signingString + "." + jwt.EncodeSegment(resp.GetSignature()), nil
}
