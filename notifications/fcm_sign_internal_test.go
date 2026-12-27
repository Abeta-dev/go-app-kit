// SPDX-License-Identifier: MIT

package notifications

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestSignRS256JWT_PropagatesSignError(t *testing.T) {
	// An RSA key whose modulus is far too small for a SHA-256 PKCS#1 v1.5 signature.
	bad := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: big.NewInt(3233), E: 17},
		D:         big.NewInt(2753),
		Primes:    []*big.Int{big.NewInt(61), big.NewInt(53)},
	}
	if _, err := signRS256JWT("svc@example.iam", "scope", "https://oauth2.example/token", bad, time.Unix(0, 0)); err == nil {
		t.Fatal("expected signing error for an unusable key")
	}

	cfg := ServiceAccountTokenConfig{ClientEmail: "svc@example.iam", Scope: "s", TokenURL: "https://oauth2.example/token"}
	if _, _, err := exchangeOAuthToken(context.Background(), cfg, bad, time.Unix(0, 0)); err == nil || !strings.Contains(err.Error(), "sign service-account assertion") {
		t.Fatalf("exchangeOAuthToken must not send an unsigned assertion, err = %v", err)
	}
}

func TestExchangeOAuthToken_BadRequest(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServiceAccountTokenConfig{ClientEmail: "svc@example.iam", Scope: "s", TokenURL: "http://[::1]:bad"}
	//nolint:staticcheck // SA1012: nil context exercises the request-build error path
	if _, _, err := exchangeOAuthToken(nil, cfg, key, time.Unix(0, 0)); err == nil || !strings.Contains(err.Error(), "build oauth token request") {
		t.Fatalf("err = %v", err)
	}
}
