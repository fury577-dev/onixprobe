package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"golang.org/x/crypto/blake2b"
)

type keyPair struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	PubB64  string
}

func newKeyPair() (keyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return keyPair{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return keyPair{
		Private: priv,
		Public:  pub,
		PubB64:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

type sigParts struct {
	KeyID     string
	Algorithm string
	Created   int64
	Expires   int64
	Headers   string
	Signature string
}

func makeSigParts(priv ed25519.PrivateKey, subscriberID, keyID string, body []byte, now time.Time) sigParts {
	created := now.Add(-5 * time.Second).Unix()
	expires := now.Add(5 * time.Minute).Unix()
	sum := blake2b.Sum512(body)
	digest := base64.StdEncoding.EncodeToString(sum[:])
	signingString := fmt.Sprintf("(created): %d\n(expires): %d\ndigest: BLAKE-512=%s", created, expires, digest)
	sig := ed25519.Sign(priv, []byte(signingString))
	return sigParts{
		KeyID:     fmt.Sprintf("%s|%s|ed25519", subscriberID, keyID),
		Algorithm: "ed25519",
		Created:   created,
		Expires:   expires,
		Headers:   "(created) (expires) digest",
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
}

func (p sigParts) header() string {
	return fmt.Sprintf(`Signature keyId="%s",algorithm="%s",created="%d",expires="%d",headers="%s",signature="%s"`,
		p.KeyID, p.Algorithm, p.Created, p.Expires, p.Headers, p.Signature)
}

func signatureHeader(priv ed25519.PrivateKey, subscriberID, keyID string, body []byte, now time.Time) string {
	return makeSigParts(priv, subscriberID, keyID, body, now).header()
}

// duplicateKeyIDHeader builds a single Authorization header containing two
// keyId parameters.  The first keyId is used for the registry lookup by old
// parsers; the last keyId is used for signer-identity checks by old parsers.
func duplicateKeyIDHeader(priv ed25519.PrivateKey, lookupSub, lookupKey, identitySub, identityKey string, body []byte, now time.Time) string {
	p := makeSigParts(priv, lookupSub, lookupKey, body, now)
	return fmt.Sprintf(`Signature keyId="%s",algorithm="%s",created="%d",expires="%d",keyId="%s|%s|ed25519",headers="%s",signature="%s"`,
		p.KeyID, p.Algorithm, p.Created, p.Expires, identitySub, identityKey, p.Headers, p.Signature)
}

func makeBecknBody(action string, overrides map[string]any, now time.Time) ([]byte, error) {
	ctxMap := map[string]any{
		"domain":         "ONDC:RET10",
		"action":         action,
		"version":        "2.0.0",
		"bap_id":         callerSub,
		"bap_uri":        "http://127.0.0.1:9",
		"bpp_id":         bppSub,
		"bpp_uri":        "http://127.0.0.1:9",
		"transaction_id": "txn-onixprobe-001",
		"message_id":     "msg-onixprobe-001",
		"timestamp":      now.UTC().Format(time.RFC3339),
	}
	for k, v := range overrides {
		ctxMap[k] = v
	}
	payload := map[string]any{
		"context": ctxMap,
		"message": map[string]any{
			"intent": map[string]any{},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal beckn body: %w", err)
	}
	return body, nil
}
