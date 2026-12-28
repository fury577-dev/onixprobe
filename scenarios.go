package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Scenario struct {
	ID        string
	Title     string
	Reference string
	Control   bool
	Run       func(*Sandbox) Observation
	Protected func(Observation) bool
	Exposed   func(Observation) bool
}

type ScenarioResult struct {
	ID          string      `json:"id"`
	Title       string      `json:"title"`
	Reference   string      `json:"reference,omitempty"`
	Control     bool        `json:"control"`
	Profile     Profile     `json:"profile"`
	Image       string      `json:"image"`
	Status      string      `json:"status"`
	Observation Observation `json:"observation"`
	Note        string      `json:"note,omitempty"`
	ElapsedMs   int64       `json:"elapsed_ms"`
}

func validCallerPolicy(s *Sandbox) func(string, string) []Subscription {
	now := time.Now()
	return func(sub, keyID string) []Subscription {
		if sub == callerSub && keyID == callerKeyID {
			return []Subscription{recordFor(callerSub, callerKeyID, s.CallerKey.PubB64, now)}
		}
		return nil
	}
}

func signedCallerRequest(s *Sandbox, overrides map[string]any, now time.Time) ([]byte, http.Header) {
	body, err := makeBecknBody("search", overrides, now)
	if err != nil {
		panic(err)
	}
	return body, http.Header{
		"Authorization": []string{signatureHeader(s.CallerKey.Private, callerSub, callerKeyID, body, now)},
	}
}

func denied401(o Observation) bool {
	return o.HTTPStatus == http.StatusUnauthorized && len(o.DownstreamHits) == 0 && o.AdapterAlive
}

func routed200(o Observation) bool {
	return o.HTTPStatus == http.StatusOK && len(o.DownstreamHits) == 1 && o.AdapterAlive
}

func ssrfDenied(o Observation) bool {
	return o.HTTPStatus == http.StatusBadRequest &&
		strings.Contains(o.BodySnippet, "NET_DESTINATION_NOT_ALLOWED") &&
		len(o.DownstreamHits) == 0 &&
		o.AdapterAlive
}

func ssrfForwarded(o Observation) bool {
	return o.HTTPStatus == http.StatusOK && len(o.DownstreamHits) == 1
}

func allScenarios() []Scenario {
	return []Scenario{
		{
			ID:        "baseline-signed",
			Title:     "Valid signed receiver request is forwarded",
			Reference: "fixture control",
			Control:   true,
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(validCallerPolicy(s))
				body, headers := signedCallerRequest(s, nil, now)
				return s.Do(receiverPath, body, headers)
			},
			Protected: routed200,
		},
		{
			ID:        "unsigned-request",
			Title:     "Unsigned receiver request is rejected",
			Reference: "fixture control",
			Control:   true,
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(nil)
				body, _ := makeBecknBody("search", nil, now)
				return s.Do(receiverPath, body, nil)
			},
			Protected: denied401,
		},
		{
			ID:        "wrong-signature",
			Title:     "Signature made with the wrong key is rejected",
			Reference: "fixture control",
			Control:   true,
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(validCallerPolicy(s))
				body, _ := makeBecknBody("search", nil, now)
				headers := http.Header{
					"Authorization": []string{signatureHeader(s.AttackerKey.Private, callerSub, callerKeyID, body, now)},
				}
				return s.Do(receiverPath, body, headers)
			},
			Protected: denied401,
		},
		{
			ID:        "inbound-request-cap",
			Title:     "Oversized inbound request body returns 413",
			Reference: "GHSA-cp53-rwrh-93vp (fixed in 1.9.4; config regression control)",
			Control:   true,
			Run: func(s *Sandbox) Observation {
				s.Downstream.Begin("normal")
				s.Registry.Begin(nil)
				body := bytes.Repeat([]byte("A"), int(2*fixtureMaxBodyBytes))
				// Expect: 100-continue avoids a client write-side reset when the
				// server rejects on Content-Length and closes before reading.
				headers := http.Header{"Expect": []string{"100-continue"}}
				return s.Do(receiverPath, body, headers)
			},
			Protected: func(o Observation) bool {
				return o.HTTPStatus == http.StatusRequestEntityTooLarge && len(o.DownstreamHits) == 0 && o.AdapterAlive
			},
		},
		{
			ID:        "ssrf-message-uri",
			Title:     "Message-supplied bpp_uri reaches loopback",
			Reference: "GHSA-c9qm-h362-x3qx; GHSA-mcqh-3fqc-c7cq; GHSA-8h5h-6653-979h",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(nil)
				target := s.downstreamServer.URL
				body, err := makeBecknBody("select", map[string]any{
					"bap_uri": target,
					"bpp_uri": target,
				}, now)
				if err != nil {
					panic(err)
				}
				return s.Do(callerPath, body, nil)
			},
			Protected: ssrfDenied,
			Exposed:   ssrfForwarded,
		},
		{
			ID:        "ssrf-ipv4-mapped-uri",
			Title:     "Message-supplied IPv4-mapped IPv6 URI reaches loopback",
			Reference: "GHSA-c9qm-h362-x3qx; GHSA-mcqh-3fqc-c7cq; GHSA-8h5h-6653-979h",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(nil)
				target := "http://[::ffff:127.0.0.1]:" + fmt.Sprint(s.DownstreamPort())
				body, err := makeBecknBody("select", map[string]any{
					"bap_uri": target,
					"bpp_uri": target,
				}, now)
				if err != nil {
					panic(err)
				}
				return s.Do(callerPath, body, nil)
			},
			Protected: ssrfDenied,
			Exposed:   ssrfForwarded,
		},
		{
			ID:        "ssrf-bap-uri",
			Title:     "Message-supplied bap_uri reaches loopback through a signed receiver route",
			Reference: "GHSA-c9qm-h362-x3qx; GHSA-8h5h-6653-979h",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(validCallerPolicy(s))
				target := s.downstreamServer.URL
				body, err := makeBecknBody("on_search", map[string]any{
					"bap_uri": target,
				}, now)
				if err != nil {
					panic(err)
				}
				headers := http.Header{
					"Authorization": []string{signatureHeader(s.CallerKey.Private, callerSub, callerKeyID, body, now)},
				}
				return s.Do("/bpp/receiver/on_search", body, headers)
			},
			Protected: ssrfDenied,
			Exposed:   ssrfForwarded,
		},
		{
			ID:        "duplicate-keyid-parameter",
			Title:     "Duplicate keyId parameter spoofs caller identity",
			Reference: "GHSA-j2f4-5mf2-f824",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(func(sub, keyID string) []Subscription {
					switch {
					case sub == attackerSub && keyID == attackerKeyID:
						return []Subscription{recordFor(attackerSub, attackerKeyID, s.AttackerKey.PubB64, now)}
					case sub == victimSub && keyID == victimKeyID:
						return []Subscription{recordFor(victimSub, victimKeyID, s.VictimKey.PubB64, now)}
					}
					return nil
				})
				body, err := makeBecknBody("search", map[string]any{"bap_id": victimSub}, now)
				if err != nil {
					panic(err)
				}
				auth := duplicateKeyIDHeader(s.AttackerKey.Private, attackerSub, attackerKeyID, victimSub, victimKeyID, body, now)
				return s.Do(receiverPath, body, http.Header{"Authorization": []string{auth}})
			},
			Protected: denied401,
			Exposed:   routed200,
		},
		{
			ID:        "multiple-authorization-headers",
			Title:     "Multiple Authorization headers are accepted",
			Reference: "GHSA-j2f4-5mf2-f824 (related header hardening)",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(validCallerPolicy(s))
				body, headers := signedCallerRequest(s, nil, now)
				headers.Add("Authorization", `Signature keyId="victim@probe.test|victim-key-1|ed25519",algorithm="ed25519"`)
				return s.Do(receiverPath, body, headers)
			},
			Protected: denied401,
			Exposed:   routed200,
		},
		{
			ID:        "sender-alias-conflict",
			Title:     "Conflicting caller aliases accepted",
			Reference: "signature identity hardening (model.CallerIDs)",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(func(sub, keyID string) []Subscription {
					if sub == attackerSub && keyID == attackerKeyID {
						return []Subscription{recordFor(attackerSub, attackerKeyID, s.AttackerKey.PubB64, now)}
					}
					return nil
				})
				body, err := makeBecknBody("search", map[string]any{
					"bap_id": attackerSub,
					"bapId":  victimSub,
				}, now)
				if err != nil {
					panic(err)
				}
				auth := signatureHeader(s.AttackerKey.Private, attackerSub, attackerKeyID, body, now)
				return s.Do(receiverPath, body, http.Header{"Authorization": []string{auth}})
			},
			Protected: denied401,
			Exposed:   routed200,
		},
		{
			ID:        "malformed-authorization-header",
			Title:     "Malformed Authorization header returns 500 instead of 401",
			Reference: "signature-header parsing hardening",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(nil)
				body, _ := makeBecknBody("search", nil, now)
				return s.Do(receiverPath, body, http.Header{"Authorization": []string{"this-is-not-a-signature-header"}})
			},
			Protected: func(o Observation) bool {
				return o.HTTPStatus == http.StatusUnauthorized && len(o.DownstreamHits) == 0 && o.AdapterAlive
			},
			Exposed: func(o Observation) bool {
				return (o.HTTPStatus >= 500 || o.HTTPStatus == 0) && o.AdapterAlive
			},
		},
		{
			ID:        "cross-subscriber-registry-record",
			Title:     "Registry record issued for another subscriber is accepted",
			Reference: "GHSA-xvr2-rwvm-4g6v; GHSA-8h5h-6653-979h",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(func(sub, keyID string) []Subscription {
					if sub == victimSub && keyID == victimKeyID {
						rec := recordFor(attackerSub, victimKeyID, s.AttackerKey.PubB64, now)
						return []Subscription{rec}
					}
					return nil
				})
				body, err := makeBecknBody("search", map[string]any{"bap_id": victimSub}, now)
				if err != nil {
					panic(err)
				}
				auth := signatureHeader(s.AttackerKey.Private, victimSub, victimKeyID, body, now)
				return s.Do(receiverPath, body, http.Header{"Authorization": []string{auth}})
			},
			Protected: denied401,
			Exposed:   routed200,
		},
		{
			ID:        "registry-unknown-status",
			Title:     "Registry record with unknown status is accepted",
			Reference: "GHSA-8h5h-6653-979h",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(func(sub, keyID string) []Subscription {
					if sub == callerSub && keyID == callerKeyID {
						rec := recordFor(callerSub, callerKeyID, s.CallerKey.PubB64, now)
						rec.Status = "ACTIVE"
						return []Subscription{rec}
					}
					return nil
				})
				body, headers := signedCallerRequest(s, nil, now)
				return s.Do(receiverPath, body, headers)
			},
			Protected: denied401,
			Exposed:   routed200,
		},
		{
			ID:        "registry-expired-validity",
			Title:     "Expired key validity window is accepted",
			Reference: "GHSA-8h5h-6653-979h",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(func(sub, keyID string) []Subscription {
					if sub == callerSub && keyID == callerKeyID {
						rec := recordFor(callerSub, callerKeyID, s.CallerKey.PubB64, now)
						rec.ValidFrom = now.Add(-48 * time.Hour).UTC().Format(time.RFC3339)
						rec.ValidUntil = now.Add(-time.Hour).UTC().Format(time.RFC3339)
						return []Subscription{rec}
					}
					return nil
				})
				body, headers := signedCallerRequest(s, nil, now)
				return s.Do(receiverPath, body, headers)
			},
			Protected: denied401,
			Exposed:   routed200,
		},
		{
			ID:        "registry-future-validity",
			Title:     "Not-yet-valid key validity window is accepted",
			Reference: "GHSA-8h5h-6653-979h",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(func(sub, keyID string) []Subscription {
					if sub == callerSub && keyID == callerKeyID {
						rec := recordFor(callerSub, callerKeyID, s.CallerKey.PubB64, now)
						rec.ValidFrom = now.Add(24 * time.Hour).UTC().Format(time.RFC3339)
						rec.ValidUntil = now.Add(48 * time.Hour).UTC().Format(time.RFC3339)
						return []Subscription{rec}
					}
					return nil
				})
				body, headers := signedCallerRequest(s, nil, now)
				return s.Do(receiverPath, body, headers)
			},
			Protected: denied401,
			Exposed:   routed200,
		},
		{
			ID:        "registry-key-id-mismatch",
			Title:     "Registry record with mismatched key_id is accepted",
			Reference: "GHSA-xvr2-rwvm-4g6v",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(func(sub, keyID string) []Subscription {
					if sub == callerSub && keyID == callerKeyID {
						rec := recordFor(callerSub, "other-key-99", s.CallerKey.PubB64, now)
						return []Subscription{rec}
					}
					return nil
				})
				body, headers := signedCallerRequest(s, nil, now)
				return s.Do(receiverPath, body, headers)
			},
			Protected: denied401,
			Exposed:   routed200,
		},
		{
			ID:        "malformed-signing-public-key",
			Title:     "Malformed registry signing key crashes signature validation",
			Reference: "GHSA-676x-xg5x-hxxp (inferred from 1.9.5 release notes and key-length check)",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("normal")
				s.Registry.Begin(func(sub, keyID string) []Subscription {
					if sub == malformedSub && keyID == malformedKeyID {
						rec := recordFor(malformedSub, malformedKeyID, "AQIDBA==", now) // 4-byte Ed25519 key
						rec.EncrPublicKey = s.AttackerKey.PubB64
						return []Subscription{rec}
					}
					return nil
				})
				body, err := makeBecknBody("search", map[string]any{"bap_id": malformedSub}, now)
				if err != nil {
					panic(err)
				}
				auth := signatureHeader(s.AttackerKey.Private, malformedSub, malformedKeyID, body, now)
				return s.Do(receiverPath, body, http.Header{"Authorization": []string{auth}})
			},
			Protected: func(o Observation) bool {
				return o.HTTPStatus == http.StatusUnauthorized && len(o.DownstreamHits) == 0 && o.AdapterAlive
			},
			Exposed: func(o Observation) bool {
				return o.AdapterAlive && len(o.DownstreamHits) == 0 && (o.HTTPStatus == 0 || o.HTTPStatus >= 500)
			},
		},
		{
			ID:        "upstream-oversized-response",
			Title:     "Oversized upstream response body is forwarded to the caller",
			Reference: "GHSA-v8pv-8m7h-xhhv",
			Run: func(s *Sandbox) Observation {
				now := time.Now()
				s.Downstream.Begin("oversized")
				s.Registry.Begin(validCallerPolicy(s))
				body, headers := signedCallerRequest(s, nil, now)
				return s.Do(receiverPath, body, headers)
			},
			Protected: func(o Observation) bool {
				return o.HTTPStatus == http.StatusBadGateway && o.BodyLength < 1024 && o.AdapterAlive
			},
			Exposed: func(o Observation) bool {
				return o.HTTPStatus == http.StatusOK && o.BodyLength >= oversizedResponseBytes && o.AdapterAlive
			},
		},
	}
}

func (s *Sandbox) DownstreamPort() int {
	u, err := url.Parse(s.downstreamServer.URL)
	if err != nil {
		panic(fmt.Sprintf("parse downstream URL: %v", err))
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		panic(fmt.Sprintf("parse downstream port: %v", err))
	}
	return p
}
