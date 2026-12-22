package observatory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func writeEnvelope(t *testing.T, w http.ResponseWriter, kind string, data any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	payload, err := json.Marshal(map[string]any{
		"schema_version": "1.0",
		"kind":           kind,
		"tool":           "stellar-contract-platform",
		"version":        "0.1.0",
		"data":           data,
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	_, _ = w.Write(payload)
}

func newTestClient(t *testing.T, server *httptest.Server, apiKey string) *Client {
	t.Helper()
	client, err := NewClient(Options{
		BaseURL: server.URL,
		APIKey:  apiKey,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestHealthSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/health" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Fatalf("Accept = %q", got)
		}
		if got := r.Header.Get("X-API-Key"); got != "sco_id_secret" {
			t.Fatalf("X-API-Key = %q", got)
		}
		writeEnvelope(t, w, "health", map[string]any{"status": "ok"})
	}))
	defer server.Close()

	client := newTestClient(t, server, "sco_id_secret")
	health, err := client.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if health.Status != "ok" {
		t.Fatalf("status = %q", health.Status)
	}
}

func TestCoreEndpointsDecodeTypedResponses(t *testing.T) {
	wasm := []byte{0x00, 0x61, 0x73, 0x6d}
	encoded := base64.StdEncoding.EncodeToString(wasm)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("missing content type on %s", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		switch r.URL.Path {
		case "/api/v1/contracts/inspect":
			if body["wasm_base64"] != encoded || body["security"] != true {
				t.Fatalf("unexpected inspect body: %v", body)
			}
			writeEnvelope(t, w, "inspect", map[string]any{
				"wasm": map[string]any{
					"artifact_sha256": "abc",
					"memories": []map[string]any{{
						"initial_pages": 1,
						"maximum_pages": 2,
						"shared":        false,
						"memory64":      false,
					}},
				},
				"interface": nil,
				"audit": map[string]any{
					"status":   "WARN",
					"findings": []map[string]any{},
				},
			})
		case "/api/v1/contracts/diff":
			if body["old_wasm_base64"] != encoded || body["new_wasm_base64"] != encoded {
				t.Fatalf("unexpected diff body: %v", body)
			}
			writeEnvelope(t, w, "diff", map[string]any{
				"changes": []map[string]any{{
					"kind":     "function_added",
					"severity": "non_breaking",
					"path":     "function::f",
					"detail":   "function `f` was added",
					"old":      nil,
					"new":      "f() -> ()",
				}},
				"summary": map[string]any{
					"total": 1, "breaking": 0, "non_breaking": 1, "informational": 0,
					"by_kind": map[string]any{"function_added": 1},
				},
			})
		case "/api/v1/contracts/compatibility":
			if body["policy"] != "additive" {
				t.Fatalf("policy = %v", body["policy"])
			}
			writeEnvelope(t, w, "compat", map[string]any{
				"status": "compatible",
				"policy": map[string]any{"rules": map[string]any{
					"function_added":   "note",
					"function_removed": "breaking",
				}},
				"reasons": []map[string]any{},
				"diff": map[string]any{
					"changes": []map[string]any{},
					"summary": map[string]any{"total": 0},
				},
			})
		case "/api/v1/contracts/fingerprint":
			if body["wasm_base64"] != encoded {
				t.Fatalf("unexpected fingerprint body: %v", body)
			}
			writeEnvelope(t, w, "fingerprint", map[string]any{
				"artifact_sha256":  "deadbeef",
				"interface_sha256": nil,
			})
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	ctx := context.Background()

	inspect, err := client.Inspect(ctx, wasm, true)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if inspect.Wasm.ArtifactSHA256 != "abc" || len(inspect.Wasm.Memories) != 1 {
		t.Fatalf("unexpected inspect response: %+v", inspect)
	}
	if inspect.Wasm.Memories[0].MaximumPages == nil || *inspect.Wasm.Memories[0].MaximumPages != 2 {
		t.Fatalf("unexpected memory: %+v", inspect.Wasm.Memories[0])
	}
	if inspect.Audit == nil || inspect.Audit.Status != "WARN" {
		t.Fatalf("unexpected audit: %+v", inspect.Audit)
	}

	diff, err := client.Diff(ctx, wasm, wasm)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.Changes) != 1 || diff.Changes[0].Kind != "function_added" || diff.Summary.Total != 1 {
		t.Fatalf("unexpected diff: %+v", diff)
	}

	assessment, err := client.Compatibility(ctx, wasm, wasm, PolicyAdditive)
	if err != nil {
		t.Fatalf("Compatibility: %v", err)
	}
	if assessment.Status != "compatible" ||
		assessment.Policy.Rules.FunctionRemoved != ChangeActionBreaking {
		t.Fatalf("unexpected assessment: %+v", assessment)
	}

	fingerprint, err := client.Fingerprint(ctx, wasm)
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	if fingerprint.ArtifactSHA256 != "deadbeef" || fingerprint.InterfaceSHA256 != nil {
		t.Fatalf("unexpected fingerprint: %+v", fingerprint)
	}
}

func TestAPIErrorCarriesCodeStatusAndMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{
			"schema_version": "1.0",
			"kind": "error",
			"code": "forbidden",
			"message": "key lacks the required permission"
		}`))
	}))
	defer server.Close()

	client := newTestClient(t, server, "sco_id_secret")
	_, err := client.Health(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", apiErr.StatusCode)
	}
	if apiErr.Code != "forbidden" {
		t.Fatalf("code = %q", apiErr.Code)
	}
	if apiErr.Message != "key lacks the required permission" {
		t.Fatalf("message = %q", apiErr.Message)
	}
	if !IsAPIError(err) {
		t.Fatal("IsAPIError = false")
	}
}

func TestNonJSONErrorPreservesStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream failed"))
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	_, err := client.Health(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusBadGateway || apiErr.Code != "unknown" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
	if !strings.Contains(apiErr.Message, "upstream failed") {
		t.Fatalf("message = %q", apiErr.Message)
	}
}

func TestContextCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Health(ctx)
		errCh <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("request never reached server")
	}
	cancel()
	err := <-errCh
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestMalformedJSONReturnsDecodeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{not json"))
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	_, err := client.Health(context.Background())
	var decodeErr *DecodeError
	if !errors.As(err, &decodeErr) {
		t.Fatalf("expected *DecodeError, got %T: %v", err, err)
	}
	if !IsDecodeError(err) {
		t.Fatal("IsDecodeError = false")
	}
}

func TestUnexpectedEnvelopeKindReturnsDecodeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(t, w, "version", map[string]any{"status": "ok"})
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	_, err := client.Health(context.Background())
	var decodeErr *DecodeError
	if !errors.As(err, &decodeErr) {
		t.Fatalf("expected *DecodeError, got %T: %v", err, err)
	}
}

func TestOversizedResponseIsRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(t, w, "health", map[string]any{
			"status": strings.Repeat("ok", 128),
		})
	}))
	defer server.Close()

	client, err := NewClient(Options{
		BaseURL:          server.URL,
		MaxResponseBytes: 32,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.Health(context.Background())
	var tooLarge *ResponseTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected *ResponseTooLargeError, got %T: %v", err, err)
	}
	if tooLarge.Limit != 32 {
		t.Fatalf("limit = %d", tooLarge.Limit)
	}
	if !IsResponseTooLarge(err) {
		t.Fatal("IsResponseTooLarge = false")
	}
}

func TestInvalidOptionsAreRejected(t *testing.T) {
	cases := []Options{
		{},
		{BaseURL: "ftp://example.com"},
		{BaseURL: "http://example.com", Timeout: -time.Second},
		{BaseURL: "http://example.com", MaxResponseBytes: -1},
		{BaseURL: "http://example.com", MaxWasmBytes: -1},
	}
	for _, options := range cases {
		if _, err := NewClient(options); err == nil {
			t.Fatalf("expected error for options %+v", options)
		}
	}
}

func stringPtr(value string) *string { return &value }
func uint64Ptr(value uint64) *uint64 { return &value }
func intPtr(value int) *int          { return &value }
func uint32Ptr(value uint32) *uint32 { return &value }

func TestOperationalEndpointsDecodeModels(t *testing.T) {
	encodedWasm := base64.StdEncoding.EncodeToString([]byte{0x00, 0x61, 0x73, 0x6d})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		decodeBody := func() map[string]any {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("%s %s decode body: %v", r.Method, r.URL.Path, err)
			}
			return body
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/contracts/events":
			body := decodeBody()
			if body["type"] != "contract" || body["contract"] != "CABC" || body["limit"] != float64(5) {
				t.Fatalf("unexpected events body: %v", body)
			}
			if _, ok := body["event_type"]; ok {
				t.Fatalf("events body must use type key: %v", body)
			}
			writeEnvelope(t, w, "events", []map[string]any{{
				"contract_id":   "CABC",
				"ledger":        7,
				"tx_hash":       nil,
				"event_type":    "contract",
				"topics":        []string{"transfer"},
				"raw_topics":    []string{},
				"topic_symbols": []string{"transfer"},
				"data":          "null",
				"raw_data":      "",
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/jobs":
			body := decodeBody()
			if body["kind"] != "analysis" || body["idempotency_key"] != "k1" || body["max_attempts"] != float64(3) {
				t.Fatalf("unexpected create job body: %v", body)
			}
			writeEnvelope(t, w, "job", map[string]any{
				"id": "job-1", "kind": "analysis", "state": "queued",
				"attempts": 0, "max_attempts": 3, "idempotency_key": "k1",
				"created_at": 1, "started_at": nil, "finished_at": nil,
				"error": nil, "result": nil,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/jobs" && query.Has("id"):
			if query.Get("id") != "job-1" {
				t.Fatalf("unexpected job id query: %s", r.URL.RawQuery)
			}
			writeEnvelope(t, w, "job", map[string]any{
				"id": "job-1", "kind": "analysis", "state": "queued",
				"attempts": 0, "max_attempts": 3, "idempotency_key": "k1",
				"created_at": 1, "started_at": nil, "finished_at": nil,
				"error": nil, "result": nil,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/jobs":
			if query.Get("limit") != "2" || query.Get("cursor") != "abc" {
				t.Fatalf("unexpected jobs query: %s", r.URL.RawQuery)
			}
			writeEnvelope(t, w, "jobs", map[string]any{
				"items": []map[string]any{{
					"id": "job-1", "kind": "analysis", "state": "queued",
					"attempts": 0, "max_attempts": 3, "idempotency_key": nil,
					"created_at": 1, "started_at": nil, "finished_at": nil,
					"error": nil, "result": nil,
				}},
				"count": 1, "has_more": true, "next_cursor": "NQ",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/jobs/cancel":
			body := decodeBody()
			if body["id"] != "job-1" {
				t.Fatalf("unexpected cancel body: %v", body)
			}
			writeEnvelope(t, w, "job_cancelled", map[string]any{"id": "job-1", "cancelled": true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys":
			body := decodeBody()
			if body["role"] != "developer" || body["label"] != "ci" || body["expires_at"] != float64(1893456000) {
				t.Fatalf("unexpected create key body: %v", body)
			}
			writeEnvelope(t, w, "api_key", map[string]any{
				"id": "key-1", "role": "developer", "scopes": nil, "label": "ci",
				"last_used_at": 100, "expires_at": 1893456000,
				"plaintext": "sco_key_secret", "note": "shown once",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/keys":
			if query.Get("limit") != "5" {
				t.Fatalf("unexpected keys query: %s", r.URL.RawQuery)
			}
			writeEnvelope(t, w, "api_keys", map[string]any{
				"items": []map[string]any{{
					"id": "key-1", "role": "developer", "scopes": nil, "label": "ci",
					"revoked": false, "last_used_at": 100, "expires_at": 1893456000,
				}},
				"count": 1, "has_more": false, "next_cursor": nil,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/keys/key-1/rotate":
			body := decodeBody()
			if body["grace_secs"] != float64(60) {
				t.Fatalf("unexpected rotate body: %v", body)
			}
			writeEnvelope(t, w, "api_key", map[string]any{
				"id": "key-2", "role": "developer", "scopes": nil, "label": "ci",
				"plaintext": "sco_rotated", "replaces": "key-1",
				"grace_secs": 60, "note": "shown once",
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/keys/key-1":
			writeEnvelope(t, w, "api_key_revoked", map[string]any{"id": "key-1", "revoked": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/me":
			writeEnvelope(t, w, "principal", map[string]any{
				"key_id": "key-1", "label": "ci", "role": "admin",
				"scopes":              nil,
				"granted_permissions": []string{"read_health", "manage_keys"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/webhooks":
			body := decodeBody()
			if body["url"] != "https://example.com/hook" {
				t.Fatalf("unexpected create webhook body: %v", body)
			}
			writeEnvelope(t, w, "webhook", map[string]any{
				"id": "hook-1", "url": "https://example.com/hook",
				"events": []string{"analysis_completed"}, "active": true, "secret": "whsec_secret",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/webhooks":
			if query.Get("limit") != "10" {
				t.Fatalf("unexpected webhooks query: %s", r.URL.RawQuery)
			}
			writeEnvelope(t, w, "webhooks", map[string]any{
				"items": []map[string]any{{
					"id": "hook-1", "url": "https://example.com/hook",
					"events": []string{"analysis_completed"}, "active": true,
				}},
				"count": 1, "has_more": false, "next_cursor": nil,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/webhooks/hook-1":
			writeEnvelope(t, w, "webhook", map[string]any{
				"id": "hook-1", "url": "https://example.com/hook",
				"events": []string{"analysis_completed"}, "active": true,
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/webhooks/hook-1":
			body := decodeBody()
			if body["active"] != false || len(body) != 1 {
				t.Fatalf("unexpected update webhook body: %v", body)
			}
			writeEnvelope(t, w, "webhook", map[string]any{
				"id": "hook-1", "url": "https://example.com/hook",
				"events": []string{"analysis_completed"}, "active": false,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/webhooks/hook-1":
			writeEnvelope(t, w, "webhook_deleted", map[string]any{"id": "hook-1", "deleted": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/audit/events":
			if query.Get("limit") != "10" {
				t.Fatalf("unexpected audit query: %s", r.URL.RawQuery)
			}
			writeEnvelope(t, w, "audit", map[string]any{
				"items": []map[string]any{{
					"schema_version": "1.0", "timestamp": 1, "actor": "key-1",
					"action": "key.create", "resource": "key:key-1",
					"outcome": "success", "request_id": "req-1",
				}},
				"count": 1, "has_more": false, "next_cursor": nil,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/contracts/verify":
			body := decodeBody()
			if body["wasm_base64"] != encodedWasm || body["contract_id"] != "CABC" || body["network"] != "testnet" {
				t.Fatalf("unexpected verify body: %v", body)
			}
			if _, ok := body["rpc_fixture"]; !ok {
				t.Fatalf("verify body missing rpc_fixture: %v", body)
			}
			writeEnvelope(t, w, "verify", map[string]any{
				"status": "MATCH", "contract_id": "CABC", "network": "testnet",
				"local_wasm_hash": "abc", "deployed_wasm_hash": "abc",
				"detail": "hashes match",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/errors":
			writeEnvelope(t, w, "errors", map[string]any{
				"errors": []map[string]any{{
					"code": "key_expired", "status": 401,
					"description": "The API key has expired.", "retryable": false,
				}},
			})
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	ctx := context.Background()

	events, err := client.Events(ctx, EventsRequest{
		Fixture:  []any{map[string]any{"type": "contract"}},
		Contract: stringPtr("CABC"),
		Type:     stringPtr("contract"),
		Limit:    intPtr(5),
	})
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(events) != 1 || events[0].EventType != "contract" ||
		events[0].Ledger == nil || *events[0].Ledger != 7 {
		t.Fatalf("unexpected events: %+v", events)
	}

	job, err := client.CreateJob(ctx, CreateJobRequest{
		Kind: "analysis", IdempotencyKey: stringPtr("k1"), MaxAttempts: func() *uint32 {
			value := uint32(3)
			return &value
		}(),
	})
	if err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	if job.ID != "job-1" || job.IdempotencyKey == nil || *job.IdempotencyKey != "k1" {
		t.Fatalf("unexpected job: %+v", job)
	}
	listedJobs, err := client.ListJobs(ctx, PageQuery{Limit: 2, Cursor: "abc"})
	if err != nil {
		t.Fatalf("ListJobs: %v", err)
	}
	if listedJobs.Count != 1 || !listedJobs.HasMore || listedJobs.NextCursor == nil ||
		*listedJobs.NextCursor != "NQ" || len(listedJobs.Items) != 1 {
		t.Fatalf("unexpected jobs page: %+v", listedJobs)
	}
	fetchedJob, err := client.GetJob(ctx, "job-1")
	if err != nil || fetchedJob.ID != "job-1" {
		t.Fatalf("GetJob: %+v, %v", fetchedJob, err)
	}
	cancelled, err := client.CancelJob(ctx, "job-1")
	if err != nil || !cancelled.Cancelled || cancelled.ID != "job-1" {
		t.Fatalf("CancelJob: %+v, %v", cancelled, err)
	}

	createdKey, err := client.CreateKey(ctx, CreateKeyRequest{
		Role: "developer", Label: "ci", ExpiresAt: uint64Ptr(1893456000),
	})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	if createdKey.ID != "key-1" || createdKey.Plaintext != "sco_key_secret" ||
		createdKey.ExpiresAt == nil || *createdKey.ExpiresAt != 1893456000 ||
		createdKey.LastUsedAt == nil || *createdKey.LastUsedAt != 100 {
		t.Fatalf("unexpected created key: %+v", createdKey)
	}
	keys, err := client.ListKeys(ctx, PageQuery{Limit: 5})
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys.Items) != 1 || keys.Items[0].ExpiresAt == nil ||
		*keys.Items[0].ExpiresAt != 1893456000 {
		t.Fatalf("unexpected keys page: %+v", keys)
	}
	rotated, err := client.RotateKey(ctx, "key-1", uint64Ptr(60))
	if err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if rotated.ID != "key-2" || rotated.Replaces != "key-1" ||
		rotated.Plaintext != "sco_rotated" || rotated.GraceSecs == nil ||
		*rotated.GraceSecs != 60 {
		t.Fatalf("unexpected rotated key: %+v", rotated)
	}
	revoked, err := client.RevokeKey(ctx, "key-1")
	if err != nil || !revoked.Revoked {
		t.Fatalf("RevokeKey: %+v, %v", revoked, err)
	}
	principal, err := client.Me(ctx)
	if err != nil {
		t.Fatalf("Me: %v", err)
	}
	if principal.KeyID != "key-1" || principal.Role != "admin" ||
		principal.Label == nil || *principal.Label != "ci" ||
		len(principal.GrantedPermissions) != 2 {
		t.Fatalf("unexpected principal: %+v", principal)
	}

	hook, err := client.CreateWebhook(ctx, CreateWebhookRequest{
		URL: "https://example.com/hook", Events: []string{"analysis_completed"},
	})
	if err != nil || hook.Secret != "whsec_secret" {
		t.Fatalf("CreateWebhook: %+v, %v", hook, err)
	}
	hooks, err := client.ListWebhooks(ctx, PageQuery{Limit: 10})
	if err != nil || len(hooks.Items) != 1 {
		t.Fatalf("ListWebhooks: %+v, %v", hooks, err)
	}
	fetchedHook, err := client.GetWebhook(ctx, "hook-1")
	if err != nil || fetchedHook.ID != "hook-1" {
		t.Fatalf("GetWebhook: %+v, %v", fetchedHook, err)
	}
	active := false
	updatedHook, err := client.UpdateWebhook(ctx, "hook-1", UpdateWebhookRequest{Active: &active})
	if err != nil || updatedHook.Active {
		t.Fatalf("UpdateWebhook: %+v, %v", updatedHook, err)
	}
	deletedHook, err := client.DeleteWebhook(ctx, "hook-1")
	if err != nil || !deletedHook.Deleted {
		t.Fatalf("DeleteWebhook: %+v, %v", deletedHook, err)
	}

	audit, err := client.AuditEvents(ctx, PageQuery{Limit: 10})
	if err != nil || len(audit.Items) != 1 || audit.Items[0].Action != "key.create" ||
		audit.Items[0].RequestID == nil || *audit.Items[0].RequestID != "req-1" {
		t.Fatalf("AuditEvents: %+v, %v", audit, err)
	}

	verified, err := client.Verify(ctx, VerifyRequest{
		Wasm: []byte{0x00, 0x61, 0x73, 0x6d}, ContractID: "CABC",
		Network: "testnet", Endpoint: "https://example.org",
		RPCFixture: map[string]any{"getLedgerEntries": map[string]any{"entries": []any{}}},
	})
	if err != nil || verified.Status != "MATCH" || verified.Detail != "hashes match" {
		t.Fatalf("Verify: %+v, %v", verified, err)
	}

	catalog, err := client.ErrorCatalog(ctx)
	if err != nil || len(catalog) != 1 || catalog[0].Code != "key_expired" ||
		catalog[0].Status != 401 || catalog[0].Retryable {
		t.Fatalf("ErrorCatalog: %+v, %v", catalog, err)
	}
}

func TestOversizedWasmRejectedBeforeHTTP(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		writeEnvelope(t, w, "inspect", map[string]any{})
	}))
	defer server.Close()

	client, err := NewClient(Options{BaseURL: server.URL, MaxWasmBytes: 4})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.Inspect(context.Background(), []byte{1, 2, 3, 4, 5}, false)
	var tooLarge *RequestTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected *RequestTooLargeError, got %T: %v", err, err)
	}
	if tooLarge.Size != 5 || tooLarge.Limit != 4 || !IsRequestTooLarge(err) {
		t.Fatalf("unexpected error: %+v", tooLarge)
	}
	if calls != 0 {
		t.Fatalf("handler called %d times", calls)
	}
}

func TestNewEndpointsMapAPIErrors(t *testing.T) {
	methods := []struct {
		name string
		call func(context.Context, *Client) error
	}{
		{"events", func(ctx context.Context, c *Client) error {
			_, err := c.Events(ctx, EventsRequest{Fixture: []any{}})
			return err
		}},
		{"create job", func(ctx context.Context, c *Client) error {
			_, err := c.CreateJob(ctx, CreateJobRequest{Kind: "analysis"})
			return err
		}},
		{"list jobs", func(ctx context.Context, c *Client) error {
			_, err := c.ListJobs(ctx, PageQuery{})
			return err
		}},
		{"get job", func(ctx context.Context, c *Client) error {
			_, err := c.GetJob(ctx, "job-1")
			return err
		}},
		{"cancel job", func(ctx context.Context, c *Client) error {
			_, err := c.CancelJob(ctx, "job-1")
			return err
		}},
		{"create key", func(ctx context.Context, c *Client) error {
			_, err := c.CreateKey(ctx, CreateKeyRequest{Role: "viewer", Label: "ci"})
			return err
		}},
		{"list keys", func(ctx context.Context, c *Client) error {
			_, err := c.ListKeys(ctx, PageQuery{})
			return err
		}},
		{"revoke key", func(ctx context.Context, c *Client) error {
			_, err := c.RevokeKey(ctx, "key-1")
			return err
		}},
		{"rotate key", func(ctx context.Context, c *Client) error {
			_, err := c.RotateKey(ctx, "key-1", nil)
			return err
		}},
		{"me", func(ctx context.Context, c *Client) error {
			_, err := c.Me(ctx)
			return err
		}},
		{"create webhook", func(ctx context.Context, c *Client) error {
			_, err := c.CreateWebhook(ctx, CreateWebhookRequest{URL: "https://example.com/hook", Events: []string{"analysis_completed"}})
			return err
		}},
		{"list webhooks", func(ctx context.Context, c *Client) error {
			_, err := c.ListWebhooks(ctx, PageQuery{})
			return err
		}},
		{"get webhook", func(ctx context.Context, c *Client) error {
			_, err := c.GetWebhook(ctx, "hook-1")
			return err
		}},
		{"update webhook", func(ctx context.Context, c *Client) error {
			_, err := c.UpdateWebhook(ctx, "hook-1", UpdateWebhookRequest{})
			return err
		}},
		{"delete webhook", func(ctx context.Context, c *Client) error {
			_, err := c.DeleteWebhook(ctx, "hook-1")
			return err
		}},
		{"audit events", func(ctx context.Context, c *Client) error {
			_, err := c.AuditEvents(ctx, PageQuery{})
			return err
		}},
		{"verify", func(ctx context.Context, c *Client) error {
			_, err := c.Verify(ctx, VerifyRequest{Wasm: []byte{0}, ContractID: "CABC", Network: "testnet", Endpoint: "https://example.org"})
			return err
		}},
		{"error catalog", func(ctx context.Context, c *Client) error {
			_, err := c.ErrorCatalog(ctx)
			return err
		}},
	}
	statuses := []struct {
		status int
		code   string
	}{
		{http.StatusUnauthorized, "unauthorized"},
		{http.StatusForbidden, "forbidden"},
		{http.StatusNotFound, "not_found"},
		{http.StatusTooManyRequests, "rate_limited"},
	}
	for _, method := range methods {
		for _, status := range statuses {
			t.Run(method.name+"/"+status.code, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("X-Request-Id", "req-test")
					w.WriteHeader(status.status)
					_, _ = w.Write([]byte(`{"kind":"error","code":"` + status.code + `","message":"denied"}`))
				}))
				defer server.Close()
				client := newTestClient(t, server, "")
				err := method.call(context.Background(), client)
				var apiErr *APIError
				if !errors.As(err, &apiErr) {
					t.Fatalf("expected *APIError, got %T: %v", err, err)
				}
				if apiErr.StatusCode != status.status || apiErr.Code != status.code ||
					apiErr.Message != "denied" || apiErr.RequestID != "req-test" {
					t.Fatalf("unexpected APIError: %+v", apiErr)
				}
				if !IsAPIError(err) {
					t.Fatal("IsAPIError = false")
				}
			})
		}
	}
}

func TestEventsRequestUsesTypeKeyAndOmitsEmptyFilters(t *testing.T) {
	bodyCh := make(chan map[string]json.RawMessage, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/contracts/events" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var decoded map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&decoded); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		bodyCh <- decoded
		writeEnvelope(t, w, "events", []map[string]any{})
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	events, err := client.Events(context.Background(), EventsRequest{
		Fixture: []any{},
		Topic:   stringPtr("transfer"),
		Type:    stringPtr("contract"),
	})
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("unexpected events: %+v", events)
	}
	body := <-bodyCh
	if string(body["type"]) != `"contract"` {
		t.Fatalf("type = %s", body["type"])
	}
	if string(body["topic"]) != `"transfer"` {
		t.Fatalf("topic = %s", body["topic"])
	}
	for _, omitted := range []string{"event_type", "contract", "limit"} {
		if _, ok := body[omitted]; ok {
			t.Fatalf("empty filter %q should be omitted: %v", omitted, body)
		}
	}
}

func TestListQueryEncodesCursorAndLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/jobs" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		query := r.URL.Query()
		if query.Get("limit") != "25" || query.Get("cursor") != "a+b/c=" {
			t.Fatalf("unexpected query: %s", r.URL.RawQuery)
		}
		if !strings.Contains(r.URL.RawQuery, "cursor=a%2Bb%2Fc%3D") {
			t.Fatalf("cursor not URL-encoded: %s", r.URL.RawQuery)
		}
		writeEnvelope(t, w, "jobs", map[string]any{
			"items": []map[string]any{}, "count": 0, "has_more": false, "next_cursor": nil,
		})
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	page, err := client.ListJobs(context.Background(), PageQuery{Limit: 25, Cursor: "a+b/c="})
	if err != nil {
		t.Fatalf("ListJobs: %v", err)
	}
	if page.Count != 0 || page.HasMore || page.NextCursor != nil || len(page.Items) != 0 {
		t.Fatalf("unexpected page: %+v", page)
	}
}

func TestNewEndpointOversizedResponseIsRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(t, w, "keys", map[string]any{
			"items": []map[string]any{{
				"id": "key-1", "role": "admin", "label": strings.Repeat("x", 256),
				"revoked": false, "last_used_at": nil, "expires_at": nil,
			}},
			"count": 1, "has_more": false, "next_cursor": nil,
		})
	}))
	defer server.Close()

	client, err := NewClient(Options{BaseURL: server.URL, MaxResponseBytes: 64})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.ListKeys(context.Background(), PageQuery{})
	var tooLarge *ResponseTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected *ResponseTooLargeError, got %T: %v", err, err)
	}
	if tooLarge.Limit != 64 || !IsResponseTooLarge(err) {
		t.Fatalf("unexpected error: %+v", tooLarge)
	}
}
