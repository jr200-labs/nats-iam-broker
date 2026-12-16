package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jr200-labs/nats-iam-broker/internal/metrics"
	"github.com/nats-io/jwt/v2"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/stretchr/testify/require"
)

func TestDeviceProjectionConfig(t *testing.T) {
	const base = `service:
  name: broker
rbac:
  user_projection:
    name: id_token.sub
    max_claims_age: 1h
`
	const registry = `    device:
      registry:
        bucket: DEVICES
`
	const tags = `    tags:
      - key: device
        values: 'device.status == "enrolled" ? [device.id] : nil'
`
	for _, tc := range []struct{ name, config, refusal string }{
		{"valid", base + registry + tags, ""},
		{"section required", base + tags, "device section"},
		{"invalid name", strings.Replace(base, "name: id_token.sub", "name: device.id", 1) + "    device: {}\n", "name"},
		{"invalid bucket", base + "    device:\n      registry:\n        bucket: A.B\n", "bucket"},
		{"long bucket", strings.Replace(base+registry, "DEVICES", strings.Repeat("A", 253), 1), "bucket"},
		{"wildcard prefix", base + registry + "        api_prefix: $JS.*.API\n", "api_prefix"},
		{"empty subject token", base + registry + "        api_prefix: $JS..API\n", "api_prefix"},
		{"zero timeout", base + registry + "        timeout: 0s\n", "timeout"},
		{"short timeout", base + registry + "        timeout: 999us\n", "timeout"},
		{"bad timeout", base + registry + "        timeout: nonsense\n", "timeout"},
		{"long timeout", base + registry + "        timeout: 11s\n", "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.config), 0o600))
			_, err := NewConfigManager([]string{path})
			if tc.refusal != "" {
				require.ErrorContains(t, err, tc.refusal)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// RFC 8032 test 1 key, with a signature over deviceProofPrefix + testDeviceNonce.
const (
	testDeviceKey   = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	testDeviceSig   = "lEfxHFpYSk6d0PhErWWY6cmm3Vo1Toi4URveQD3lUHr1rMDPKVfENBXUvN76sqcjMQFWc1bLgJOwhDRlLiEpBw"
	testDeviceNonce = "fixed server nonce"
	testDeviceID    = "21fe31dfa154a261626bf854046fd227"
	testRegistryKey = "2bd806c97f0e00af1a1fc3328fa763a9." + testDeviceID
	testRegistryAPI = "$JS.users.API.STREAM.MSG.GET.KV_DEVICES"
)

func TestDeviceProof(t *testing.T) {
	good := TokenRequest{DeviceKey: testDeviceKey, DeviceSig: testDeviceSig}
	base64url := base64.RawURLEncoding
	otherKey := base64url.EncodeToString(make([]byte, 32))
	noKey := base64url.EncodeToString(make([]byte, 31))
	shortSig := base64url.EncodeToString(make([]byte, 63))
	for _, tc := range []struct {
		name, nonce          string
		tokens               TokenRequest
		required             bool
		kind, reason, result string
	}{
		{"fixed vector", testDeviceNonce, good, true, "", "", "proven"},
		{"optional absent", "", TokenRequest{}, false, "", "", "absent"},
		{"required absent", "", TokenRequest{}, true, "DeviceMissing", "absent", "absent"},
		{"no key", testDeviceNonce, TokenRequest{DeviceSig: testDeviceSig}, false, "DeviceMalformed", "one_field", "malformed"},
		{"no signature", testDeviceNonce, TokenRequest{DeviceKey: testDeviceKey}, false, "DeviceMalformed", "one_field", "malformed"},
		{"bad base64", testDeviceNonce, TokenRequest{DeviceKey: "!?", DeviceSig: testDeviceSig}, false, "DeviceMalformed", "encoding", "malformed"},
		{"base64 newline", testDeviceNonce, TokenRequest{DeviceKey: testDeviceKey + "\n", DeviceSig: testDeviceSig}, false, "DeviceMalformed", "encoding", "malformed"},
		{"short key", testDeviceNonce, TokenRequest{DeviceKey: noKey, DeviceSig: testDeviceSig}, false, "DeviceMalformed", "key_length", "malformed"},
		{"short signature", testDeviceNonce, TokenRequest{DeviceKey: testDeviceKey, DeviceSig: shortSig}, false, "DeviceMalformed", "sig_length", "malformed"},
		{"other key", testDeviceNonce, TokenRequest{DeviceKey: otherKey, DeviceSig: testDeviceSig}, false, "DeviceUnproven", "signature", "unproven"},
		{"other nonce", "different nonce", good, false, "DeviceUnproven", "signature", "unproven"},
		{"no nonce", "", good, false, "DeviceUnproven", "no_nonce", "unproven"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := metrics.NewWithRegisterer(prometheus.NewRegistry())
			id, refusal := verifyDeviceProof(t.Context(), m, "kitchen", tc.required, tc.tokens, tc.nonce, false)
			require.Equal(t, 1.0, deviceCounterValue(t, m.DeviceProofsTotal.WithLabelValues("kitchen", tc.result)))
			if tc.kind == "" {
				require.Nil(t, refusal)
				if tc.result == "proven" {
					require.Equal(t, testDeviceID, id)
					require.Equal(t, testRegistryKey, registryKey("alice", id))
				} else {
					require.Empty(t, id)
				}
				return
			}
			require.Empty(t, id)
			require.NotNil(t, refusal)
			require.Equal(t, tc.kind, refusal.Kind)
			require.Equal(t, tc.reason, refusal.Reason)
			core, logs := observer.New(zap.DebugLevel)
			defer zap.ReplaceGlobals(zap.New(core))()
			recordProjectionRefusal(m, "kitchen", refusal)
			require.Equal(t, 1.0, deviceCounterValue(t, m.UserProjectionErrors.WithLabelValues("kitchen", tc.kind)))
			require.Equal(t, "device", logs.All()[0].ContextMap()["namespace"])
			text := fmt.Sprint(logs.All()[0].ContextMap())
			for _, secret := range []string{testDeviceKey, testDeviceSig, testDeviceNonce, testDeviceID} {
				require.NotContains(t, text, secret)
			}
		})
	}
}

func TestDeviceTokenRequestFieldTypes(t *testing.T) {
	for _, tc := range []struct{ payload, reason string }{
		{`{"id_token":"token","device_key":""}`, "one_field"},
		{`{"id_token":"token","device_key":null,"device_sig":null}`, "encoding"},
		{`{"id_token":"token","device_key":1,"device_sig":[]}`, "encoding"},
		{`{"id_token":"token","device_key":"","device_sig":""}`, "encoding"},
	} {
		t.Run(tc.payload, func(t *testing.T) {
			req := &jwt.AuthorizationRequestClaims{}
			req.ConnectOptions.Token = tc.payload
			req.ConnectOptions.SignedNonce = "sentinel signature"
			req.ClientInformation.Nonce = testDeviceNonce
			core, logs := observer.New(zap.DebugLevel)
			defer zap.ReplaceGlobals(zap.New(core))()
			token, fields := extractJWT(NewServerContext(&Options{LogSensitive: true}), req)
			require.Equal(t, "token", token)
			_, refusal := verifyDeviceProof(t.Context(), nil, "kitchen", false, fields, testDeviceNonce, true)
			require.NotNil(t, refusal)
			require.Equal(t, "DeviceMalformed", refusal.Kind)
			require.Equal(t, tc.reason, refusal.Reason)
			require.NotContains(t, fmt.Sprint(logs.All()[0].ContextMap()), tc.payload)
			require.NotContains(t, fmt.Sprint(logs.All()[0].ContextMap()), testDeviceNonce)
			require.NotContains(t, fmt.Sprint(logs.All()[0].ContextMap()), "sentinel signature")
		})
	}
}

func TestDeviceRegistry(t *testing.T) {
	nc := connectDeviceTestNATS(t)
	registry := DeviceRegistry{Bucket: "DEVICES", APIPrefix: "$JS.users.API", Timeout: &Duration{Duration: 50 * time.Millisecond}}
	for _, tc := range []struct {
		name, reply, result, kind, reason, found string
	}{
		{"no message", `{"error":{"err_code":10037}}`, "new", "", "", ""},
		{"delete marker", registryTestMessage("", "DEL"), "new", "", "", ""},
		{"purge marker", registryTestMessage("", "PURGE"), "new", "", "", ""},
		{"pending", registryTestMessage(`{"status":"pending"}`, ""), "pending", "", "", ""},
		{"enrolled", registryTestMessage(`{"status":"enrolled","label":"laptop"}`, ""), "enrolled", "", "", ""},
		{"revoked", registryTestMessage(`{"status":"revoked"}`, ""), "revoked", "DeviceRevoked", "revoked", ""},
		{"unknown status", registryTestMessage(`{"status":"other"}`, ""), "malformed", "RegistryMalformed", "status", ""},
		{"not JSON", registryTestMessage("invalid JSON", ""), "malformed", "RegistryMalformed", "not_json", ""},
		{"missing response fields", `{}`, "malformed", "RegistryMalformed", "response", ""},
		{"ambiguous response", `{"error":{"err_code":10037},"message":{}}`, "malformed", "RegistryMalformed", "response", ""},
		{"stream not found", `{"error":{"err_code":10059}}`, "unavailable", "RegistryUnavailable", "jetstream_error", "10059"},
		{"no responders", "", "unavailable", "RegistryUnavailable", "no_responders", ""},
		{"no answer", "-", "unavailable", "RegistryUnavailable", "timeout", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.reply != "" {
				sub, err := nc.Subscribe(testRegistryAPI, func(msg *nats.Msg) {
					assert.Equal(t, `{"last_by_subj":"$KV.DEVICES.`+testRegistryKey+`"}`, string(msg.Data))
					assert.Empty(t, msg.Header)
					if tc.reply != "-" {
						assert.NoError(t, msg.Respond([]byte(tc.reply)))
					}
				})
				require.NoError(t, err)
				t.Cleanup(func() {
					require.NoError(t, sub.Unsubscribe())
					require.NoError(t, nc.Flush())
				})
				require.NoError(t, nc.Flush())
			}
			m := metrics.NewWithRegisterer(prometheus.NewRegistry())
			status, refusal := NewServerContext(nil).lookupDeviceStatus(t.Context(), nc, m, "kitchen", &registry, "alice", testDeviceID, false)
			require.Equal(t, tc.result, status)
			require.Equal(t, 1.0, deviceCounterValue(t, m.DeviceRegistryReadsTotal.WithLabelValues("kitchen", tc.result)))
			var metric dto.Metric
			histogram := m.DeviceRegistryReadDuration.WithLabelValues("kitchen").(prometheus.Metric)
			require.NoError(t, histogram.Write(&metric))
			require.Equal(t, uint64(1), metric.GetHistogram().GetSampleCount())
			if tc.kind == "" {
				require.Nil(t, refusal)
				return
			}
			require.NotNil(t, refusal)
			require.Equal(t, tc.kind, refusal.Kind)
			require.Equal(t, tc.reason, refusal.Reason)
			require.Equal(t, tc.found, refusal.Found)
			recordProjectionRefusal(m, "kitchen", refusal)
			require.Equal(t, 1.0, deviceCounterValue(t, m.UserProjectionErrors.WithLabelValues("kitchen", tc.kind)))
		})
	}
}

func TestDeviceRegistryCapacityRefusesWithoutReading(t *testing.T) {
	ctx := NewServerContext(nil)
	for range maxConcurrentRegistryReads {
		ctx.registryReads <- struct{}{}
	}
	reg := prometheus.NewRegistry()
	m := metrics.NewWithRegisterer(reg)
	status, refusal := ctx.lookupDeviceStatus(t.Context(), nil, m, "kitchen", &DeviceRegistry{APIPrefix: "$JS.API", Bucket: "DEVICES"}, "alice", testDeviceID, false)
	require.Equal(t, "unavailable", status)
	require.NotNil(t, refusal)
	require.Equal(t, "RegistryUnavailable", refusal.Kind)
	require.Equal(t, "busy", refusal.Reason)
	require.Equal(t, 1.0, deviceCounterValue(t, m.DeviceRegistryReadsTotal.WithLabelValues("kitchen", "unavailable")))
	families, err := reg.Gather()
	require.NoError(t, err)
	for _, family := range families {
		require.NotEqual(t, "nats_iam_broker_device_registry_read_duration_seconds", family.GetName())
	}
}

func TestDeviceRevokedBeforeProjectionRules(t *testing.T) {
	nc := connectDeviceTestNATS(t)
	sub, err := nc.Subscribe(testRegistryAPI, func(msg *nats.Msg) {
		assert.NoError(t, msg.Respond([]byte(registryTestMessage(`{"status":"revoked"}`, ""))))
	})
	require.NoError(t, err)
	require.NoError(t, nc.Flush())
	t.Cleanup(func() { _ = sub.Unsubscribe() })

	projection := &UserProjection{
		Name: "id_token.sub", MaxClaimsAge: Duration{Duration: time.Hour},
		Device: &DeviceProof{Registry: &DeviceRegistry{Bucket: "DEVICES", APIPrefix: "$JS.users.API"}},
	}
	require.NoError(t, projection.compile(false))
	verifier := fakeIdpVerifier()
	token := &oidc.IDToken{Subject: "alice", IssuedAt: time.Now().Add(-time.Minute)}
	request := &jwt.AuthorizationRequestClaims{}
	request.ClientInformation.Nonce = testDeviceNonce
	user, err := projectVerifiedUser(t.Context(), nc, nil, projection, &IdpJwtClaims{}, verifier, token,
		TokenRequest{DeviceKey: testDeviceKey, DeviceSig: testDeviceSig}, request)
	require.Nil(t, user)
	var refusal *ProjectionError
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, "DeviceRevoked", refusal.Kind)
}

func TestDeviceProjectionObservabilityAndFreshness(t *testing.T) {
	nc := connectDeviceTestNATS(t)
	sub, err := nc.Subscribe(testRegistryAPI, func(msg *nats.Msg) {
		assert.Empty(t, msg.Header)
		assert.NoError(t, msg.Respond([]byte(registryTestMessage(`{"status":"enrolled"}`, ""))))
	})
	require.NoError(t, err)
	require.NoError(t, nc.Flush())
	t.Cleanup(func() { _ = sub.Unsubscribe() })

	verifier := fakeIdpVerifier()
	verifier.config.Key = "kitchen"
	now := time.Now()
	token := &oidc.IDToken{Subject: "alice", IssuedAt: now.Add(-time.Minute), Expiry: now.Add(30 * time.Minute)}
	claims := &IdpJwtClaims{Expiry: token.Expiry.Unix(), Subject: token.Subject}
	projection := &UserProjection{Name: "id_token.sub", MaxClaimsAge: Duration{Duration: time.Hour}}
	require.NoError(t, projection.compile(false))
	legacy, err := projectVerifiedUser(t.Context(), nil, nil, projection, claims, verifier, token,
		TokenRequest{DeviceKey: "ignored"}, &jwt.AuthorizationRequestClaims{})
	require.NoError(t, err)
	require.Empty(t, legacy.deviceID)

	projection.Device = &DeviceProof{Registry: &DeviceRegistry{Bucket: "DEVICES", APIPrefix: "$JS.users.API"}}
	require.NoError(t, projection.compile(false))

	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		otel.SetTracerProvider(previous)
		require.NoError(t, provider.Shutdown(context.Background()))
	})

	request := &jwt.AuthorizationRequestClaims{}
	request.ClientInformation.Nonce = testDeviceNonce
	for _, logSensitive := range []bool{false, true} {
		t.Run(fmt.Sprintf("sensitive=%t", logSensitive), func(t *testing.T) {
			verifier.verifier.ctx.Options.LogSensitive = logSensitive
			recorder.Reset()
			ctx, parent := getTracer().Start(t.Context(), "auth.callout.verify_idp")
			user, err := projectVerifiedUser(ctx, nc, nil, projection, claims, verifier, token,
				TokenRequest{DeviceKey: testDeviceKey, DeviceSig: testDeviceSig}, request)
			parent.End()
			require.NoError(t, err)
			require.Equal(t, legacy.FreshUntil, user.FreshUntil)
			require.Equal(t, testDeviceID, user.deviceID)
			require.Equal(t, "enrolled", user.deviceStatus)

			spans := recorder.Ended()
			require.Len(t, spans, 3)
			require.Equal(t, "auth.callout.prove_device", spans[0].Name())
			require.Equal(t, "auth.callout.device_registry", spans[1].Name())
			require.Contains(t, spans[0].Attributes(), attribute.String("auth.device.result", "proven"))
			require.Contains(t, spans[1].Attributes(), attribute.String("auth.device.status", "enrolled"))
			require.Contains(t, spans[1].Attributes(), attribute.String("messaging.system", "nats"))
			require.Contains(t, spans[1].Attributes(), attribute.String("messaging.destination.name", testRegistryAPI))
			for _, span := range spans[:2] {
				require.Equal(t, parent.SpanContext().SpanID(), span.Parent().SpanID())
				if logSensitive {
					require.Contains(t, span.Attributes(), attribute.String("auth.device.id", testDeviceID))
				} else {
					require.NotContains(t, fmt.Sprint(span.Attributes()), testDeviceID)
				}
			}
		})
	}

	recorder.Reset()
	_, refusal := verifyDeviceProof(t.Context(), nil, "kitchen", false,
		TokenRequest{DeviceKey: testDeviceKey, DeviceSig: testDeviceSig}, "different nonce", false)
	require.NotNil(t, refusal)
	spans := recorder.Ended()
	require.Len(t, spans, 1)
	require.Equal(t, codes.Error, spans[0].Status().Code)
	require.Equal(t, "DeviceUnproven", spans[0].Status().Description)
}

func connectDeviceTestNATS(t *testing.T) *nats.Conn {
	t.Helper()
	server, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1})
	require.NoError(t, err)
	go server.Start()
	t.Cleanup(func() {
		server.Shutdown()
		server.WaitForShutdown()
	})
	require.True(t, server.ReadyForConnections(5*time.Second))
	nc, err := nats.Connect(server.ClientURL())
	require.NoError(t, err)
	t.Cleanup(nc.Close)
	return nc
}

func registryTestMessage(data, operation string) string {
	message := map[string][]byte{"data": []byte(data)}
	if operation != "" {
		message["hdrs"] = []byte("NATS/1.0\r\nKV-Operation: " + operation + "\r\n\r\n")
	}
	payload, _ := json.Marshal(map[string]interface{}{"message": message})
	return string(payload)
}

func deviceCounterValue(t *testing.T, counter prometheus.Counter) float64 {
	t.Helper()
	var metric dto.Metric
	require.NoError(t, counter.Write(&metric))
	return metric.GetCounter().GetValue()
}
