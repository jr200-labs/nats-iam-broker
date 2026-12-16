//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestDeviceProofAndRegistry(t *testing.T) {
	cluster := SetupTestCluster(t)
	oidc := SetupMockOIDC(t)
	const remote = "$JS.API.STREAM.MSG.GET.KV_DEVICES"
	const prefix = "$JS.users.API"
	app, err := jwt.DecodeAccountClaims(cluster.AppAccount.JWT)
	require.NoError(t, err)
	app.Exports.Add(&jwt.Export{Subject: remote, Type: jwt.Service})
	scope := jwt.NewUserScope()
	scope.Key = cluster.AppAccount.SigningPub
	const consumerTemplate = "READ-{{tag(device)}}-{{name()}}"
	scope.Template.Pub.Allow.Add(
		"enrollment.{{tag(unenrolled)}}",
		"$JS.API.CONSUMER.CREATE.device_rows."+consumerTemplate+".device_rows.>",
		"$JS.API.CONSUMER.INFO.device_rows."+consumerTemplate,
		"$JS.API.CONSUMER.MSG.NEXT.device_rows."+consumerTemplate,
		"$JS.API.CONSUMER.DELETE.device_rows."+consumerTemplate,
		"$JS.ACK.device_rows."+consumerTemplate+".>",
		"$JS.ACK.*.*.device_rows."+consumerTemplate+".>",
	)
	scope.Template.Sub.Allow.Add(
		"_INBOX.{{name()}}.{{tag(device)}}.>",
		"_INBOX.{{name()}}.{{tag(unenrolled)}}.>",
	)
	app.SigningKeys.AddScopedSigner(scope)
	artifact := installDeviceTestAccount(t, cluster, app)

	mint, err := jwt.DecodeAccountClaims(cluster.MintAccount.JWT)
	require.NoError(t, err)
	mint.Imports.Add(&jwt.Import{
		Account: cluster.AppAccount.AccountPub,
		Subject: remote, LocalSubject: prefix + ".STREAM.MSG.GET.KV_DEVICES", Type: jwt.Service,
	})
	installDeviceTestAccount(t, cluster, mint)

	adminKey, err := nkeys.CreateUser()
	require.NoError(t, err)
	adminPub, err := adminKey.PublicKey()
	require.NoError(t, err)
	adminJWT, err := jwt.NewUserClaims(adminPub).Encode(cluster.AppAccount.AccountKP)
	require.NoError(t, err)
	admin, err := nats.Connect(cluster.URL, nats.UserJWT(func() (string, error) { return adminJWT, nil }, adminKey.Sign))
	require.NoError(t, err)
	t.Cleanup(admin.Close)
	js, err := jetstream.New(admin)
	require.NoError(t, err)
	_, err = js.CreateStream(t.Context(), jetstream.StreamConfig{
		Name: "device_rows", Subjects: []string{"device_rows.>"}, Storage: jetstream.MemoryStorage,
	})
	require.NoError(t, err)
	_, err = js.Publish(t.Context(), "device_rows.row", []byte("row"))
	require.NoError(t, err)
	registry, err := js.CreateKeyValue(t.Context(), jetstream.KeyValueConfig{Bucket: "DEVICES", Storage: jetstream.MemoryStorage})
	require.NoError(t, err)

	setupBroker(t, cluster, oidc, func(files []string) {
		env, err := os.ReadFile(files[0])
		require.NoError(t, err)
		env = append(env, []byte("server:\n  log_sensitive: true\n")...)
		require.NoError(t, os.WriteFile(files[0], env, 0o600))
		idp := fmt.Sprintf("idp:\n  - key: kitchen\n    issuer_url: %q\n    client_id: mockclientid\n", oidc.IssuerURL)
		require.NoError(t, os.WriteFile(files[1], []byte(idp), 0o600))
		seed, err := cluster.AppAccount.SigningKP.Seed()
		require.NoError(t, err)
		config := fmt.Sprintf(`rbac:
  user_projection:
    name: id_token.sub
    max_claims_age: 1h
    device:
      required: true
      registry:
        bucket: DEVICES
        api_prefix: %q
    tags:
      - key: device
        values: 'device.status == "enrolled" ? [device.id] : nil'
      - key: unenrolled
        values: 'device.id != nil && device.status != "enrolled" ? [device.id] : nil'
  user_accounts:
    - name: APP1
      public_key: %q
      signing_nkey: %q
      scoped: true
      account_jwt: %q
      operator_public_key: %q
  role_binding:
    - user_account: APP1
      roles: []
`, prefix, cluster.AppAccount.AccountPub, string(seed), artifact, cluster.OperatorPub)
		require.NoError(t, os.WriteFile(files[2], []byte(config), 0o600))
	})

	token := oidc.MintIDToken(map[string]interface{}{"sub": "alice", "aud": "mockclientid"})
	sentinel := cluster.MintAccount.Users["nobody"]
	minter, err := nats.Connect(cluster.URL, nats.UserCredentials(cluster.MintAccount.Users["minter"].CredsFile))
	require.NoError(t, err)
	t.Cleanup(minter.Close)
	audits, err := minter.SubscribeSync("test-iam-broker.evt.audit.account.APP1.user.*.created")
	require.NoError(t, err)
	require.NoError(t, minter.Flush())

	connect := func(opt nats.Option) (*nats.Conn, <-chan error, error) {
		asyncErrors := make(chan error, 8)
		nc, err := nats.Connect(cluster.URL, nats.UserCredentials(sentinel.CredsFile),
			nats.CustomInboxPrefix("_INBOX.alice"), nats.NoReconnect(), opt,
			nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { asyncErrors <- err }))
		return nc, asyncErrors, err
	}
	t.Run("required", func(t *testing.T) {
		nc, _, err := connect(nats.Token(token))
		if nc != nil {
			nc.Close()
		}
		require.ErrorContains(t, err, "Authorization Violation")
	})

	newDevice := func() (string, string, nats.Option, *string) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		digest := sha256.Sum256(public)
		id := hex.EncodeToString(digest[:16])
		identity := sha256.Sum256([]byte("alice"))
		key := hex.EncodeToString(identity[:16]) + "." + id
		var raw string
		proof := func(o *nats.Options) error {
			if err := nats.CustomInboxPrefix("_INBOX.alice." + id)(o); err != nil {
				return err
			}
			signSentinel := o.SignatureCB
			o.SignatureCB = func(nonce []byte) ([]byte, error) {
				raw = deviceToken(token, public, private, nonce)
				return signSentinel(nonce)
			}
			return nats.TokenHandler(func() string { return raw })(o)
		}
		return id, key, proof, &raw
	}
	firstID, firstKey, firstProof, firstRaw := newDevice()
	secondID, secondKey, secondProof, _ := newDevice()
	_, err = registry.PutString(t.Context(), firstKey, `{"status":"enrolled"}`)
	require.NoError(t, err)
	_, err = registry.PutString(t.Context(), secondKey, `{"status":"enrolled"}`)
	require.NoError(t, err)

	t.Run("enrolled", func(t *testing.T) {
		first, firstErrors, err := connect(firstProof)
		require.NoError(t, err)
		t.Cleanup(first.Close)
		second, secondErrors, err := connect(secondProof)
		require.NoError(t, err)
		t.Cleanup(second.Close)

		for _, tc := range []struct {
			conn      *nats.Conn
			id, other string
			errors    <-chan error
		}{
			{first, firstID, secondID, firstErrors},
			{second, secondID, firstID, secondErrors},
		} {
			js, err := jetstream.New(tc.conn)
			require.NoError(t, err)
			name := "READ-" + tc.id + "-alice"
			consumer, err := js.CreateConsumer(t.Context(), "device_rows", jetstream.ConsumerConfig{
				Name: name, FilterSubject: "device_rows.>", AckPolicy: jetstream.AckExplicitPolicy,
			})
			require.NoError(t, err)
			msg, err := consumer.Next(jetstream.FetchMaxWait(time.Second))
			require.NoError(t, err)
			require.Equal(t, "row", string(msg.Data()))
			require.NoError(t, msg.DoubleAck(t.Context()))

			other := "READ-" + tc.other + "-alice"
			for _, operation := range []string{"CREATE", "MSG.NEXT", "DELETE"} {
				subject := "$JS.API.CONSUMER." + operation + ".device_rows." + other
				if operation == "CREATE" {
					subject += ".device_rows.>"
				}
				require.NoError(t, tc.conn.Publish(subject, []byte(`{}`)))
				select {
				case err := <-tc.errors:
					require.ErrorContains(t, err, subject)
				case <-time.After(time.Second):
					t.Fatal("expected cross-device consumer permission refusal")
				}
			}
			otherInbox := "_INBOX.alice." + tc.other + ".>"
			_, err = tc.conn.SubscribeSync(otherInbox)
			require.NoError(t, err)
			select {
			case err := <-tc.errors:
				require.ErrorContains(t, err, otherInbox)
			case <-time.After(time.Second):
				t.Fatal("expected cross-device inbox permission refusal")
			}
			require.NoError(t, js.DeleteConsumer(t.Context(), "device_rows", name))
		}
		for _, id := range []string{firstID, secondID} {
			msg, err := audits.NextMsg(time.Second)
			require.NoError(t, err)
			var event struct {
				Device string `json:"device"`
				Status string `json:"device_status"`
			}
			require.NoError(t, json.Unmarshal(msg.Data, &event))
			require.Equal(t, id, event.Device)
			require.Equal(t, "enrolled", event.Status)
		}
	})
	t.Run("sensitive debug log", func(t *testing.T) {
		core, logs := observer.New(zap.DebugLevel)
		defer zap.ReplaceGlobals(zap.New(core))()
		nc, _, err := connect(firstProof)
		require.NoError(t, err)
		nc.Close()
		entries := logs.FilterMessage("device").All()
		require.Len(t, entries, 1)
		require.Equal(t, firstID, entries[0].ContextMap()["id"])
		require.Equal(t, "enrolled", entries[0].ContextMap()["status"])
		require.NotContains(t, fmt.Sprint(logs.All()), *firstRaw)
	})
	t.Run("replayed proof", func(t *testing.T) {
		_, key, proof, raw := newDevice()
		_, err := registry.PutString(t.Context(), key, `{"status":"enrolled"}`)
		require.NoError(t, err)
		original, _, err := connect(proof)
		require.NoError(t, err)
		original.Close()
		require.NotEmpty(t, *raw)
		nc, _, err := connect(nats.Token(*raw))
		if nc != nil {
			nc.Close()
		}
		require.ErrorContains(t, err, "Authorization Violation")
	})
	t.Run("new device", func(t *testing.T) {
		id, _, proof, _ := newDevice()
		nc, asyncErrors, err := connect(proof)
		require.NoError(t, err)
		t.Cleanup(nc.Close)
		sub, err := admin.SubscribeSync("enrollment." + id)
		require.NoError(t, err)
		require.NoError(t, admin.Flush())
		require.NoError(t, nc.Publish("enrollment."+id, nil))
		_, err = sub.NextMsg(time.Second)
		require.NoError(t, err)
		name := "READ-" + id + "-alice"
		subject := "$JS.API.CONSUMER.MSG.NEXT.device_rows." + name
		require.NoError(t, nc.Publish(subject, nil))
		select {
		case err := <-asyncErrors:
			require.ErrorContains(t, err, subject)
		case <-time.After(time.Second):
			t.Fatal("new device received enrolled consumer permissions")
		}
	})
	t.Run("revoked", func(t *testing.T) {
		_, err := registry.PutString(t.Context(), firstKey, `{"status":"revoked"}`)
		require.NoError(t, err)
		nc, _, err := connect(firstProof)
		if nc != nil {
			nc.Close()
		}
		require.ErrorContains(t, err, "Authorization Violation")
		nc, _, err = connect(secondProof)
		require.NoError(t, err)
		nc.Close()
	})
	t.Run("measure", func(t *testing.T) {
		if os.Getenv("MEASURE_DEVICE_REGISTRY") != "1" {
			t.Skip("set MEASURE_DEVICE_REGISTRY=1 to measure 1,000 admissions")
		}
		const samples = 1000
		recorder := tracetest.NewSpanRecorder()
		provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
		previous := otel.GetTracerProvider()
		otel.SetTracerProvider(provider)
		t.Cleanup(func() {
			otel.SetTracerProvider(previous)
			require.NoError(t, provider.Shutdown(context.Background()))
		})
		for range samples {
			nc, _, err := connect(secondProof)
			require.NoError(t, err)
			nc.Close()
		}
		var durations []time.Duration
		for _, span := range recorder.Ended() {
			if span.Name() == "auth.callout.device_registry" {
				durations = append(durations, span.EndTime().Sub(span.StartTime()))
			}
		}
		require.Len(t, durations, samples)
		slices.Sort(durations)
		median := (durations[samples/2-1] + durations[samples/2]) / 2
		t.Logf("%d registry reads: median %s, p99 %s", samples, median, durations[samples*99/100-1])
	})
}

func installDeviceTestAccount(t *testing.T, cluster *TestCluster, claims *jwt.AccountClaims) string {
	t.Helper()
	artifact, err := claims.Encode(cluster.OperatorKP)
	require.NoError(t, err)
	require.NoError(t, cluster.Server.AccountResolver().Store(claims.Subject, artifact))
	account, err := cluster.Server.LookupAccount(claims.Subject)
	require.NoError(t, err)
	cluster.Server.UpdateAccountClaims(account, claims)
	return artifact
}

func deviceToken(token string, public ed25519.PublicKey, private ed25519.PrivateKey, nonce []byte) string {
	data, _ := json.Marshal(map[string]string{
		"id_token": token, "device_key": base64.RawURLEncoding.EncodeToString(public),
		"device_sig": base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, append([]byte("nats-iam-broker/device/v1\n"), nonce...))),
	})
	return string(data)
}

func TestSlowDeviceRegistryDoesNotBlockOtherProvider(t *testing.T) {
	cluster := SetupTestCluster(t)
	deviceIDP, otherIDP := SetupMockOIDC(t), SetupMockOIDC(t)
	minter, err := nats.Connect(cluster.URL, nats.UserCredentials(cluster.MintAccount.Users["minter"].CredsFile))
	require.NoError(t, err)
	t.Cleanup(minter.Close)
	const prefix = "test.registry"
	registry, err := minter.SubscribeSync(prefix + ".STREAM.MSG.GET.KV_DEVICES")
	require.NoError(t, err)
	require.NoError(t, minter.Flush())

	setupBroker(t, cluster, deviceIDP, func(files []string) {
		idps := fmt.Sprintf(`idp:
  - key: devices
    issuer_url: %q
    client_id: mockclientid
    user_projection:
      name: 'idp.key + ":" + id_token.sub'
      max_claims_age: 1h
      device:
        required: true
        registry:
          bucket: DEVICES
          api_prefix: %q
          timeout: 2s
  - key: other
    issuer_url: %q
    client_id: mockclientid
`, deviceIDP.IssuerURL, prefix, otherIDP.IssuerURL)
		require.NoError(t, os.WriteFile(files[1], []byte(idps), 0o600))
	})
	sentinel := nats.UserCredentials(cluster.MintAccount.Users["nobody"].CredsFile)
	deviceTokenJWT := deviceIDP.MintIDToken(map[string]interface{}{"sub": "alice", "aud": "mockclientid"})
	otherTokenJWT := otherIDP.MintIDToken(map[string]interface{}{"sub": "bob", "aud": "mockclientid"})
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	proof := func(o *nats.Options) error {
		var raw string
		signSentinel := o.SignatureCB
		o.SignatureCB = func(nonce []byte) ([]byte, error) {
			raw = deviceToken(deviceTokenJWT, public, private, nonce)
			return signSentinel(nonce)
		}
		return nats.TokenHandler(func() string { return raw })(o)
	}

	deviceDone := make(chan struct{})
	var deviceErr error
	go func() {
		defer close(deviceDone)
		var nc *nats.Conn
		nc, deviceErr = nats.Connect(cluster.URL, sentinel, proof, nats.NoReconnect(), nats.Timeout(3*time.Second))
		if nc != nil {
			nc.Close()
		}
	}()
	t.Cleanup(func() {
		select {
		case <-deviceDone:
		case <-time.After(4 * time.Second):
			t.Error("device login did not finish")
		}
	})

	// Wait for the real registry request and leave it unanswered while another
	// provider connects. A serial handler admits it only after registry timeout.
	pending, err := registry.NextMsg(time.Second)
	require.NoError(t, err)
	other, err := nats.Connect(cluster.URL, sentinel, nats.Token(otherTokenJWT), nats.NoReconnect(), nats.Timeout(time.Second))
	require.NoError(t, err, "login without a registry must finish while the registry read is pending")
	other.Close()
	select {
	case <-deviceDone:
		t.Fatal("device login finished before the unrelated login")
	default:
	}
	require.NoError(t, pending.Respond([]byte(`{"error":{"err_code":10059}}`)))
	select {
	case <-deviceDone:
		require.ErrorContains(t, deviceErr, "Authorization Violation")
	case <-time.After(time.Second):
		t.Fatal("device login did not finish after the registry error")
	}
}
