package broker

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/jr200-labs/nats-iam-broker/internal/metrics"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go/micro"
	"github.com/nats-io/nkeys"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func init() {
	otel.SetTextMapPropagator(propagation.TraceContext{})
}

func TestExtractTraceContext(t *testing.T) {
	a := &AuthService{ctx: &Context{Options: &Options{}}}

	t.Run("valid JSON with traceparent", func(t *testing.T) {
		tp := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
		tokenReq := TokenRequest{
			IDToken:     "some-jwt",
			Traceparent: tp,
		}
		raw, _ := json.Marshal(tokenReq)

		rc := &jwt.AuthorizationRequestClaims{}
		rc.ConnectOptions.Token = string(raw)

		ctx := a.extractTraceContext(rc)
		sc := trace.SpanContextFromContext(ctx)
		if !sc.IsValid() {
			t.Fatal("expected valid span context")
		}
		if sc.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Errorf("unexpected trace ID: %s", sc.TraceID())
		}
	})

	t.Run("valid JSON without traceparent", func(t *testing.T) {
		tokenReq := TokenRequest{IDToken: "some-jwt"}
		raw, _ := json.Marshal(tokenReq)

		rc := &jwt.AuthorizationRequestClaims{}
		rc.ConnectOptions.Token = string(raw)

		ctx := a.extractTraceContext(rc)
		sc := trace.SpanContextFromContext(ctx)
		if sc.IsValid() {
			t.Error("expected invalid span context when no traceparent")
		}
	})

	t.Run("raw JWT string (non-JSON)", func(t *testing.T) {
		rc := &jwt.AuthorizationRequestClaims{}
		rc.ConnectOptions.Token = "eyJhbGciOiJSUzI1NiJ9.payload.sig"

		ctx := a.extractTraceContext(rc)
		sc := trace.SpanContextFromContext(ctx)
		if sc.IsValid() {
			t.Error("expected invalid span context from raw JWT")
		}
	})

	t.Run("empty token and password", func(t *testing.T) {
		rc := &jwt.AuthorizationRequestClaims{}

		ctx := a.extractTraceContext(rc)
		sc := trace.SpanContextFromContext(ctx)
		if sc.IsValid() {
			t.Error("expected invalid span context from empty fields")
		}
	})

	t.Run("traceparent in password field", func(t *testing.T) {
		tp := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
		tokenReq := TokenRequest{
			IDToken:     "some-jwt",
			Traceparent: tp,
		}
		raw, _ := json.Marshal(tokenReq)

		rc := &jwt.AuthorizationRequestClaims{}
		rc.ConnectOptions.Password = string(raw)

		ctx := a.extractTraceContext(rc)
		sc := trace.SpanContextFromContext(ctx)
		if !sc.IsValid() {
			t.Fatal("expected valid span context from password field")
		}
	})
}

func TestValidateAndSign(t *testing.T) {
	// Helper function to create fresh key pairs for each test
	createKeyPairs := func() (nkeys.KeyPair, nkeys.KeyPair, string, string) {
		accountKP, err := nkeys.CreateAccount()
		if err != nil {
			t.Fatalf("Failed to create account key pair: %v", err)
		}
		if accountKP == nil {
			t.Fatal("Created account key pair is nil")
		}

		userKP, err := nkeys.CreateUser()
		if err != nil {
			t.Fatalf("Failed to create user key pair: %v", err)
		}
		if userKP == nil {
			t.Fatal("Created user key pair is nil")
		}

		userPub, err := userKP.PublicKey()
		if err != nil {
			t.Fatalf("Failed to get user public key: %v", err)
		}
		if userPub == "" {
			t.Fatal("User public key is empty")
		}

		accountPub, err := accountKP.PublicKey()
		if err != nil {
			t.Fatalf("Failed to get account public key: %v", err)
		}
		if accountPub == "" {
			t.Fatal("Account public key is empty")
		}

		return accountKP, userKP, accountPub, userPub
	}

	type args struct {
		claims      *jwt.UserClaims
		kp          nkeys.KeyPair
		accountInfo *UserAccountInfo
	}
	tests := []struct {
		name    string
		args    args
		want    string
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid user claims",
			args: func() args {
				accountKP, userKP, accountPub, userPub := createKeyPairs()
				defer userKP.Wipe()
				claims := jwt.NewUserClaims(userPub)
				claims.Name = "Test User"
				claims.IssuerAccount = accountPub
				return args{
					claims:      claims,
					kp:          accountKP,
					accountInfo: nil,
				}
			}(),
			want:    "",
			wantErr: false,
		},
		{
			name: "nil claims",
			args: func() args {
				accountKP, _, _, _ := createKeyPairs()
				return args{
					claims:      nil,
					kp:          accountKP,
					accountInfo: nil,
				}
			}(),
			want:    "",
			wantErr: true,
			errMsg:  "claims cannot be nil",
		},
		{
			name: "nil keypair",
			args: func() args {
				accountKP, userKP, accountPub, userPub := createKeyPairs()
				defer accountKP.Wipe()
				defer userKP.Wipe()
				claims := jwt.NewUserClaims(userPub)
				claims.Name = "Test User"
				claims.IssuerAccount = accountPub
				return args{
					claims:      claims,
					kp:          nil,
					accountInfo: nil,
				}
			}(),
			want:    "",
			wantErr: true,
			errMsg:  "keypair cannot be nil",
		},
		{
			name: "empty subject",
			args: func() args {
				accountKP, _, accountPub, _ := createKeyPairs()
				claims := &jwt.UserClaims{}
				claims.Subject = ""
				claims.Name = "Test User"
				claims.IssuerAccount = accountPub
				return args{
					claims:      claims,
					kp:          accountKP,
					accountInfo: nil,
				}
			}(),
			want:    "",
			wantErr: true,
		},
		{
			name: "invalid issuer account",
			args: func() args {
				_, userKP, _, userPub := createKeyPairs()
				defer userKP.Wipe()
				claims := jwt.NewUserClaims(userPub)
				claims.Name = "Test User"
				claims.IssuerAccount = "invalid_account"
				return args{
					claims: claims,
					kp: func() nkeys.KeyPair {
						accountKP, _, _, _ := createKeyPairs()
						return accountKP
					}(),
					accountInfo: nil,
				}
			}(),
			want:    "",
			wantErr: true,
		},
		{
			name: "mismatched issuer and signing key",
			args: func() args {
				accountKP1, userKP, accountPub1, userPub := createKeyPairs()
				defer userKP.Wipe()

				claims := jwt.NewUserClaims(userPub)
				claims.Name = "Test User"
				claims.IssuerAccount = accountPub1

				accountKP2, _, _, _ := createKeyPairs()
				defer accountKP1.Wipe()

				return args{
					claims:      claims,
					kp:          accountKP2,
					accountInfo: nil,
				}
			}(),
			want:    "",
			wantErr: true,
		},
		{
			name: "invalid user public key format",
			args: func() args {
				accountKP, _, accountPub, _ := createKeyPairs()
				claims := jwt.NewUserClaims("invalid_user_key")
				claims.Name = "Test User"
				claims.IssuerAccount = accountPub
				return args{
					claims:      claims,
					kp:          accountKP,
					accountInfo: nil,
				}
			}(),
			want:    "",
			wantErr: true,
		},
		{
			name: "valid with account signing key",
			args: func() args {
				// Create account keypair and user keypair
				accountKP, userKP, accountPub, userPub := createKeyPairs()
				defer userKP.Wipe()
				defer accountKP.Wipe()

				// Create a separate signing keypair
				signingKP, err := nkeys.CreateAccount()
				if err != nil {
					t.Fatalf("Failed to create signing key pair: %v", err)
				}

				// Create user claims with account as issuer
				claims := jwt.NewUserClaims(userPub)
				claims.Name = "Test User"
				claims.IssuerAccount = accountPub

				// Create a UserAccountInfo with the signing key
				accountInfo := &UserAccountInfo{
					Name:      "TestAccount",
					PublicKey: accountPub,
					SigningNKey: NKey{
						KeyPair: signingKP,
					},
				}

				return args{
					claims:      claims,
					kp:          signingKP, // Use signing key instead of account key
					accountInfo: accountInfo,
				}
			}(),
			want:    "",
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateAndSign(tt.args.claims, tt.args.kp, tt.args.accountInfo)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateAndSign() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && got == "" {
				t.Error("ValidateAndSign() returned empty JWT for valid claims")
				return
			}
			if !tt.wantErr {
				// Verify the JWT can be decoded
				_, err = jwt.DecodeUserClaims(got)
				if err != nil {
					t.Errorf("Failed to decode generated JWT: %v", err)
					return
				}
			}
			if tt.wantErr && got != tt.want {
				t.Errorf("ValidateAndSign() = %v, want %v", got, tt.want)
			}

			// Clean up the key pair after each test
			if tt.args.kp != nil {
				tt.args.kp.Wipe()
			}
		})
	}
}

func TestAuthServiceCapacityAndShutdown(t *testing.T) {
	for _, name := range []string{"with metrics", "without metrics"} {
		t.Run(name, func(t *testing.T) {
			nc := connectDeviceTestNATS(t)
			issuer, err := nkeys.CreateAccount()
			require.NoError(t, err)
			issuerID, err := issuer.PublicKey()
			require.NoError(t, err)
			user, err := nkeys.CreateUser()
			require.NoError(t, err)
			userID, err := user.PublicKey()
			require.NoError(t, err)
			server, err := nkeys.CreateServer()
			require.NoError(t, err)
			serverID, err := server.PublicKey()
			require.NoError(t, err)
			request := jwt.NewAuthorizationRequestClaims(issuerID)
			request.UserNkey = userID
			request.Server.ID = serverID
			raw, err := request.Encode(server)
			require.NoError(t, err)

			core, logs := observer.New(zap.WarnLevel)
			t.Cleanup(zap.ReplaceGlobals(zap.New(core)))
			var m *metrics.Metrics
			if name == "with metrics" {
				m = metrics.NewWithRegisterer(prometheus.NewRegistry())
			}
			entered := make(chan struct{}, maxConcurrentAuthRequests+1)
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			auth := NewAuthService(NewServerContext(nil), issuer, nil,
				func(_ context.Context, request *jwt.AuthorizationRequestClaims) (*jwt.UserClaims, nkeys.KeyPair, *UserAccountInfo, error) {
					entered <- struct{}{}
					<-release
					claims := jwt.NewUserClaims(request.UserNkey)
					claims.IssuerAccount = issuerID
					return claims, issuer, nil, nil
				}, m)
			const subject = "test.auth"
			_, err = micro.AddService(nc, micro.Config{
				Name: "test-auth", Version: "1.0.0",
				Endpoint: &micro.EndpointConfig{Subject: subject, Handler: micro.HandlerFunc(func(req micro.Request) {
					auth.handle(t.Context(), nc, req)
				})},
			})
			require.NoError(t, err)
			t.Cleanup(func() {
				unblock()
				auth.stop()
			})
			inbox := nc.NewRespInbox()
			replies, err := nc.SubscribeSync(inbox)
			require.NoError(t, err)
			require.NoError(t, nc.Flush())
			send := func() {
				t.Helper()
				require.NoError(t, nc.PublishRequest(subject, inbox, []byte(raw)))
			}
			awaitWorker := func() {
				t.Helper()
				select {
				case <-entered:
				case <-time.After(time.Second):
					t.Fatal("auth worker did not start")
				}
			}
			assertRefused := func() {
				t.Helper()
				resp, err := nc.Request(subject, []byte(raw), time.Second)
				require.NoError(t, err)
				require.Equal(t, "503", resp.Header.Get(micro.ErrorCodeHeader))
			}
			assertSuccess := func() {
				t.Helper()
				msg, err := replies.NextMsg(time.Second)
				require.NoError(t, err)
				resp, err := jwt.DecodeAuthorizationResponseClaims(string(msg.Data))
				require.NoError(t, err)
				require.Empty(t, resp.Error)
				require.NotEmpty(t, resp.Jwt)
			}
			for range 32 {
				send()
				awaitWorker()
			}

			assertRefused()
			assertRefused()
			if m != nil {
				require.Equal(t, 2.0, deviceCounterValue(t, m.RequestErrors.WithLabelValues(metrics.StageOverload)))
				require.Equal(t, 2.0, deviceCounterValue(t, m.AuthRequestsTotal.WithLabelValues(metrics.StatusError)))
				var duration dto.Metric
				histogram := m.AuthRequestDuration.WithLabelValues(metrics.StatusError).(prometheus.Metric)
				require.NoError(t, histogram.Write(&duration))
				require.Equal(t, uint64(2), duration.GetHistogram().GetSampleCount())
			}
			require.Equal(t, 1, logs.FilterMessage("auth request refused at concurrency limit").Len())

			freeOneSlot := func() {
				t.Helper()
				release <- struct{}{}
				assertSuccess()
				require.Eventually(t, func() bool {
					auth.mu.Lock()
					defer auth.mu.Unlock()
					return auth.inFlight == 31
				}, time.Second, time.Millisecond)
			}
			freeOneSlot()
			send()
			awaitWorker()

			stopDone := make(chan struct{})
			go func() {
				auth.stop()
				close(stopDone)
			}()
			require.Eventually(t, func() bool {
				auth.mu.Lock()
				defer auth.mu.Unlock()
				return auth.stopping
			}, time.Second, time.Millisecond)
			select {
			case <-stopDone:
				t.Fatal("stop returned while requests were still running")
			default:
			}
			freeOneSlot()
			assertRefused()
			unblock()
			for range 31 {
				assertSuccess()
			}
			select {
			case <-stopDone:
			case <-time.After(time.Second):
				t.Fatal("stop did not return after the workers finished")
			}
			assertRefused()
			if m != nil {
				require.Equal(t, 2.0, deviceCounterValue(t, m.RequestErrors.WithLabelValues(metrics.StageOverload)))
			}
		})
	}
}
