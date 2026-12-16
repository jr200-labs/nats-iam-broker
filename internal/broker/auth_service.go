package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jr200-labs/nats-iam-broker/internal/metrics"
	"github.com/jr200-labs/nats-iam-broker/internal/tracing"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/micro"
	"github.com/nats-io/nkeys"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
)

const (
	tracerName                = "github.com/jr200-labs/nats-iam-broker"
	maxConcurrentAuthRequests = 32
	overloadWarningInterval   = time.Minute
)

// tracer returns a Tracer from the current global TracerProvider.
// Must not be cached at package init time — Setup() hasn't run yet.
func getTracer() trace.Tracer {
	return otel.Tracer(tracerName)
}

// SigningKeyInfo contains information about what type of key was used to sign
type SigningKeyInfo struct {
	Type      string // "pub_key" or "signing_key"
	PublicKey string
}

type AuthService struct {
	ctx               *Context
	serviceAccountKey nkeys.KeyPair
	encryptionKey     nkeys.KeyPair
	createNewClaimsFn AuthHandler
	metrics           *metrics.Metrics

	mu                  sync.Mutex
	workers             sync.WaitGroup
	inFlight            int
	stopping            bool
	lastOverloadWarning time.Time
}

type AuthHandler func(ctx context.Context, req *jwt.AuthorizationRequestClaims) (*jwt.UserClaims, nkeys.KeyPair, *UserAccountInfo, error)

func NewAuthService(ctx *Context, issuer nkeys.KeyPair, xkey nkeys.KeyPair, handler AuthHandler, m *metrics.Metrics) *AuthService {
	return &AuthService{
		ctx:               ctx,
		serviceAccountKey: issuer,
		encryptionKey:     xkey,
		createNewClaimsFn: handler,
		metrics:           m,
	}
}

// determineSigningKeyType checks if the signing key matches the account directly
// or if it's using the account's authorized signing key
func determineSigningKeyType(claims *jwt.UserClaims, kp nkeys.KeyPair, accountInfo *UserAccountInfo) (*SigningKeyInfo, error) {
	signingPubKey, err := kp.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("failed to get signing key's public key: %v", err)
	}

	// Check if the signing key matches the issuer account directly
	switch {
	case claims.IssuerAccount == signingPubKey:
		zap.L().Debug("signing key matches account public key directly")
		return &SigningKeyInfo{
			Type:      "pub_key",
			PublicKey: signingPubKey,
		}, nil
	case accountInfo != nil && accountInfo.SigningNKey.KeyPair != nil:
		signingNKeyPub, err := accountInfo.SigningNKey.KeyPair.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("failed to get account signing key's public key: %v", err)
		}

		if signingPubKey == signingNKeyPub {
			// The signing key matches the account's authorized signing key
			zap.L().Debug("signing key matches account signing key")
			return &SigningKeyInfo{
				Type:      "signing_key",
				PublicKey: signingNKeyPub,
			}, nil
		}
		return nil, fmt.Errorf("signing key does not match account public key or signing key")
	case accountInfo != nil:
		return nil, fmt.Errorf("account signing key not available and key does not match account public key")
	default:
		return nil, fmt.Errorf("issuer account does not match signing key")
	}
}

func (a *AuthService) handle(ctx context.Context, nc *nats.Conn, inRequest micro.Request) {
	started := time.Now()
	zap.L().Debug("handling request", zap.String("headers", SecureLogKey(inRequest.Headers())))

	var token []byte
	var err error

	xkey := inRequest.Headers().Get("Nats-Server-Xkey")
	if len(xkey) > 0 {
		if a.encryptionKey == nil {
			if a.metrics != nil {
				a.metrics.RequestErrors.WithLabelValues(metrics.StageDecrypt).Inc()
			}
			_ = inRequest.Error("500", "xkey not supported", nil)
			return
		}

		// Decrypt the message.
		token, err = a.encryptionKey.Open(inRequest.Data(), xkey)
		if err != nil {
			if a.metrics != nil {
				a.metrics.RequestErrors.WithLabelValues(metrics.StageDecrypt).Inc()
			}
			_ = inRequest.Error("500", fmt.Sprintf("error decrypting message: %s", err.Error()), nil)
			return
		}
	} else {
		token = inRequest.Data()
	}

	rc, err := jwt.DecodeAuthorizationRequestClaims(string(token))
	if err != nil {
		if a.metrics != nil {
			a.metrics.RequestErrors.WithLabelValues(metrics.StageDecode).Inc()
		}
		zap.L().Error("failed to decode authorization request claims", zap.Error(err))
		_ = inRequest.Error("500", err.Error(), nil)
		return
	}

	a.mu.Lock()
	if a.stopping || a.inFlight >= maxConcurrentAuthRequests {
		atCapacity := !a.stopping
		warn := atCapacity && started.Sub(a.lastOverloadWarning) >= overloadWarningInterval
		if warn {
			a.lastOverloadWarning = started
		}
		a.mu.Unlock()

		if a.metrics != nil {
			a.metrics.AuthRequestsTotal.WithLabelValues(metrics.StatusError).Inc()
			a.metrics.AuthRequestDuration.WithLabelValues(metrics.StatusError).Observe(time.Since(started).Seconds())
			if atCapacity {
				a.metrics.RequestErrors.WithLabelValues(metrics.StageOverload).Inc()
			}
		}
		if warn {
			zap.L().Warn("auth request refused at concurrency limit", zap.Int("limit", maxConcurrentAuthRequests))
		}
		_ = inRequest.Error("503", "authorization service busy", nil)
		return
	}
	a.inFlight++
	a.workers.Add(1)
	a.mu.Unlock()

	// The micro handler inspects the request after Handle returns. Workers
	// publish directly to its reply subject without using the micro request.
	reply := inRequest.Reply()
	go func() {
		defer a.workers.Done()
		defer func() {
			a.mu.Lock()
			a.inFlight--
			a.mu.Unlock()
		}()
		a.authorize(ctx, nc, reply, xkey, rc)
	}()
}

func (a *AuthService) stop() {
	a.mu.Lock()
	a.stopping = true
	a.mu.Unlock()
	a.workers.Wait()
}

func (a *AuthService) authorize(ctx context.Context, nc *nats.Conn, reply, xkey string, rc *jwt.AuthorizationRequestClaims) {
	// Extract trace context from the TokenRequest embedded in ConnectOptions.
	// The client sends a JSON TokenRequest with a traceparent field as the
	// NATS password/token; extractJWT parses this and returns the TokenRequest.
	parent := trace.SpanContextFromContext(a.extractTraceContext(rc))
	if parent.IsValid() {
		ctx = trace.ContextWithRemoteSpanContext(ctx, parent)
	}
	ctx, span := getTracer().Start(ctx, "auth.callout.handle",
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("nats.user_nkey", rc.UserNkey),
			attribute.String("nats.server_id", rc.Server.ID),
		),
	)
	defer span.End()

	userNkey := rc.UserNkey
	serverID := rc.Server.ID

	var sk nkeys.KeyPair
	var accountInfo *UserAccountInfo
	claims, sk, accountInfo, err := a.createNewClaimsFn(ctx, rc)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		span.RecordError(err)
		a.respond(nc, reply, userNkey, serverID, "", xkey, err)
		return
	}

	signedToken, err := ValidateAndSign(claims, sk, accountInfo)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		span.RecordError(err)
		if a.metrics != nil {
			a.metrics.ResponseErrors.WithLabelValues(metrics.StageSign).Inc()
		}
	} else {
		span.SetStatus(codes.Ok, "")
	}
	a.respond(nc, reply, userNkey, serverID, signedToken, xkey, err)
}

// extractTraceContext tries to extract a W3C traceparent from the auth request's
// ConnectOptions (Token or Password field) by parsing it as a TokenRequest JSON.
func (a *AuthService) extractTraceContext(rc *jwt.AuthorizationRequestClaims) context.Context {
	var tokenReq struct {
		Traceparent string `json:"traceparent"`
	}
	raw := rc.ConnectOptions.Token
	if raw == "" {
		raw = rc.ConnectOptions.Password
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &tokenReq); err == nil && tokenReq.Traceparent != "" {
			return tracing.ExtractFromTraceparent(tokenReq.Traceparent)
		}
	}
	return context.Background()
}

func (a *AuthService) respond(nc *nats.Conn, reply, userNKey, serverID, userJwt, xkey string, err error) {
	rc := jwt.NewAuthorizationResponseClaims(userNKey)
	rc.Audience = serverID
	rc.Jwt = userJwt
	if err != nil {
		rc.Error = err.Error()
	}

	zap.L().Debug("signing response with micro-service account")
	token, err := rc.Encode(a.serviceAccountKey)
	if err != nil {
		zap.L().Error("couldn't sign response", zap.Error(err))
		if a.metrics != nil {
			a.metrics.ResponseErrors.WithLabelValues(metrics.StageSign).Inc()
		}
	}

	if a.ctx.Options.LogSensitive {
		zap.L().Debug("minted jwt", zap.String("jwt", userJwt))
	}

	data := []byte(token)

	// Check if encryption is required.
	if xkey != "" {
		zap.L().Debug("xkey encrypting response")
		data, err = a.encryptionKey.Seal(data, xkey)
		if err != nil {
			zap.L().Error("couldn't xkey-encrypt payload", zap.Error(err))
			if a.metrics != nil {
				a.metrics.ResponseErrors.WithLabelValues(metrics.StageEncrypt).Inc()
			}
			_ = nc.Publish(reply, nil)
			return
		}
	}

	_ = nc.Publish(reply, data)
}

func ValidateAndSign(claims *jwt.UserClaims, kp nkeys.KeyPair, accountInfo *UserAccountInfo) (string, error) {
	if claims == nil {
		return "", fmt.Errorf("claims cannot be nil")
	}

	if kp == nil {
		return "", fmt.Errorf("keypair cannot be nil")
	}

	// Use the shared function to determine signing key type
	_, err := determineSigningKeyType(claims, kp, accountInfo)
	if err != nil {
		return "", err
	}

	// Validate other aspects of the claims
	vr := jwt.CreateValidationResults()
	claims.Validate(vr)
	if len(vr.Errors()) > 0 {
		return "", errors.Join(vr.Errors()...)
	}

	return claims.Encode(kp)
}
