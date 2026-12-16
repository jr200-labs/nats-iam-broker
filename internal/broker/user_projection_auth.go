package broker

import (
	"context"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jr200-labs/nats-iam-broker/internal/metrics"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

func projectVerifiedUser(ctx context.Context, nc *nats.Conn, m *metrics.Metrics, rules *UserProjection, claims *IdpJwtClaims, verifier *IdpAndJwtVerifier, token *oidc.IDToken, tokens TokenRequest, request *jwt.AuthorizationRequestClaims) (*NatsUser, error) {
	idp := verifier.config
	identity := VerifiedIdentity{
		IDToken: claims.toMap(), IssuedAt: token.IssuedAt, VerifiedAt: time.Now(),
		IDP: map[string]interface{}{"key": idp.Key, "description": idp.Description, "issuer_url": idp.IssuerURL, "client_id": idp.ClientID},
		Connection: map[string]interface{}{
			"host": request.ClientInformation.Host, "type": request.ClientInformation.Type, "kind": request.ClientInformation.Kind,
			"tls_verified": request.TLS != nil && len(request.TLS.VerifiedChains) > 0,
		},
		Server: map[string]interface{}{"name": request.Server.Name, "cluster": request.Server.Cluster, "tags": []string(request.Server.Tags)},
	}
	// These are the original signed values, irrespective of custom_mapping.
	identity.IDToken["sub"] = token.Subject
	identity.IDToken["iat"] = token.IssuedAt.Unix()
	identity.IDToken["exp"] = token.Expiry.Unix()
	if rules.compiled.reads["userinfo"] {
		if tokens.AccessToken == "" {
			return nil, unavailableUserInfo("no_access_token")
		}
		fetchCtx, cancel := context.WithTimeout(ctx, oidcTimeout)
		defer cancel()
		info, err := verifier.verifier.GetUserInfo(fetchCtx, tokens.AccessToken, token)
		if err != nil || info["sub"] != token.Subject {
			return nil, unavailableUserInfo("fetch_or_subject_check_failed")
		}
		identity.UserInfo = info
	}
	if rules.Device == nil {
		return rules.Project(identity)
	}

	name, err := rules.ProjectName(identity)
	if err != nil {
		return nil, err
	}
	brokerCtx := verifier.verifier.ctx
	logSensitive := brokerCtx.Options.LogSensitive
	id, refusal := verifyDeviceProof(ctx, m, idp.Key, rules.Device.Required, tokens, request.ClientInformation.Nonce, logSensitive)
	if refusal != nil {
		return nil, refusal
	}
	var status string
	if id != "" {
		identity.Device = map[string]interface{}{"id": id}
		if rules.Device.Registry != nil {
			status, refusal = brokerCtx.lookupDeviceStatus(ctx, nc, m, idp.Key, rules.Device.Registry, name, id, logSensitive)
			if refusal != nil {
				return nil, refusal
			}
			identity.Device["status"] = status
		}
	}
	user, err := rules.Project(identity)
	if err != nil {
		return nil, err
	}
	user.deviceID, user.deviceStatus = id, status
	return user, nil
}

func verifyDeviceProof(ctx context.Context, m *metrics.Metrics, idp string, required bool, tokens TokenRequest, nonce string, logSensitive bool) (string, *ProjectionError) {
	_, span := getTracer().Start(ctx, "auth.callout.prove_device")
	defer span.End()
	var id string
	var refusal *ProjectionError
	switch {
	case tokens.deviceKeyPresent != tokens.deviceSigPresent:
		refusal = deviceRefusal("DeviceMalformed", "one_field")
	case tokens.invalidDeviceEncoding:
		refusal = deviceRefusal("DeviceMalformed", "encoding")
	default:
		id, refusal = proveDevice(tokens.DeviceKey, tokens.DeviceSig, nonce)
	}

	var result string
	switch {
	case refusal != nil && refusal.Kind == "DeviceMalformed":
		result = "malformed"
	case refusal != nil:
		result = "unproven"
	case id == "":
		result = "absent"
		if required {
			refusal = deviceRefusal("DeviceMissing", "absent")
		}
	default:
		result = "proven"
	}
	if refusal != nil {
		span.SetStatus(codes.Error, refusal.Kind)
	}
	span.SetAttributes(attribute.String("auth.device.result", result))
	if logSensitive && id != "" {
		span.SetAttributes(attribute.String("auth.device.id", id))
	}
	if m != nil {
		m.DeviceProofsTotal.WithLabelValues(idp, result).Inc()
	}
	return id, refusal
}

func (brokerCtx *Context) lookupDeviceStatus(ctx context.Context, nc *nats.Conn, m *metrics.Metrics, idp string, registry *DeviceRegistry, name, id string, logSensitive bool) (string, *ProjectionError) {
	ctx, span := getTracer().Start(ctx, "auth.callout.device_registry")
	defer span.End()
	var status string
	var refusal *ProjectionError
	select {
	case brokerCtx.registryReads <- struct{}{}:
		defer func() { <-brokerCtx.registryReads }()
		var elapsed time.Duration
		status, refusal, elapsed = readDeviceStatus(ctx, nc, registry, name, id)
		if m != nil {
			m.DeviceRegistryReadDuration.WithLabelValues(idp).Observe(elapsed.Seconds())
		}
	default:
		status, refusal = "unavailable", deviceRefusal("RegistryUnavailable", "busy")
	}
	span.SetAttributes(
		attribute.String("auth.device.status", status),
		attribute.String("messaging.system", "nats"),
		attribute.String("messaging.destination.name", registry.requestSubject()),
	)
	if logSensitive {
		span.SetAttributes(attribute.String("auth.device.id", id))
	}
	if refusal != nil {
		span.SetStatus(codes.Error, refusal.Kind)
	}
	if m != nil {
		m.DeviceRegistryReadsTotal.WithLabelValues(idp, status).Inc()
	}
	return status, refusal
}

func unavailableUserInfo(reason string) *ProjectionError {
	e := projectionError("Unavailable", "userinfo")
	e.Namespace = "userinfo"
	e.Reason = reason
	return e
}
