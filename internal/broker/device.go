package broker

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	deviceProofPrefix = "nats-iam-broker/device/v1\n"
	deviceDigestChars = 32

	deviceNew      = "new"
	devicePending  = "pending"
	deviceEnrolled = "enrolled"
	deviceRevoked  = "revoked"
)

func deviceRefusal(kind, reason string) *ProjectionError {
	refusal := projectionError(kind, "device")
	refusal.Namespace = "device"
	refusal.Reason = reason
	return refusal
}

func proveDevice(key, sig, nonce string) (id string, refusal *ProjectionError) {
	if key == "" && sig == "" {
		return "", nil
	}
	if key == "" || sig == "" {
		return "", deviceRefusal("DeviceMalformed", "one_field")
	}
	if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(sig, "\r\n") {
		return "", deviceRefusal("DeviceMalformed", "encoding")
	}
	encoding := base64.RawURLEncoding.Strict()
	publicKey, keyErr := encoding.DecodeString(key)
	signature, sigErr := encoding.DecodeString(sig)
	switch {
	case keyErr != nil || sigErr != nil:
		return "", deviceRefusal("DeviceMalformed", "encoding")
	case len(publicKey) != ed25519.PublicKeySize:
		return "", deviceRefusal("DeviceMalformed", "key_length")
	case len(signature) != ed25519.SignatureSize:
		return "", deviceRefusal("DeviceMalformed", "sig_length")
	case nonce == "":
		return "", deviceRefusal("DeviceUnproven", "no_nonce")
	case !ed25519.Verify(publicKey, []byte(deviceProofPrefix+nonce), signature):
		return "", deviceRefusal("DeviceUnproven", "signature")
	}
	return sha256Hex(string(publicKey))[:deviceDigestChars], nil
}

func registryKey(name, id string) string {
	return sha256Hex(name)[:deviceDigestChars] + "." + id
}

func (r *DeviceRegistry) requestSubject() string {
	return r.APIPrefix + ".STREAM.MSG.GET.KV_" + r.Bucket
}

func readDeviceStatus(ctx context.Context, nc *nats.Conn, registry *DeviceRegistry, name, id string) (status string, refusal *ProjectionError, elapsed time.Duration) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, registry.Timeout.Duration)
	defer cancel()

	// STREAM.MSG.GET is answered by the leader. Direct gets can read replicas.
	lastBySubject := "$KV." + registry.Bucket + "." + registryKey(name, id)
	body := []byte(`{"last_by_subj":"` + lastBySubject + `"}`)
	msg, err := nc.RequestWithContext(ctx, registry.requestSubject(), body)
	switch {
	case errors.Is(err, nats.ErrNoResponders):
		return "unavailable", deviceRefusal("RegistryUnavailable", "no_responders"), time.Since(start)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.Is(err, nats.ErrTimeout):
		return "unavailable", deviceRefusal("RegistryUnavailable", "timeout"), time.Since(start)
	case err != nil:
		return "unavailable", deviceRefusal("RegistryUnavailable", "jetstream_error"), time.Since(start)
	}
	status, refusal = decodeDeviceStatus(msg.Data)
	return status, refusal, time.Since(start)
}

func decodeDeviceStatus(data []byte) (string, *ProjectionError) {
	var response struct {
		Error   *nats.APIError `json:"error"`
		Message *struct {
			Header []byte `json:"hdrs"`
			Data   []byte `json:"data"`
		} `json:"message"`
	}
	if err := json.Unmarshal(data, &response); err != nil || (response.Message == nil) == (response.Error == nil) {
		return "malformed", deviceRefusal("RegistryMalformed", "response")
	}
	if response.Error != nil {
		if response.Error.ErrorCode == nats.JSErrCodeMessageNotFound {
			return deviceNew, nil
		}
		refusal := deviceRefusal("RegistryUnavailable", "jetstream_error")
		refusal.Found = strconv.Itoa(int(response.Error.ErrorCode))
		return "unavailable", refusal
	}
	if len(response.Message.Header) > 0 {
		header, err := nats.DecodeHeadersMsg(response.Message.Header)
		if err != nil {
			return "malformed", deviceRefusal("RegistryMalformed", "response")
		}
		switch header.Get("KV-Operation") {
		case "DEL", "PURGE":
			return deviceNew, nil
		}
	}
	if !json.Valid(response.Message.Data) {
		return "malformed", deviceRefusal("RegistryMalformed", "not_json")
	}
	var record struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(response.Message.Data, &record); err != nil {
		return "malformed", deviceRefusal("RegistryMalformed", "status")
	}
	switch record.Status {
	case devicePending, deviceEnrolled:
		return record.Status, nil
	case deviceRevoked:
		return deviceRevoked, deviceRefusal("DeviceRevoked", deviceRevoked)
	default:
		return "malformed", deviceRefusal("RegistryMalformed", "status")
	}
}
