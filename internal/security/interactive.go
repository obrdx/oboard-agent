package security

import (
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	InteractivePrepareTTL  = 60 * time.Second
	InteractiveSignatureV1 = 1
	InteractiveSignatureV2 = 2
	MaxClockSkew           = 30 * time.Second
)

type InteractiveEnvelope struct {
	Type      string `json:"type"`
	ServerID  int64  `json:"server_id"`
	SessionID string `json:"session_id"`
	Nonce     string `json:"nonce"`
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
	Kind      string `json:"kind"`
	Origin    string `json:"origin,omitempty"`
	Cols      int    `json:"cols"`
	Rows      int    `json:"rows"`
	Mode      string `json:"mode,omitempty"`
}

func SignInteractiveEnvelope(secret string, env InteractiveEnvelope) string {
	return sign(secret, canonicalInteractiveEnvelope(env))
}

func VerifyInteractiveEnvelope(secret string, env InteractiveEnvelope, signature string) bool {
	if secret == "" || signature == "" {
		return false
	}
	expected := SignInteractiveEnvelope(secret, env)
	return hmac.Equal([]byte(expected), []byte(signature))
}

func SignInteractiveEnvelopeV2(secret string, env InteractiveEnvelope) string {
	env.Origin = normalizeInteractiveOrigin(env.Origin)
	return sign(secret, canonicalInteractiveEnvelopeV2(env))
}

func VerifyInteractiveEnvelopeV2(secret string, env InteractiveEnvelope, signature string) bool {
	if secret == "" || signature == "" {
		return false
	}
	expected := SignInteractiveEnvelopeV2(secret, env)
	return hmac.Equal([]byte(expected), []byte(signature))
}

func normalizeInteractiveOrigin(origin string) string {
	switch strings.TrimSpace(origin) {
	case "mcp":
		return "mcp"
	default:
		return "human"
	}
}

func canonicalInteractiveEnvelope(env InteractiveEnvelope) string {
	b, _ := json.Marshal(struct {
		Type      string `json:"type"`
		ServerID  int64  `json:"server_id"`
		SessionID string `json:"session_id"`
		Nonce     string `json:"nonce"`
		IssuedAt  string `json:"issued_at"`
		ExpiresAt string `json:"expires_at"`
		Kind      string `json:"kind"`
		Cols      int    `json:"cols"`
		Rows      int    `json:"rows"`
	}{env.Type, env.ServerID, env.SessionID, env.Nonce, env.IssuedAt, env.ExpiresAt, env.Kind, env.Cols, env.Rows})
	return string(b)
}

func canonicalInteractiveEnvelopeV2(env InteractiveEnvelope) string {
	b, _ := json.Marshal(struct {
		Type      string `json:"type"`
		ServerID  int64  `json:"server_id"`
		SessionID string `json:"session_id"`
		Nonce     string `json:"nonce"`
		IssuedAt  string `json:"issued_at"`
		ExpiresAt string `json:"expires_at"`
		Kind      string `json:"kind"`
		Origin    string `json:"origin"`
		Cols      int    `json:"cols"`
		Rows      int    `json:"rows"`
		Mode      string `json:"mode"`
	}{env.Type, env.ServerID, env.SessionID, env.Nonce, env.IssuedAt, env.ExpiresAt, env.Kind, normalizeInteractiveOrigin(env.Origin), env.Cols, env.Rows, strings.TrimSpace(env.Mode)})
	return string(b)
}

func InteractiveProof(secret, sessionID string, serverID int64, nonce, expiresAt string) string {
	payload := fmt.Sprintf("%s|%d|%s|%s", sessionID, serverID, nonce, expiresAt)
	return sign(secret, payload)
}
