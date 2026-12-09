package payload

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
)

type LaunchPayload struct {
	ResourceID   string                 `json:"resourceId"`
	ResourceType string                 `json:"resourceType"`
	Method       string                 `json:"method"`
	Target       string                 `json:"target"`
	Command      string                 `json:"command,omitempty"`
	URL          string                 `json:"url,omitempty"`
	Metadata     map[string]interface{} `json:"metadata"`
}

func DecodeProtocolURI(raw string) (LaunchPayload, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return LaunchPayload{}, fmt.Errorf("parse launcher uri: %w", err)
	}
	if !strings.EqualFold(parsed.Scheme, "access-workspace") {
		return LaunchPayload{}, fmt.Errorf("unsupported scheme %q", parsed.Scheme)
	}
	if parsed.Host != "launch" {
		return LaunchPayload{}, fmt.Errorf("unsupported launcher action %q", parsed.Host)
	}
	encoded := parsed.Query().Get("payload")
	if strings.TrimSpace(encoded) == "" {
		return LaunchPayload{}, fmt.Errorf("launcher uri does not include payload")
	}
	return DecodePayload(encoded)
}

func DecodePayload(encoded string) (LaunchPayload, error) {
	normalized := strings.TrimSpace(encoded)
	normalized = strings.ReplaceAll(normalized, "-", "+")
	normalized = strings.ReplaceAll(normalized, "_", "/")
	switch len(normalized) % 4 {
	case 2:
		normalized += "=="
	case 3:
		normalized += "="
	}

	bytes, err := base64.StdEncoding.DecodeString(normalized)
	if err != nil {
		return LaunchPayload{}, fmt.Errorf("decode payload bytes: %w", err)
	}

	var payload LaunchPayload
	if err := json.Unmarshal(bytes, &payload); err != nil {
		return LaunchPayload{}, fmt.Errorf("decode payload json: %w", err)
	}
	if payload.ResourceType == "" {
		return LaunchPayload{}, fmt.Errorf("payload is missing resourceType")
	}
	if payload.Target == "" && payload.URL == "" {
		return LaunchPayload{}, fmt.Errorf("payload is missing target")
	}
	if payload.Metadata == nil {
		payload.Metadata = map[string]interface{}{}
	}
	return payload, nil
}

func DecodePayloadFile(path string) (LaunchPayload, error) {
	bytes, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return LaunchPayload{}, fmt.Errorf("read payload file: %w", err)
	}

	var payload LaunchPayload
	if err := json.Unmarshal(bytes, &payload); err != nil {
		return LaunchPayload{}, fmt.Errorf("decode payload file json: %w", err)
	}
	if payload.ResourceType == "" {
		return LaunchPayload{}, fmt.Errorf("payload is missing resourceType")
	}
	if payload.Target == "" && payload.URL == "" {
		return LaunchPayload{}, fmt.Errorf("payload is missing target")
	}
	if payload.Metadata == nil {
		payload.Metadata = map[string]interface{}{}
	}
	return payload, nil
}

func MetadataString(metadata map[string]interface{}, key string) string {
	value, ok := metadata[key]
	if !ok {
		return ""
	}
	text, ok := value.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(text)
}

// MetadataSecret returns a metadata value verbatim. Unlike MetadataString it
// must never trim: a password may legitimately begin or end with whitespace
// (and a Key Vault secret often carries a trailing newline), so trimming turns
// a correct credential into a failed logon that looks like a wrong password.
func MetadataSecret(metadata map[string]interface{}, key string) string {
	value, ok := metadata[key]
	if !ok {
		return ""
	}
	text, ok := value.(string)
	if !ok {
		return ""
	}
	return text
}

// MetadataStrings returns a metadata value that is a list of strings, each as
// it was sent. Anything else, including a list with another kind of element,
// gives nil.
func MetadataStrings(metadata map[string]interface{}, key string) []string {
	items, ok := metadata[key].([]interface{})
	if !ok {
		return nil
	}
	values := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil
		}
		values = append(values, text)
	}
	return values
}

func MetadataBool(metadata map[string]interface{}, key string) bool {
	value, ok := metadata[key]
	if !ok {
		return false
	}
	boolean, ok := value.(bool)
	return ok && boolean
}
