package auth

import (
	"errors"
	"fmt"
	"strings"
	"time"

	sharedauth "core/shared/authmodel"
	"core/shared/config"

	"github.com/google/uuid"
)

var (
	ErrAuthNotConfigured     = sharedauth.ErrAuthNotConfigured
	ErrInvalidAuthMethod     = sharedauth.ErrInvalidAuthMethod
	ErrOAuthRefreshFailed    = sharedauth.ErrOAuthRefreshFailed
	ErrDeviceCodeUnsupported = sharedauth.ErrDeviceCodeUnsupported
	ErrUsageSignInRequired   = errors.New("usage sign-in is required")
)

type State struct {
	Connections        map[config.ConnectionID]OAuthMethod     `json:"connections"`
	UsageConnections   map[config.ConnectionID]UsageCredential `json:"usage_connections,omitempty"`
	QwenDeviceClientID *string                                 `json:"qwen_device_client_id,omitempty"`
}

func (s State) Validate() error {
	if s.Connections == nil {
		return errors.New("connection-keyed OAuth store is required; upgrade the server credential file and sign in again")
	}
	for id, credential := range s.Connections {
		if _, err := config.ParseConnectionID(string(id)); err != nil {
			return err
		}
		if err := credential.Validate(); err != nil {
			return fmt.Errorf("connection %s: %w", id, err)
		}
	}
	for id, credential := range s.UsageConnections {
		if _, err := config.ParseConnectionID(string(id)); err != nil {
			return err
		}
		if err := credential.Validate(); err != nil {
			return fmt.Errorf("connection %s usage: %w", id, err)
		}
	}
	if s.QwenDeviceClientID != nil {
		parsed, err := uuid.Parse(*s.QwenDeviceClientID)
		if err != nil || parsed.Version() != 4 {
			return fmt.Errorf("qwen device client ID must be a UUID v4")
		}
	}
	return nil
}

type OAuthMethod = sharedauth.OAuthMethod

// UsageCredential is an auxiliary subscription-usage token. Providers using it
// have no refresh token, so expiry always requires a new sign-in.
type UsageCredential struct {
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func (c UsageCredential) Validate() error {
	if strings.TrimSpace(c.AccessToken) == "" {
		return fmt.Errorf("%w: usage access token is empty", ErrInvalidAuthMethod)
	}
	if c.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: usage token expiry is required", ErrInvalidAuthMethod)
	}
	return nil
}

func EmptyState() State {
	return State{Connections: make(map[config.ConnectionID]OAuthMethod)}
}
