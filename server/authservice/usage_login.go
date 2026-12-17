package authservice

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"core/server/authmanager"
	"core/shared/config"
	authpb "core/shared/protoapi/gen/kent/api/auth"
	"core/shared/serverapi"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type pendingUsageLogin struct {
	mu            sync.Mutex
	connectionID  config.ConnectionID
	loginID       string
	clientID      string
	authorization auth.QwenDeviceAuthorization
	pollInterval  time.Duration
	expiresAt     time.Time
	// state is guarded by mu and only ever moves from PENDING to a terminal state.
	state authpb.UsageLoginState
}

func (s *BootstrapService) currentTime() time.Time {
	if s.now == nil {
		return time.Now().UTC()
	}
	return s.now().UTC()
}

// qwenUsageConnection validates that the connection exists and configures the
// API-key Responses usage source that owns a Qwen Cloud device sign-in.
func (s *BootstrapService) qwenUsageConnection(id config.ConnectionID) (config.ProviderConnection, error) {
	if _, err := config.ParseConnectionID(string(id)); err != nil {
		return config.ProviderConnection{}, err
	}
	app, err := s.connections.loadGlobal(config.LoadOptions{ConfigRoot: s.connections.root})
	if err != nil {
		return config.ProviderConnection{}, err
	}
	definition, present := app.Settings.Connections[id]
	if !present {
		return config.ProviderConnection{}, serverapi.NewConnectionFailure(
			authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_FOUND, &id,
		)
	}
	if definition.Protocol != config.ConnectionResponses ||
		definition.Usage == nil || *definition.Usage != config.ConnectionUsageQwenCloud ||
		definition.EnvironmentVariable == nil || strings.TrimSpace(*definition.EnvironmentVariable) == "" {
		return config.ProviderConnection{}, serverapi.NewConnectionFailure(
			authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_SUBSCRIPTION, &id,
		)
	}
	return definition, nil
}

// StartUsageLogin starts a server-owned Qwen Cloud device sign-in for a
// connection. The request context is deliberately ignored: a client
// disconnect stops observation only and never cancels the sign-in.
func (s *BootstrapService) StartUsageLogin(_ context.Context, req *authpb.StartUsageLoginRequest) (*authpb.UsageLoginInstructions, error) {
	connectionID := config.ConnectionID(req.GetConnectionId())
	if _, err := s.qwenUsageConnection(connectionID); err != nil {
		return nil, err
	}
	manager := s.connections.manager
	if manager == nil {
		return nil, serverapi.NewConnectionFailure(
			authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_SIGN_IN_REQUIRED, &connectionID,
		)
	}
	clientID, err := manager.QwenDeviceClientID(s.ctx)
	if err != nil {
		return nil, err
	}
	authorization, err := auth.BeginQwenUsageDeviceFlow(s.ctx, s.oauthOptions.HTTPClient, clientID)
	if err != nil {
		return nil, err
	}
	pollSeconds := int64(authorization.PollInterval / time.Second)
	if pollSeconds <= 0 {
		return nil, errors.New("Qwen device authorization returned a sub-second poll interval")
	}
	entry := &pendingUsageLogin{
		connectionID:  connectionID,
		loginID:       uuid.NewString(),
		clientID:      clientID,
		authorization: authorization,
		pollInterval:  authorization.PollInterval,
		expiresAt:     authorization.ExpiresAt,
		state:         authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING,
	}
	now := s.currentTime()
	s.usageMu.Lock()
	if s.usageLogins == nil {
		s.usageLogins = make(map[config.ConnectionID]*pendingUsageLogin)
	}
	for id, pending := range s.usageLogins {
		if !now.Before(pending.expiresAt) {
			delete(s.usageLogins, id)
		}
	}
	s.usageLogins[connectionID] = entry
	s.usageMu.Unlock()
	return &authpb.UsageLoginInstructions{
		ConnectionId:        string(connectionID),
		LoginId:             entry.loginID,
		VerificationUrl:     authorization.VerificationURL,
		PollIntervalSeconds: pollSeconds,
		ExpiresAt:           timestamppb.New(authorization.ExpiresAt),
	}, nil
}

// PollUsageLogin performs one server-owned poll for a pending device sign-in
// and reports only its state. The stored credential is never returned.
func (s *BootstrapService) PollUsageLogin(_ context.Context, req *authpb.PollUsageLoginRequest) (*authpb.UsageLoginStatus, error) {
	connectionID := config.ConnectionID(req.GetConnectionId())
	if _, err := s.qwenUsageConnection(connectionID); err != nil {
		return nil, err
	}
	loginID := req.GetLoginId()
	s.usageMu.Lock()
	entry := s.usageLogins[connectionID]
	s.usageMu.Unlock()
	if entry == nil || entry.loginID != loginID {
		return nil, usageLoginNotPendingError(connectionID)
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if !s.usageLoginCurrent(connectionID, entry) {
		return nil, usageLoginNotPendingError(connectionID)
	}
	if entry.state != authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING {
		return &authpb.UsageLoginStatus{State: entry.state}, nil
	}
	if !s.currentTime().Before(entry.expiresAt) {
		entry.state = authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED
		return &authpb.UsageLoginStatus{State: entry.state}, nil
	}
	commit := func(ctx context.Context, target config.ConnectionID, credential auth.UsageCredential) error {
		// Replacement and credential commit share usageMu, so a poll that was
		// replaced while its HTTP request was in flight discards its credential
		// instead of overwriting a newer sign-in.
		s.usageMu.Lock()
		defer s.usageMu.Unlock()
		if s.usageLogins[target] != entry {
			return nil
		}
		if s.connections.manager == nil {
			return errors.New("Qwen usage credential store is required")
		}
		return s.connections.manager.SaveUsageCredential(ctx, target, credential)
	}
	result, err := auth.PollQwenUsageDeviceFlow(
		s.ctx, s.oauthOptions.HTTPClient,
		connectionID, entry.clientID, entry.authorization, entry.pollInterval, commit,
	)
	if err != nil {
		return nil, err
	}
	if !s.usageLoginCurrent(connectionID, entry) {
		return nil, usageLoginNotPendingError(connectionID)
	}
	switch result.Status {
	case auth.QwenDevicePollComplete:
		entry.state = authpb.UsageLoginState_USAGE_LOGIN_STATE_COMPLETE
		return &authpb.UsageLoginStatus{State: entry.state}, nil
	case auth.QwenDevicePollDenied:
		entry.state = authpb.UsageLoginState_USAGE_LOGIN_STATE_DENIED
		return &authpb.UsageLoginStatus{State: entry.state}, nil
	case auth.QwenDevicePollExpired:
		entry.state = authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED
		return &authpb.UsageLoginStatus{State: entry.state}, nil
	case auth.QwenDevicePollPending:
		if !s.currentTime().Before(entry.expiresAt) {
			entry.state = authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED
			return &authpb.UsageLoginStatus{State: entry.state}, nil
		}
		return &authpb.UsageLoginStatus{State: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING}, nil
	case auth.QwenDevicePollSlowDown:
		if result.PollInterval > entry.pollInterval {
			entry.pollInterval = result.PollInterval
		}
		if !s.currentTime().Before(entry.expiresAt) {
			entry.state = authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED
			return &authpb.UsageLoginStatus{State: entry.state}, nil
		}
		seconds := int64(entry.pollInterval / time.Second)
		if seconds <= 0 {
			return nil, errors.New("Qwen device token poll returned a sub-second interval")
		}
		return &authpb.UsageLoginStatus{
			State:               authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING,
			PollIntervalSeconds: &seconds,
		}, nil
	default:
		return nil, fmt.Errorf("Qwen device token poll returned unsupported status %q", result.Status)
	}
}

func (s *BootstrapService) usageLoginCurrent(connectionID config.ConnectionID, entry *pendingUsageLogin) bool {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	return s.usageLogins[connectionID] == entry
}

func usageLoginNotPendingError(connectionID config.ConnectionID) error {
	return fmt.Errorf("usage login for connection %q is no longer pending; start a new sign-in", connectionID)
}
