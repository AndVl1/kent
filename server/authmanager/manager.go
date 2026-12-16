package auth

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"core/shared/config"

	"github.com/google/uuid"
)

type Manager struct {
	mutationMu sync.Mutex
	store      Store
	refreshers map[config.ConnectionProtocol]*OAuthRefresher
	now        func() time.Time
}

func NewManager(store Store, refreshers map[config.ConnectionProtocol]*OAuthRefresher) *Manager {
	return newManager(store, refreshers, time.Now)
}

func newManager(store Store, refreshers map[config.ConnectionProtocol]*OAuthRefresher, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	return &Manager{store: store, refreshers: maps.Clone(refreshers), now: now}
}

// Load observes persisted credentials without refreshing or waiting for a
// network exchange owned by a concurrent mutation.
func (m *Manager) Load(ctx context.Context) (State, error) {
	if m.store == nil {
		return EmptyState(), nil
	}
	state, err := m.store.Load(ctx)
	if err != nil {
		return State{}, err
	}
	return state, state.Validate()
}

func (m *Manager) SaveOAuth(ctx context.Context, id config.ConnectionID, credential OAuthMethod) error {
	if _, err := config.ParseConnectionID(string(id)); err != nil {
		return err
	}
	if err := credential.Validate(); err != nil {
		return err
	}
	m.mutationMu.Lock()
	defer m.mutationMu.Unlock()
	state, err := m.Load(ctx)
	if err != nil {
		return err
	}
	return m.save(ctx, state, id, credential)
}

func (m *Manager) RemoveOAuth(ctx context.Context, id config.ConnectionID) error {
	if _, err := config.ParseConnectionID(string(id)); err != nil {
		return err
	}
	m.mutationMu.Lock()
	defer m.mutationMu.Unlock()
	state, err := m.Load(ctx)
	if err != nil {
		return err
	}
	if _, present := state.Connections[id]; !present {
		return nil
	}
	if m.store == nil {
		return errors.New("OAuth credential store is required")
	}
	delete(state.Connections, id)
	return m.store.Save(ctx, state)
}

func (m *Manager) CurrentOAuth(ctx context.Context, id config.ConnectionID, protocol config.ConnectionProtocol) (OAuthMethod, error) {
	if _, err := config.ParseConnectionID(string(id)); err != nil {
		return OAuthMethod{}, err
	}
	m.mutationMu.Lock()
	defer m.mutationMu.Unlock()
	state, err := m.Load(ctx)
	if err != nil {
		return OAuthMethod{}, err
	}
	credential, present := state.Connections[id]
	if !present {
		return OAuthMethod{}, fmt.Errorf("connection %s: %w; sign in to this connection", id, ErrAuthNotConfigured)
	}
	if m.refreshers == nil {
		return credential, nil
	}
	refresher, present := m.refreshers[protocol]
	if !present || refresher == nil {
		return OAuthMethod{}, fmt.Errorf("connection %s has no OAuth refresher for protocol %s", id, protocol)
	}
	updated, refreshed, err := refresher.MaybeRefresh(ctx, credential)
	if err != nil {
		return OAuthMethod{}, fmt.Errorf("connection %s: %w", id, err)
	}
	if !refreshed {
		return credential, nil
	}
	if err := updated.Validate(); err != nil {
		return OAuthMethod{}, err
	}
	if err := m.save(ctx, state, id, updated); err != nil {
		return OAuthMethod{}, err
	}
	return updated, nil
}

func (m *Manager) QwenDeviceClientID(ctx context.Context) (string, error) {
	m.mutationMu.Lock()
	defer m.mutationMu.Unlock()
	state, err := m.Load(ctx)
	if err != nil {
		return "", err
	}
	if state.QwenDeviceClientID != nil {
		return *state.QwenDeviceClientID, nil
	}
	if m.store == nil {
		return "", errors.New("OAuth credential store is required")
	}
	generated := uuid.NewString()
	state.QwenDeviceClientID = &generated
	if err := m.store.Save(ctx, state); err != nil {
		return "", err
	}
	return generated, nil
}

func (m *Manager) SaveUsageCredential(ctx context.Context, id config.ConnectionID, credential UsageCredential) error {
	if _, err := config.ParseConnectionID(string(id)); err != nil {
		return err
	}
	if err := credential.Validate(); err != nil {
		return err
	}
	m.mutationMu.Lock()
	defer m.mutationMu.Unlock()
	state, err := m.Load(ctx)
	if err != nil {
		return err
	}
	if m.store == nil {
		return errors.New("OAuth credential store is required")
	}
	if state.UsageConnections == nil {
		state.UsageConnections = make(map[config.ConnectionID]UsageCredential)
	}
	state.UsageConnections[id] = credential
	return m.store.Save(ctx, state)
}

// UsageCredential observes an auxiliary usage token without refreshing or
// contacting the provider; missing and expired tokens require a new sign-in.
func (m *Manager) UsageCredential(ctx context.Context, id config.ConnectionID) (UsageCredential, error) {
	if _, err := config.ParseConnectionID(string(id)); err != nil {
		return UsageCredential{}, err
	}
	state, err := m.Load(ctx)
	if err != nil {
		return UsageCredential{}, err
	}
	credential, present := state.UsageConnections[id]
	if !present {
		return UsageCredential{}, fmt.Errorf("connection %s: %w", id, ErrUsageSignInRequired)
	}
	if !credential.ExpiresAt.After(m.now().UTC()) {
		return UsageCredential{}, fmt.Errorf("connection %s: %w; token expired", id, ErrUsageSignInRequired)
	}
	return credential, nil
}

func (m *Manager) RemoveUsageCredential(ctx context.Context, id config.ConnectionID) error {
	if _, err := config.ParseConnectionID(string(id)); err != nil {
		return err
	}
	m.mutationMu.Lock()
	defer m.mutationMu.Unlock()
	state, err := m.Load(ctx)
	if err != nil {
		return err
	}
	if _, present := state.UsageConnections[id]; !present {
		return nil
	}
	if m.store == nil {
		return errors.New("OAuth credential store is required")
	}
	delete(state.UsageConnections, id)
	return m.store.Save(ctx, state)
}

func (m *Manager) save(ctx context.Context, state State, id config.ConnectionID, credential OAuthMethod) error {
	if m.store == nil {
		return errors.New("OAuth credential store is required")
	}
	state.Connections[id] = credential
	return m.store.Save(ctx, state)
}
