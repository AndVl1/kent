package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"core/shared/config"
	"core/shared/textutil"

	"github.com/google/uuid"
)

var managerTestNow = time.Date(2026, time.January, 1, 10, 0, 0, 0, time.UTC)

func TestConnectionRefreshUsesSelectedProvider(t *testing.T) {
	state := EmptyState()
	for _, protocol := range []config.ConnectionProtocol{config.ConnectionChatGPT, config.ConnectionGrokCLIProxy, config.ConnectionGrokOAuthAPI} {
		state.Connections[config.ConnectionID(protocol)] = OAuthMethod{
			AccessToken: string(protocol), RefreshToken: string(protocol),
			Expiry: textutil.Value(managerTestNow.Add(-time.Minute)),
		}
	}
	openAI := NewOAuthRefresher(func() time.Time { return managerTestNow }, time.Minute, func(_ context.Context, method OAuthMethod) (OAuthMethod, error) {
		if method.RefreshToken != string(config.ConnectionChatGPT) {
			t.Fatal("Grok credential reached OpenAI")
		}
		method.AccessToken = "openai-refreshed"
		return method, nil
	})
	grok := NewOAuthRefresher(func() time.Time { return managerTestNow }, time.Minute, func(_ context.Context, method OAuthMethod) (OAuthMethod, error) {
		if method.RefreshToken == string(config.ConnectionChatGPT) {
			t.Fatal("OpenAI credential reached Grok")
		}
		method.AccessToken = "grok-refreshed"
		return method, nil
	})
	manager := NewManager(NewMemoryStore(state), map[config.ConnectionProtocol]*OAuthRefresher{
		config.ConnectionChatGPT: openAI, config.ConnectionGrokCLIProxy: grok, config.ConnectionGrokOAuthAPI: grok,
	})
	for id := range state.Connections {
		got, err := manager.CurrentOAuth(t.Context(), id, config.ConnectionProtocol(id))
		if err != nil {
			t.Fatal(err)
		}
		expected := "grok-refreshed"
		if id == config.ConnectionID(config.ConnectionChatGPT) {
			expected = "openai-refreshed"
		}
		if got.AccessToken != expected || got.RefreshToken != string(id) {
			t.Fatalf("connection %s refreshed wrong credential: %+v", id, got)
		}
	}
}

func TestConnectionCredentialReplacementIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	manager := NewManager(NewFileStore(path), nil)
	for id, token := range map[config.ConnectionID]string{"work": "work-token", "personal": "personal-token"} {
		if err := manager.SaveOAuth(t.Context(), id, OAuthMethod{AccessToken: token, AccountID: string(id)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.SaveOAuth(t.Context(), "work", OAuthMethod{AccessToken: "replacement", AccountID: "new-work"}); err != nil {
		t.Fatal(err)
	}
	reopened := NewManager(NewFileStore(path), nil)
	work, err := reopened.CurrentOAuth(t.Context(), "work", config.ConnectionChatGPT)
	if err != nil || work.AccessToken != "replacement" || work.AccountID != "new-work" {
		t.Fatalf("replacement = %+v, %v", work, err)
	}
	personal, err := reopened.CurrentOAuth(t.Context(), "personal", config.ConnectionChatGPT)
	if err != nil || personal.AccessToken != "personal-token" || personal.AccountID != "personal" {
		t.Fatalf("other connection changed = %+v, %v", personal, err)
	}
}

func TestRemoveOAuthDeletesOnlySelectedConnection(t *testing.T) {
	initial := EmptyState()
	initial.Connections["work"] = OAuthMethod{
		AccessToken: "work-token", RefreshToken: "work-refresh",
		AccountID: "work-account", Email: "work@example.invalid",
	}
	initial.Connections["personal"] = OAuthMethod{
		AccessToken: "personal-token", RefreshToken: "personal-refresh",
		AccountID: "personal-account", Email: "personal@example.invalid",
	}
	store := NewMemoryStore(initial)
	manager := NewManager(store, nil)

	if err := manager.RemoveOAuth(t.Context(), "work"); err != nil {
		t.Fatal(err)
	}

	got, err := store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := State{Connections: map[config.ConnectionID]OAuthMethod{
		"personal": initial.Connections["personal"],
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("OAuth state after removal = %+v, want %+v", got, want)
	}
}

func TestUsageCredentialPersistsAcrossReopenAndLegacyFilesLoad(t *testing.T) {
	legacyPath := filepath.Join(t.TempDir(), "legacy-auth.json")
	legacy := `{"connections":{"work":{"access_token":"oauth-access","refresh_token":"oauth-refresh"}}}`
	if err := os.WriteFile(legacyPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyStore := NewFileStore(legacyPath)
	state := requireAuthState(t, legacyStore.Load)
	if state.UsageConnections != nil || state.QwenDeviceClientID != nil {
		t.Fatalf("legacy auth file produced auxiliary fields: %+v", state)
	}
	if err := legacyStore.Save(t.Context(), state); err != nil {
		t.Fatal(err)
	}
	roundTripped := requireAuthState(t, legacyStore.Load)
	if roundTripped.UsageConnections != nil || roundTripped.QwenDeviceClientID != nil {
		t.Fatalf("legacy auth file changed after rewrite: %+v", roundTripped)
	}

	path := filepath.Join(t.TempDir(), "auth.json")
	manager := NewManager(NewFileStore(path), nil)
	credential := UsageCredential{AccessToken: "usage-access", ExpiresAt: managerTestNow.Add(time.Hour)}
	if err := manager.SaveUsageCredential(t.Context(), "work", credential); err != nil {
		t.Fatal(err)
	}
	clientID, err := manager.QwenDeviceClientID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := uuid.Parse(clientID)
	if err != nil || parsed.Version() != 4 {
		t.Fatalf("device client ID = %q, want UUID v4", clientID)
	}
	repeated, err := manager.QwenDeviceClientID(t.Context())
	if err != nil || repeated != clientID {
		t.Fatalf("repeated device client ID = %q, %v, want stable %q", repeated, err, clientID)
	}

	reopened := newManager(NewFileStore(path), nil, func() time.Time { return managerTestNow })
	gotCredential, err := reopened.UsageCredential(t.Context(), "work")
	if err != nil || gotCredential != credential {
		t.Fatalf("persisted usage credential = %+v, %v", gotCredential, err)
	}
	reopenedClientID, err := reopened.QwenDeviceClientID(t.Context())
	if err != nil || reopenedClientID != clientID {
		t.Fatalf("reopened device client ID = %q, %v, want %q", reopenedClientID, err, clientID)
	}
}

func TestUsageCredentialRequiresSignInForMissingAndExpiredWithoutRefresh(t *testing.T) {
	initial := testOAuthState()
	credential := initial.Connections["work"]
	credential.Expiry = textutil.Value(managerTestNow.Add(-time.Minute))
	initial.Connections["work"] = credential
	refreshes := 0
	refresher := NewOAuthRefresher(func() time.Time { return managerTestNow }, time.Hour, func(context.Context, OAuthMethod) (OAuthMethod, error) {
		refreshes++
		return OAuthMethod{}, errors.New("unexpected refresh")
	})
	store := NewMemoryStore(initial)
	manager := newManager(store, map[config.ConnectionProtocol]*OAuthRefresher{config.ConnectionChatGPT: refresher}, func() time.Time { return managerTestNow })

	if _, err := manager.UsageCredential(t.Context(), "work"); !errors.Is(err, ErrUsageSignInRequired) {
		t.Fatalf("missing usage credential error = %v", err)
	}
	expired := UsageCredential{AccessToken: "expired-access", ExpiresAt: managerTestNow}
	if err := manager.SaveUsageCredential(t.Context(), "work", expired); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.UsageCredential(t.Context(), "work"); !errors.Is(err, ErrUsageSignInRequired) {
		t.Fatalf("expired usage credential error = %v", err)
	}
	persisted := requireAuthState(t, store.Load)
	if persisted.UsageConnections["work"] != expired {
		t.Fatalf("expired usage credential was altered: %+v", persisted.UsageConnections["work"])
	}

	valid := UsageCredential{AccessToken: "valid-access", ExpiresAt: managerTestNow.Add(time.Hour)}
	if err := manager.SaveUsageCredential(t.Context(), "work", valid); err != nil {
		t.Fatal(err)
	}
	got, err := manager.UsageCredential(t.Context(), "work")
	if err != nil || got != valid {
		t.Fatalf("valid usage credential = %+v, %v", got, err)
	}
	if refreshes != 0 {
		t.Fatalf("usage credential lookup performed %d OAuth refreshes", refreshes)
	}
}

func TestRemoveUsageCredentialDeletesOnlySelectedConnection(t *testing.T) {
	initial := EmptyState()
	initial.UsageConnections = map[config.ConnectionID]UsageCredential{
		"work":     {AccessToken: "work-usage", ExpiresAt: managerTestNow.Add(time.Hour)},
		"personal": {AccessToken: "personal-usage", ExpiresAt: managerTestNow.Add(time.Hour)},
	}
	store := NewMemoryStore(initial)
	manager := newManager(store, nil, func() time.Time { return managerTestNow })

	if err := manager.RemoveUsageCredential(t.Context(), "work"); err != nil {
		t.Fatal(err)
	}
	got := requireAuthState(t, store.Load)
	want := map[config.ConnectionID]UsageCredential{
		"personal": initial.UsageConnections["personal"],
	}
	if !reflect.DeepEqual(got.UsageConnections, want) {
		t.Fatalf("usage credentials after removal = %+v, want %+v", got.UsageConnections, want)
	}
	if err := manager.RemoveUsageCredential(t.Context(), "work"); err != nil {
		t.Fatalf("removing absent usage credential: %v", err)
	}
}

func TestMemoryStoreClonesUsageState(t *testing.T) {
	initial := EmptyState()
	initial.UsageConnections = map[config.ConnectionID]UsageCredential{
		"work": {AccessToken: "work-usage", ExpiresAt: managerTestNow.Add(time.Hour)},
	}
	initial.QwenDeviceClientID = textutil.Value("6f9d2f2e-4a2a-4e1b-9d0e-2a7c4f6a1b3c")
	store := NewMemoryStore(initial)

	loaded := requireAuthState(t, store.Load)
	loaded.UsageConnections["work"] = UsageCredential{AccessToken: "mutated", ExpiresAt: managerTestNow.Add(time.Hour)}
	loaded.UsageConnections["extra"] = UsageCredential{AccessToken: "extra", ExpiresAt: managerTestNow.Add(time.Hour)}
	*loaded.QwenDeviceClientID = "00000000-0000-4000-8000-000000000000"

	reloaded := requireAuthState(t, store.Load)
	if !reflect.DeepEqual(reloaded, initial) {
		t.Fatalf("memory store state mutated through returned copy: %+v", reloaded)
	}

	savedClientID := uuid.NewString()
	next := EmptyState()
	next.UsageConnections = map[config.ConnectionID]UsageCredential{
		"work": {AccessToken: "replacement", ExpiresAt: managerTestNow.Add(time.Hour)},
	}
	next.QwenDeviceClientID = &savedClientID
	want := EmptyState()
	want.UsageConnections = map[config.ConnectionID]UsageCredential{
		"work": {AccessToken: "replacement", ExpiresAt: managerTestNow.Add(time.Hour)},
	}
	want.QwenDeviceClientID = textutil.Value(savedClientID)
	if err := store.Save(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	next.UsageConnections["work"] = UsageCredential{AccessToken: "changed", ExpiresAt: managerTestNow.Add(time.Hour)}
	*next.QwenDeviceClientID = "00000000-0000-4000-8000-000000000000"
	saved := requireAuthState(t, store.Load)
	if !reflect.DeepEqual(saved, want) {
		t.Fatalf("memory store state mutated through saved input: %+v", saved)
	}
}

func TestStateValidationForUsageFields(t *testing.T) {
	valid := EmptyState()
	valid.UsageConnections = map[config.ConnectionID]UsageCredential{
		"work": {AccessToken: "usage-access", ExpiresAt: managerTestNow.Add(time.Hour)},
	}
	valid.QwenDeviceClientID = textutil.Value(uuid.NewString())
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid usage state rejected: %v", err)
	}

	tests := map[string]func(*State){
		"empty access token": func(state *State) {
			state.UsageConnections = map[config.ConnectionID]UsageCredential{"work": {ExpiresAt: managerTestNow}}
		},
		"missing expiry": func(state *State) {
			state.UsageConnections = map[config.ConnectionID]UsageCredential{"work": {AccessToken: "usage-access"}}
		},
		"invalid connection ID": func(state *State) {
			state.UsageConnections = map[config.ConnectionID]UsageCredential{" ": {AccessToken: "usage-access", ExpiresAt: managerTestNow}}
		},
		"non-v4 client ID": func(state *State) {
			state.QwenDeviceClientID = textutil.Value("6f9d2f2e-4a2a-1e1b-9d0e-2a7c4f6a1b3c")
		},
		"empty client ID": func(state *State) {
			state.QwenDeviceClientID = textutil.Value("")
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			state := EmptyState()
			mutate(&state)
			if err := state.Validate(); err == nil {
				t.Fatal("invalid usage state accepted")
			}
		})
	}
}

func TestCurrentOAuthSurfacesRefreshFailureWithoutChangingCredentials(t *testing.T) {
	initial := testOAuthState()
	credential := initial.Connections["work"]
	credential.Expiry = textutil.Value(managerTestNow.Add(-time.Minute))
	initial.Connections["work"] = credential
	store := NewMemoryStore(initial)
	refreshErr := errors.New("refresh failed")
	manager := NewManager(store, map[config.ConnectionProtocol]*OAuthRefresher{config.ConnectionChatGPT: NewOAuthRefresher(
		func() time.Time { return managerTestNow }, 30*time.Second,
		func(context.Context, OAuthMethod) (OAuthMethod, error) {
			return OAuthMethod{}, errors.Join(ErrOAuthRefreshFailed, refreshErr)
		},
	)})
	if _, err := manager.CurrentOAuth(t.Context(), "work", config.ConnectionChatGPT); !errors.Is(err, refreshErr) {
		t.Fatalf("refresh error = %v", err)
	}
	persisted := requireAuthState(t, store.Load)
	if persisted.Connections["work"] != credential {
		t.Fatal("failed refresh changed saved credentials")
	}
}

func TestCurrentOAuthRefreshesAndPersistsSelectedConnection(t *testing.T) {
	initial := testOAuthState()
	credential := initial.Connections["work"]
	credential.Expiry = textutil.Value(managerTestNow.Add(-time.Minute))
	initial.Connections["work"] = credential
	initial.Connections["personal"] = OAuthMethod{AccessToken: "personal-token"}
	store := NewMemoryStore(initial)
	refreshed := credential
	refreshed.AccessToken = "fresh-token"
	refreshed.Expiry = textutil.Value(managerTestNow.Add(time.Hour))
	manager := NewManager(store, map[config.ConnectionProtocol]*OAuthRefresher{config.ConnectionChatGPT: NewOAuthRefresher(
		func() time.Time { return managerTestNow }, 30*time.Second,
		func(context.Context, OAuthMethod) (OAuthMethod, error) {
			return refreshed, nil
		},
	)})
	current, err := manager.CurrentOAuth(t.Context(), "work", config.ConnectionChatGPT)
	if err != nil || current != refreshed {
		t.Fatalf("refreshed credential = %+v, %v", current, err)
	}
	persisted := requireAuthState(t, store.Load)
	if persisted.Connections["work"] != refreshed || persisted.Connections["personal"] != initial.Connections["personal"] {
		t.Fatal("refresh must replace only the selected connection")
	}
}

func TestCredentialStatusDoesNotWaitForRefresh(t *testing.T) {
	initial := testOAuthState()
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	manager := NewManager(NewMemoryStore(initial), map[config.ConnectionProtocol]*OAuthRefresher{config.ConnectionChatGPT: NewOAuthRefresher(
		func() time.Time { return managerTestNow.Add(2 * time.Hour) }, 30*time.Second,
		func(ctx context.Context, method OAuthMethod) (OAuthMethod, error) {
			close(started)
			select {
			case <-release:
				return method, nil
			case <-ctx.Done():
				return OAuthMethod{}, ctx.Err()
			}
		},
	)})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _, _ = manager.CurrentOAuth(ctx, "work", config.ConnectionChatGPT) }()
	<-started
	status := make(chan State, 1)
	go func() {
		state, err := manager.Load(t.Context())
		if err != nil {
			t.Error(err)
		}
		status <- state
	}()
	select {
	case state := <-status:
		if state.Connections["work"] != initial.Connections["work"] {
			t.Fatal("status must report latest saved credentials during refresh")
		}
	case <-time.After(time.Second):
		t.Fatal("status waited for a refreshing connection")
	}
}
