package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"core/server/httpcompression"
	"core/shared/config"
)

const (
	defaultQwenAuthURL   = "https://t.qwencloud.com"
	defaultQwenAPIURL    = "https://cli.qwencloud.com/data/v2/api.json"
	defaultQwenCSDataURL = "https://ap-southeast-1-cs-data.qwencloud.com/cli/api.json"
	qwenDeviceCodePath   = "/cli/device/code"
	qwenDeviceTokenPath  = "/cli/device/token"
	// Upstream's device flow increases the pending poll interval by five
	// seconds whenever the token endpoint answers slow_down.
	qwenSlowDownIncrement = 5 * time.Second
	qwenDeviceTokenLimit  = 64 << 10
)

type qwenOAuthClient struct {
	authBaseURL string
	apiURL      string
	csDataURL   string
	httpClient  *http.Client
	now         func() time.Time
}

// QwenDeviceAuthorization is an in-progress Qwen Cloud device sign-in.
type QwenDeviceAuthorization struct {
	DeviceToken     string
	CodeVerifier    string
	VerificationURL string
	PollInterval    time.Duration
	ExpiresAt       time.Time
}

// QwenDevicePollStatus is the client-facing state of one token poll.
type QwenDevicePollStatus string

const (
	QwenDevicePollPending  QwenDevicePollStatus = "pending"
	QwenDevicePollSlowDown QwenDevicePollStatus = "slow_down"
	QwenDevicePollDenied   QwenDevicePollStatus = "denied"
	QwenDevicePollExpired  QwenDevicePollStatus = "expired"
	QwenDevicePollComplete QwenDevicePollStatus = "complete"
)

// QwenDevicePollResult reports a poll outcome without exposing the credential.
type QwenDevicePollResult struct {
	Status QwenDevicePollStatus
	// PollInterval is set when Status is slow_down and carries the increased
	// interval for the next poll.
	PollInterval time.Duration
}

type qwenDeviceInitResponse struct {
	Success bool `json:"Success"`
	Data    *struct {
		Token           string `json:"Token"`
		VerificationURL string `json:"VerificationUrl"`
		ExpiresIn       *int   `json:"ExpiresIn"`
		Interval        *int   `json:"Interval"`
	} `json:"Data"`
}

func newQwenOAuthClient(client *http.Client) qwenOAuthClient {
	if client == nil {
		client = httpcompression.NewClient(&http.Client{Timeout: 30 * time.Second})
	}
	return qwenOAuthClient{
		authBaseURL: defaultQwenAuthURL,
		apiURL:      defaultQwenAPIURL,
		csDataURL:   defaultQwenCSDataURL,
		httpClient:  client,
		now:         time.Now,
	}
}

func (c qwenOAuthClient) currentTime() time.Time {
	if c.now == nil {
		return time.Now().UTC()
	}
	return c.now().UTC()
}

func newQwenPKCE() (verifier string, challenge string, err error) {
	verifier, err = randomBase64URL(32)
	if err != nil {
		return "", "", fmt.Errorf("generate Qwen PKCE verifier: %w", err)
	}
	digest := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

// BeginQwenUsageDeviceFlow starts a Qwen Cloud device sign-in for the usage
// credential of a connection.
func BeginQwenUsageDeviceFlow(ctx context.Context, client *http.Client, clientID string) (QwenDeviceAuthorization, error) {
	return newQwenOAuthClient(client).startDevice(ctx, clientID)
}

func (c qwenOAuthClient) startDevice(ctx context.Context, clientID string) (QwenDeviceAuthorization, error) {
	if strings.TrimSpace(clientID) == "" {
		return QwenDeviceAuthorization{}, errors.New("Qwen device authorization requires a client ID")
	}
	verifier, challenge, err := newQwenPKCE()
	if err != nil {
		return QwenDeviceAuthorization{}, err
	}
	endpoint, err := url.Parse(strings.TrimSuffix(c.authBaseURL, "/") + qwenDeviceCodePath)
	if err != nil {
		return QwenDeviceAuthorization{}, fmt.Errorf("Qwen device authorization endpoint: %w", err)
	}
	query := endpoint.Query()
	query.Set("client_id", clientID)
	query.Set("code_challenge", challenge)
	query.Set("code_challenge_method", "S256")
	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), nil)
	if err != nil {
		return QwenDeviceAuthorization{}, fmt.Errorf("create Qwen device authorization request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return QwenDeviceAuthorization{}, fmt.Errorf("request Qwen device authorization: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return QwenDeviceAuthorization{}, fmt.Errorf("Qwen device authorization failed: HTTP %d", resp.StatusCode)
	}
	var decoded qwenDeviceInitResponse
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return QwenDeviceAuthorization{}, fmt.Errorf("decode Qwen device authorization response: %w", err)
	}
	if !decoded.Success || decoded.Data == nil {
		return QwenDeviceAuthorization{}, errors.New("Qwen device authorization was not successful")
	}
	data := decoded.Data
	if strings.TrimSpace(data.Token) == "" {
		return QwenDeviceAuthorization{}, errors.New("Qwen device authorization omitted the device token")
	}
	verification, err := url.Parse(data.VerificationURL)
	if err != nil || verification.Scheme != "https" || verification.Host == "" {
		return QwenDeviceAuthorization{}, errors.New("Qwen device verification URL must be absolute HTTPS")
	}
	if data.ExpiresIn == nil || *data.ExpiresIn <= 0 {
		return QwenDeviceAuthorization{}, errors.New("Qwen device authorization requires a positive expiry")
	}
	expiresIn, err := oauthDuration(*data.ExpiresIn)
	if err != nil {
		return QwenDeviceAuthorization{}, fmt.Errorf("Qwen device authorization expiry: %w", err)
	}
	if data.Interval == nil || *data.Interval <= 0 {
		return QwenDeviceAuthorization{}, errors.New("Qwen device authorization requires a positive poll interval")
	}
	interval, err := oauthDuration(*data.Interval)
	if err != nil {
		return QwenDeviceAuthorization{}, fmt.Errorf("Qwen device authorization poll interval: %w", err)
	}
	return QwenDeviceAuthorization{
		DeviceToken:     data.Token,
		CodeVerifier:    verifier,
		VerificationURL: data.VerificationURL,
		PollInterval:    interval,
		ExpiresAt:       c.currentTime().Add(expiresIn),
	}, nil
}

// QwenUsageCredentialCommit persists a completed device-flow credential.
// The caller owns serialization against replacement of the pending sign-in.
type QwenUsageCredentialCommit func(ctx context.Context, connectionID config.ConnectionID, credential UsageCredential) error

// PollQwenUsageDeviceFlow performs one device-token poll for a connection.
// A complete poll hands the usage credential to commit and reports only the
// outcome to the caller.
func PollQwenUsageDeviceFlow(
	ctx context.Context,
	client *http.Client,
	connectionID config.ConnectionID,
	clientID string,
	authorization QwenDeviceAuthorization,
	interval time.Duration,
	commit QwenUsageCredentialCommit,
) (QwenDevicePollResult, error) {
	return newQwenOAuthClient(client).pollDevice(ctx, connectionID, clientID, authorization, interval, commit)
}

type qwenDevicePollCredentials struct {
	AccessToken      string `json:"AccessToken"`
	AccessTokenSnake string `json:"access_token"`
	ExpireTime       string `json:"ExpireTime"`
	ExpireTimeSnake  string `json:"expire_time"`
}

func (c *qwenDevicePollCredentials) accessToken() string {
	if c == nil {
		return ""
	}
	if strings.TrimSpace(c.AccessToken) != "" {
		return c.AccessToken
	}
	return c.AccessTokenSnake
}

func (c *qwenDevicePollCredentials) expireTime() string {
	if c == nil {
		return ""
	}
	if strings.TrimSpace(c.ExpireTime) != "" {
		return c.ExpireTime
	}
	return c.ExpireTimeSnake
}

type qwenDevicePollData struct {
	Status      string                     `json:"Status"`
	Credentials *qwenDevicePollCredentials `json:"Credentials"`
}

type qwenDevicePollResponse struct {
	Success     *bool                      `json:"Success"`
	Data        *qwenDevicePollData        `json:"Data"`
	Status      string                     `json:"status"`
	Credentials *qwenDevicePollCredentials `json:"credentials"`
	Error       string                     `json:"error"`
	Message     string                     `json:"message"`
}

func (r qwenDevicePollResponse) rawStatus() string {
	if r.Data != nil && strings.TrimSpace(r.Data.Status) != "" {
		return r.Data.Status
	}
	if strings.TrimSpace(r.Status) != "" {
		return r.Status
	}
	if strings.TrimSpace(r.Error) != "" {
		return r.Error
	}
	return r.Message
}

func (r qwenDevicePollResponse) credentials() *qwenDevicePollCredentials {
	if r.Data != nil && r.Data.Credentials != nil {
		return r.Data.Credentials
	}
	return r.Credentials
}

func parseQwenDevicePollStatus(raw string) (QwenDevicePollStatus, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "authorization_pending":
		return QwenDevicePollPending, true
	case "slow_down":
		return QwenDevicePollSlowDown, true
	case "access_denied":
		return QwenDevicePollDenied, true
	case "expired_token", "expired":
		return QwenDevicePollExpired, true
	case "complete":
		return QwenDevicePollComplete, true
	default:
		return "", false
	}
}

func qwenDeviceRequestError(operation string, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Err == nil {
			return errors.New(operation + " failed")
		}
		// The device token and PKCE verifier travel in the query string, so
		// never wrap the URL-bearing transport error.
		return fmt.Errorf("%s: %w", operation, urlErr.Err)
	}
	return errors.New(operation + " failed")
}

// qwenDevicePollSignalOutcome maps statuses that resolve a poll without
// credentials. complete is validated by the caller on the 2xx path so an error
// response can never store a credential.
func qwenDevicePollSignalOutcome(status QwenDevicePollStatus, interval time.Duration) (QwenDevicePollResult, bool) {
	switch status {
	case QwenDevicePollPending:
		return QwenDevicePollResult{Status: status}, true
	case QwenDevicePollSlowDown:
		return QwenDevicePollResult{Status: status, PollInterval: interval + qwenSlowDownIncrement}, true
	case QwenDevicePollDenied, QwenDevicePollExpired:
		return QwenDevicePollResult{Status: status}, true
	default:
		return QwenDevicePollResult{}, false
	}
}

// qwenDeviceHTTPFailureOutcome interprets device-flow signals that the
// endpoint may deliver with a non-2xx status.
func qwenDeviceHTTPFailureOutcome(body []byte, interval time.Duration) (QwenDevicePollResult, bool) {
	raw := ""
	var decoded qwenDevicePollResponse
	if err := json.Unmarshal(body, &decoded); err == nil {
		raw = decoded.rawStatus()
	} else {
		raw = string(body)
	}
	status, ok := parseQwenDevicePollStatus(raw)
	if !ok {
		return QwenDevicePollResult{}, false
	}
	return qwenDevicePollSignalOutcome(status, interval)
}

func (c qwenOAuthClient) pollDevice(
	ctx context.Context,
	connectionID config.ConnectionID,
	clientID string,
	authorization QwenDeviceAuthorization,
	interval time.Duration,
	commit QwenUsageCredentialCommit,
) (QwenDevicePollResult, error) {
	if strings.TrimSpace(clientID) == "" {
		return QwenDevicePollResult{}, errors.New("Qwen device token poll requires a client ID")
	}
	if _, err := config.ParseConnectionID(string(connectionID)); err != nil {
		return QwenDevicePollResult{}, err
	}
	if strings.TrimSpace(authorization.DeviceToken) == "" {
		return QwenDevicePollResult{}, errors.New("Qwen device token poll requires a device token")
	}
	if strings.TrimSpace(authorization.CodeVerifier) == "" {
		return QwenDevicePollResult{}, errors.New("Qwen device token poll requires a PKCE verifier")
	}
	if interval <= 0 {
		return QwenDevicePollResult{}, errors.New("Qwen device token poll requires a positive interval")
	}
	if commit == nil {
		return QwenDevicePollResult{}, errors.New("Qwen usage credential commit is required")
	}

	endpoint, err := url.Parse(strings.TrimSuffix(c.authBaseURL, "/") + qwenDeviceTokenPath)
	if err != nil {
		return QwenDevicePollResult{}, fmt.Errorf("Qwen device token endpoint: %w", err)
	}
	query := endpoint.Query()
	query.Set("client_id", clientID)
	query.Set("token", authorization.DeviceToken)
	query.Set("code_verifier", authorization.CodeVerifier)
	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), nil)
	if err != nil {
		return QwenDevicePollResult{}, errors.New("create Qwen device token request failed")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return QwenDevicePollResult{}, qwenDeviceRequestError("request Qwen device token", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, qwenDeviceTokenLimit))
		if readErr == nil {
			if outcome, ok := qwenDeviceHTTPFailureOutcome(body, interval); ok {
				return outcome, nil
			}
		}
		return QwenDevicePollResult{}, fmt.Errorf("Qwen device token request failed: HTTP %d", resp.StatusCode)
	}

	var decoded qwenDevicePollResponse
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return QwenDevicePollResult{}, fmt.Errorf("decode Qwen device token response: %w", err)
	}
	if decoded.Success != nil && !*decoded.Success {
		return QwenDevicePollResult{}, errors.New("Qwen device token response was not successful")
	}
	rawStatus := decoded.rawStatus()
	if rawStatus == "" {
		// Upstream defaults absent statuses to authorization_pending.
		return QwenDevicePollResult{Status: QwenDevicePollPending}, nil
	}
	status, ok := parseQwenDevicePollStatus(rawStatus)
	if !ok {
		return QwenDevicePollResult{}, errors.New("Qwen device token response returned an unsupported status")
	}
	if outcome, ok := qwenDevicePollSignalOutcome(status, interval); ok {
		return outcome, nil
	}
	if status != QwenDevicePollComplete {
		return QwenDevicePollResult{}, errors.New("Qwen device token response returned an unsupported status")
	}
	credentials := decoded.credentials()
	accessToken := credentials.accessToken()
	if strings.TrimSpace(accessToken) == "" {
		return QwenDevicePollResult{}, errors.New("Qwen device token completion omitted the access token")
	}
	expireRaw := strings.TrimSpace(credentials.expireTime())
	if expireRaw == "" {
		return QwenDevicePollResult{}, errors.New("Qwen device token completion omitted the credential expiry")
	}
	expiresAt, err := time.Parse(time.RFC3339, expireRaw)
	if err != nil {
		return QwenDevicePollResult{}, errors.New("Qwen device credential expiry is invalid")
	}
	if !expiresAt.After(c.currentTime()) {
		return QwenDevicePollResult{}, errors.New("Qwen device credential expiry must be in the future")
	}
	credential := UsageCredential{AccessToken: accessToken, ExpiresAt: expiresAt.UTC()}
	if err := commit(ctx, connectionID, credential); err != nil {
		return QwenDevicePollResult{}, fmt.Errorf("store Qwen usage credential: %w", err)
	}
	return QwenDevicePollResult{Status: QwenDevicePollComplete}, nil
}
