package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"core/server/httpcompression"
)

const (
	defaultQwenAuthURL   = "https://t.qwencloud.com"
	defaultQwenAPIURL    = "https://cli.qwencloud.com/data/v2/api.json"
	defaultQwenCSDataURL = "https://ap-southeast-1-cs-data.qwencloud.com/cli/api.json"
	qwenDeviceCodePath   = "/cli/device/code"
)

type qwenOAuthClient struct {
	authBaseURL string
	apiURL      string
	csDataURL   string
	httpClient  *http.Client
}

type qwenDeviceAuthorization struct {
	DeviceToken     string
	CodeVerifier    string
	VerificationURL string
	PollInterval    time.Duration
	ExpiresAt       time.Time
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
	}
}

func newQwenPKCE() (verifier string, challenge string, err error) {
	verifier, err = randomBase64URL(32)
	if err != nil {
		return "", "", fmt.Errorf("generate Qwen PKCE verifier: %w", err)
	}
	digest := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func (c qwenOAuthClient) startDevice(ctx context.Context, clientID string) (qwenDeviceAuthorization, error) {
	if strings.TrimSpace(clientID) == "" {
		return qwenDeviceAuthorization{}, errors.New("Qwen device authorization requires a client ID")
	}
	verifier, challenge, err := newQwenPKCE()
	if err != nil {
		return qwenDeviceAuthorization{}, err
	}
	endpoint, err := url.Parse(strings.TrimSuffix(c.authBaseURL, "/") + qwenDeviceCodePath)
	if err != nil {
		return qwenDeviceAuthorization{}, fmt.Errorf("Qwen device authorization endpoint: %w", err)
	}
	query := endpoint.Query()
	query.Set("client_id", clientID)
	query.Set("code_challenge", challenge)
	query.Set("code_challenge_method", "S256")
	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), nil)
	if err != nil {
		return qwenDeviceAuthorization{}, fmt.Errorf("create Qwen device authorization request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return qwenDeviceAuthorization{}, fmt.Errorf("request Qwen device authorization: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return qwenDeviceAuthorization{}, fmt.Errorf("Qwen device authorization failed: HTTP %d", resp.StatusCode)
	}
	var decoded qwenDeviceInitResponse
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return qwenDeviceAuthorization{}, fmt.Errorf("decode Qwen device authorization response: %w", err)
	}
	if !decoded.Success || decoded.Data == nil {
		return qwenDeviceAuthorization{}, errors.New("Qwen device authorization was not successful")
	}
	data := decoded.Data
	if strings.TrimSpace(data.Token) == "" {
		return qwenDeviceAuthorization{}, errors.New("Qwen device authorization omitted the device token")
	}
	verification, err := url.Parse(data.VerificationURL)
	if err != nil || verification.Scheme != "https" || verification.Host == "" {
		return qwenDeviceAuthorization{}, errors.New("Qwen device verification URL must be absolute HTTPS")
	}
	if data.ExpiresIn == nil || *data.ExpiresIn <= 0 {
		return qwenDeviceAuthorization{}, errors.New("Qwen device authorization requires a positive expiry")
	}
	expiresIn, err := oauthDuration(*data.ExpiresIn)
	if err != nil {
		return qwenDeviceAuthorization{}, fmt.Errorf("Qwen device authorization expiry: %w", err)
	}
	if data.Interval == nil || *data.Interval <= 0 {
		return qwenDeviceAuthorization{}, errors.New("Qwen device authorization requires a positive poll interval")
	}
	interval, err := oauthDuration(*data.Interval)
	if err != nil {
		return qwenDeviceAuthorization{}, fmt.Errorf("Qwen device authorization poll interval: %w", err)
	}
	return qwenDeviceAuthorization{
		DeviceToken:     data.Token,
		CodeVerifier:    verifier,
		VerificationURL: data.VerificationURL,
		PollInterval:    interval,
		ExpiresAt:       time.Now().UTC().Add(expiresIn),
	}, nil
}
