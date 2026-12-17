package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"core/shared/config"
	authpb "core/shared/protoapi/gen/kent/api/auth"
	"core/shared/serverapi"
)

const usageLoginTestID = "11111111-1111-4111-8111-111111111111"

type stubUsageCommandRemote struct {
	instructions  *authpb.UsageLoginInstructions
	startErr      error
	pollStatuses  []*authpb.UsageLoginStatus
	pollErr       error
	startRequests []*authpb.StartUsageLoginRequest
	pollRequests  []*authpb.PollUsageLoginRequest
	closeCalls    int
}

func (r *stubUsageCommandRemote) StartUsageLogin(
	_ context.Context,
	request *authpb.StartUsageLoginRequest,
) (*authpb.UsageLoginInstructions, error) {
	r.startRequests = append(r.startRequests, request)
	if r.startErr != nil {
		return nil, r.startErr
	}
	return r.instructions, nil
}

func (r *stubUsageCommandRemote) PollUsageLogin(
	_ context.Context,
	request *authpb.PollUsageLoginRequest,
) (*authpb.UsageLoginStatus, error) {
	r.pollRequests = append(r.pollRequests, request)
	if r.pollErr != nil {
		return nil, r.pollErr
	}
	if len(r.pollStatuses) == 0 {
		return nil, errors.New("unexpected usage sign-in poll")
	}
	status := r.pollStatuses[0]
	r.pollStatuses = r.pollStatuses[1:]
	return status, nil
}

func (r *stubUsageCommandRemote) Close() error {
	r.closeCalls++
	return nil
}

func usageLoginInstructionsForTest(intervalSeconds int64) *authpb.UsageLoginInstructions {
	return &authpb.UsageLoginInstructions{
		ConnectionId:        "qwen",
		LoginId:             usageLoginTestID,
		VerificationUrl:     "https://chat.qwen.ai/device?code=abc",
		PollIntervalSeconds: intervalSeconds,
	}
}

func runUsageLoginCommand(
	t *testing.T,
	remote usageCommandRemote,
	openErr error,
	args ...string,
) (exitCode int, stdout string, stderr string, waits []time.Duration) {
	t.Helper()
	command := usageCommand{
		openRemote: func(context.Context) (usageCommandRemote, error) {
			if openErr != nil {
				return nil, openErr
			}
			return remote, nil
		},
		wait: func(ctx context.Context, interval time.Duration) error {
			waits = append(waits, interval)
			return ctx.Err()
		},
	}
	var out, errOut bytes.Buffer
	exitCode = command.run(args, &out, &errOut)
	return exitCode, out.String(), errOut.String(), waits
}

func TestUsageLoginRejectsInvalidArgumentsBeforeOpeningRemote(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "missing connection", args: []string{"login"}},
		{name: "extra argument", args: []string{"login", "qwen", "extra"}},
		{name: "invalid connection ID", args: []string{"login", "Qwen"}},
		{name: "unknown action", args: []string{"status"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			opened := false
			command := usageCommand{
				openRemote: func(context.Context) (usageCommandRemote, error) {
					opened = true
					return nil, errors.New("unexpected remote dial")
				},
				wait: waitUsageLoginInterval,
			}
			var stdout, stderr bytes.Buffer
			exitCode := command.run(test.args, &stdout, &stderr)
			if exitCode != 2 {
				t.Fatalf("exit code = %d, stdout = %q, stderr = %q", exitCode, stdout.String(), stderr.String())
			}
			if opened {
				t.Fatal("invalid arguments opened a remote connection")
			}
		})
	}
}

func TestUsageCommandHelpDispatchesFromRoot(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exitCode := rootCommand([]string{"usage", "--help"}, bytes.NewReader(nil), &stdout, &stderr)
	if exitCode != 0 || stderr.Len() == 0 || stdout.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
	}
}

func TestUsageLoginPollsWithServerIntervalAndCompletes(t *testing.T) {
	slowDownInterval := int64(11)
	remote := &stubUsageCommandRemote{
		instructions: usageLoginInstructionsForTest(5),
		pollStatuses: []*authpb.UsageLoginStatus{
			{State: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING},
			{State: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING, PollIntervalSeconds: &slowDownInterval},
			{State: authpb.UsageLoginState_USAGE_LOGIN_STATE_COMPLETE},
		},
	}
	exitCode, stdout, stderr, waits := runUsageLoginCommand(t, remote, nil, "login", "qwen")
	if exitCode != 0 {
		t.Fatalf("exit code = %d, stdout = %q, stderr = %q", exitCode, stdout, stderr)
	}
	wantWaits := []time.Duration{5 * time.Second, 5 * time.Second, 11 * time.Second}
	if len(waits) != len(wantWaits) {
		t.Fatalf("poll waits = %v, want %v", waits, wantWaits)
	}
	for index := range wantWaits {
		if waits[index] != wantWaits[index] {
			t.Fatalf("poll waits = %v, want %v", waits, wantWaits)
		}
	}
	if len(remote.startRequests) != 1 || remote.startRequests[0].GetConnectionId() != "qwen" {
		t.Fatalf("start requests = %+v", remote.startRequests)
	}
	if len(remote.pollRequests) != 3 {
		t.Fatalf("poll requests = %+v", remote.pollRequests)
	}
	for _, request := range remote.pollRequests {
		if request.GetConnectionId() != "qwen" || request.GetLoginId() != usageLoginTestID {
			t.Fatalf("poll request = %+v", request)
		}
	}
	if !strings.Contains(stdout, remote.instructions.GetVerificationUrl()) {
		t.Fatalf("stdout = %q, want verification URL", stdout)
	}
	if !strings.Contains(stdout, usageLoginWaitingText) {
		t.Fatalf("stdout = %q, want waiting state", stdout)
	}
	if !strings.Contains(stdout, "qwen") {
		t.Fatalf("stdout = %q, want signed-in connection", stdout)
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want empty", stderr)
	}
	if strings.Contains(stdout, usageLoginTestID) || strings.Contains(stderr, usageLoginTestID) {
		t.Fatalf("output exposed login identifier: stdout=%q stderr=%q", stdout, stderr)
	}
	if remote.closeCalls != 1 {
		t.Fatalf("close calls = %d, want 1", remote.closeCalls)
	}
}

func TestUsageLoginReportsTerminalStates(t *testing.T) {
	tests := []struct {
		name       string
		state      authpb.UsageLoginState
		wantExit   int
		wantFailed bool
	}{{name: "complete", state: authpb.UsageLoginState_USAGE_LOGIN_STATE_COMPLETE}, {name: "expired", state: authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED, wantExit: 1, wantFailed: true}, {name: "denied", state: authpb.UsageLoginState_USAGE_LOGIN_STATE_DENIED, wantExit: 1, wantFailed: true}}
	failureOutputs := map[string]string{}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			remote := &stubUsageCommandRemote{instructions: usageLoginInstructionsForTest(5), pollStatuses: []*authpb.UsageLoginStatus{{State: test.state}}}
			exitCode, stdout, stderr, _ := runUsageLoginCommand(t, remote, nil, "login", "qwen")
			if !strings.Contains(stdout, remote.instructions.GetVerificationUrl()) || strings.Contains(stdout, usageLoginTestID) || strings.Contains(stderr, usageLoginTestID) || remote.closeCalls != 1 {
				t.Fatalf("exit=%d stdout=%q stderr=%q closeCalls=%d", exitCode, stdout, stderr, remote.closeCalls)
			}
			if test.wantFailed {
				if exitCode != test.wantExit || stderr == "" || !strings.Contains(stderr, "qwen") {
					t.Fatalf("exit=%d stderr=%q, want failed connection state", exitCode, stderr)
				}
				failureOutputs[test.name] = stderr
			} else if exitCode != 0 || stderr != "" {
				t.Fatalf("exit=%d stderr=%q, want success", exitCode, stderr)
			}
		})
	}
	if failureOutputs["expired"] == failureOutputs["denied"] {
		t.Fatalf("expired and denied states share output %q", failureOutputs["expired"])
	}
}

func TestUsageLoginFailureHonorsInterruptedContext(t *testing.T) {
	tests := []struct {
		name         string
		cancel       bool
		err          error
		wantExit     int
		wantStderr   string
		unwantStderr string
	}{
		{
			name:         "canceled context reports interruption",
			cancel:       true,
			err:          context.Canceled,
			wantExit:     130,
			wantStderr:   "Interrupted",
			unwantStderr: "canceled",
		},
		{
			name:         "active context reports failure",
			err:          errors.New("device poll failed"),
			wantExit:     1,
			wantStderr:   "device poll failed",
			unwantStderr: "Interrupted",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if test.cancel {
				cancel()
			}
			var stderr bytes.Buffer
			if exitCode := writeUsageLoginFailure(&stderr, ctx, test.err); exitCode != test.wantExit {
				t.Fatalf("exit code = %d, want %d; stderr=%q", exitCode, test.wantExit, stderr.String())
			}
			if !strings.Contains(stderr.String(), test.wantStderr) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), test.wantStderr)
			}
			if strings.Contains(stderr.String(), test.unwantStderr) {
				t.Fatalf("stderr = %q, must not contain %q", stderr.String(), test.unwantStderr)
			}
		})
	}
}

func TestUsageLoginReportsRPCFailures(t *testing.T) {
	connectionID := config.ConnectionID("qwen")
	notSubscription := serverapi.NewConnectionFailure(
		authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_SUBSCRIPTION,
		&connectionID,
	)
	tests := []struct {
		name    string
		remote  *stubUsageCommandRemote
		openErr error
		wantErr string
	}{
		{
			name:    "remote open",
			openErr: errors.New("remote unavailable"),
			wantErr: "remote unavailable",
		},
		{
			name: "start rejected",
			remote: &stubUsageCommandRemote{
				startErr: notSubscription,
			},
			wantErr: "does not support Qwen Cloud usage sign-in",
		},
		{
			name: "poll failed",
			remote: &stubUsageCommandRemote{
				instructions: usageLoginInstructionsForTest(5),
				pollErr:      errors.New("device poll failed"),
				pollStatuses: []*authpb.UsageLoginStatus{{State: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING}},
			},
			wantErr: "device poll failed",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			exitCode, stdout, stderr, _ := runUsageLoginCommand(t, test.remote, test.openErr, "login", "qwen")
			if exitCode != 1 {
				t.Fatalf("exit code = %d, want 1; stdout=%q stderr=%q", exitCode, stdout, stderr)
			}
			if !strings.Contains(stderr, test.wantErr) {
				t.Fatalf("stderr = %q, want failure containing %q", stderr, test.wantErr)
			}
			if strings.Contains(stdout, usageLoginTestID) || strings.Contains(stderr, usageLoginTestID) {
				t.Fatalf("output exposed login identifier: stdout=%q stderr=%q", stdout, stderr)
			}
			if test.remote != nil && test.remote.closeCalls != 1 {
				t.Fatalf("close calls = %d, want 1", test.remote.closeCalls)
			}
		})
	}
}

func TestUsageLoginRejectsInvalidServerResponses(t *testing.T) {
	zero := int64(0)
	tests := []struct {
		name   string
		remote *stubUsageCommandRemote
	}{
		{name: "instructions", remote: &stubUsageCommandRemote{instructions: &authpb.UsageLoginInstructions{ConnectionId: "qwen", LoginId: usageLoginTestID}}},
		{name: "poll state", remote: &stubUsageCommandRemote{instructions: usageLoginInstructionsForTest(5), pollStatuses: []*authpb.UsageLoginStatus{{State: authpb.UsageLoginState_USAGE_LOGIN_STATE_UNSPECIFIED}}}},
		{name: "poll interval", remote: &stubUsageCommandRemote{instructions: usageLoginInstructionsForTest(5), pollStatuses: []*authpb.UsageLoginStatus{{State: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING, PollIntervalSeconds: &zero}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			exitCode, _, stderr, waits := runUsageLoginCommand(t, test.remote, nil, "login", "qwen")
			if exitCode != 1 || stderr == "" || test.remote.closeCalls != 1 {
				t.Fatalf("exit=%d stderr=%q closeCalls=%d", exitCode, stderr, test.remote.closeCalls)
			}
			if test.name == "instructions" && (len(waits) != 0 || len(test.remote.pollRequests) != 0) {
				t.Fatalf("invalid instructions waited %v and polled %d times", waits, len(test.remote.pollRequests))
			}
		})
	}
}
