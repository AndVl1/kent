package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"syscall"
	"time"

	"core/shared/config"
	authpb "core/shared/protoapi/gen/kent/api/auth"
	"core/shared/serverapi"
)

const (
	usageLoginRequestTimeout      = 45 * time.Second
	usageLoginWaitingText         = "Waiting for sign-in approval..."
	maxUsageLoginPollIntervalSecs = int64(math.MaxInt64) / int64(time.Second)
)

var (
	usageCommandUsage = commandUsage{
		title: "Usage:",
		lines: []string{
			"  " + config.Command + " usage login <connection>",
			"",
			"Sign in a Provider Connection that reports Qwen Cloud Token Plan usage.",
		},
	}
	usageLoginCommandUsage = leafCommandUsage(
		config.Command+" usage login <connection>",
		"Sign in a connection that reports Qwen Cloud usage through device authorization.",
		"",
		"The command prints the verification URL and sign-in state without displaying credentials.",
	)
)

type usageCommandRemote interface {
	StartUsageLogin(context.Context, *authpb.StartUsageLoginRequest) (*authpb.UsageLoginInstructions, error)
	PollUsageLogin(context.Context, *authpb.PollUsageLoginRequest) (*authpb.UsageLoginStatus, error)
	Close() error
}

type usageCommandRemoteOpener func(context.Context) (usageCommandRemote, error)

type usageCommand struct {
	openRemote usageCommandRemoteOpener
	wait       func(context.Context, time.Duration) error
}

func usageSubcommand(args []string, stdout io.Writer, stderr io.Writer) int {
	return usageCommand{
		openRemote: openUsageCommandRemote,
		wait:       waitUsageLoginInterval,
	}.run(args, stdout, stderr)
}

func (c usageCommand) run(args []string, stdout io.Writer, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fs := newCommandFlagSet(config.Command+" usage", stderr, usageCommandUsage)
		fs.Usage()
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	switch args[0] {
	case "login":
		return c.loginSubcommand(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown usage command: %s\n\n", args[0])
		fs := newCommandFlagSet(config.Command+" usage", stderr, usageCommandUsage)
		fs.Usage()
		return 2
	}
}

func (c usageCommand) loginSubcommand(args []string, stdout io.Writer, stderr io.Writer) int {
	fs := newCommandFlagSet(config.Command+" usage login", stderr, usageLoginCommandUsage)
	if ok, exitCode := parseCommandFlags(fs, args); !ok {
		return exitCode
	}
	if len(fs.Args()) != 1 {
		fmt.Fprintln(stderr, "usage login requires exactly one connection ID")
		return 2
	}
	connectionID, err := config.ParseConnectionID(fs.Args()[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if c.openRemote == nil || c.wait == nil {
		fmt.Fprintln(stderr, "usage login command is not configured")
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	remote, err := c.openRemote(ctx)
	if err != nil {
		return writeUsageLoginFailure(stderr, ctx, err)
	}
	defer func() { _ = remote.Close() }()
	instructions, err := startUsageLogin(ctx, remote, connectionID)
	if err != nil {
		return writeUsageLoginFailure(stderr, ctx, err)
	}
	if err := validateUsageLoginInstructions(instructions, connectionID); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(
		stdout,
		"Open this verification URL to sign in connection %s:\n%s\n",
		connectionID,
		instructions.GetVerificationUrl(),
	)
	fmt.Fprintln(stdout, usageLoginWaitingText)
	interval := time.Duration(instructions.GetPollIntervalSeconds()) * time.Second
	for {
		if err := c.wait(ctx, interval); err != nil {
			return writeUsageLoginFailure(stderr, ctx, err)
		}
		status, err := pollUsageLogin(ctx, remote, connectionID, instructions.GetLoginId())
		if err != nil {
			return writeUsageLoginFailure(stderr, ctx, err)
		}
		if status == nil {
			fmt.Fprintln(stderr, "server returned an empty usage sign-in state")
			return 1
		}
		switch status.GetState() {
		case authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING:
			if status.PollIntervalSeconds == nil {
				continue
			}
			seconds := status.GetPollIntervalSeconds()
			if seconds <= 0 || seconds > maxUsageLoginPollIntervalSecs {
				fmt.Fprintln(stderr, "server returned an invalid usage sign-in poll interval")
				return 1
			}
			interval = time.Duration(seconds) * time.Second
		case authpb.UsageLoginState_USAGE_LOGIN_STATE_COMPLETE:
			fmt.Fprintf(stdout, "Signed in connection %s for subscription usage.\n", connectionID)
			return 0
		case authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED:
			fmt.Fprintf(
				stderr,
				"Sign-in for connection %s expired. Run `%s usage login %s` again.\n",
				connectionID, config.Command, connectionID,
			)
			return 1
		case authpb.UsageLoginState_USAGE_LOGIN_STATE_DENIED:
			fmt.Fprintf(stderr, "Sign-in for connection %s was denied.\n", connectionID)
			return 1
		default:
			fmt.Fprintf(stderr, "server returned an invalid usage sign-in state %v\n", status.GetState())
			return 1
		}
	}
}

func startUsageLogin(
	ctx context.Context,
	remote usageCommandRemote,
	connectionID config.ConnectionID,
) (*authpb.UsageLoginInstructions, error) {
	rpcCtx, cancel := context.WithTimeout(ctx, usageLoginRequestTimeout)
	defer cancel()
	return remote.StartUsageLogin(rpcCtx, &authpb.StartUsageLoginRequest{ConnectionId: string(connectionID)})
}

func pollUsageLogin(
	ctx context.Context,
	remote usageCommandRemote,
	connectionID config.ConnectionID,
	loginID string,
) (*authpb.UsageLoginStatus, error) {
	rpcCtx, cancel := context.WithTimeout(ctx, usageLoginRequestTimeout)
	defer cancel()
	return remote.PollUsageLogin(rpcCtx, &authpb.PollUsageLoginRequest{
		ConnectionId: string(connectionID),
		LoginId:      loginID,
	})
}

func validateUsageLoginInstructions(
	instructions *authpb.UsageLoginInstructions,
	connectionID config.ConnectionID,
) error {
	if instructions == nil ||
		instructions.GetConnectionId() != string(connectionID) ||
		instructions.GetLoginId() == "" ||
		instructions.GetVerificationUrl() == "" ||
		instructions.GetPollIntervalSeconds() <= 0 ||
		instructions.GetPollIntervalSeconds() > maxUsageLoginPollIntervalSecs {
		return errors.New("server returned invalid usage sign-in instructions")
	}
	return nil
}

func waitUsageLoginInterval(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func openUsageCommandRemote(ctx context.Context) (usageCommandRemote, error) {
	_, remote, err := openBindingCommandRemote(ctx, ".")
	if err != nil {
		return nil, err
	}
	return remote, nil
}

func writeUsageLoginFailure(stderr io.Writer, ctx context.Context, err error) int {
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "Interrupted")
		return 130
	}
	fmt.Fprintln(stderr, usageLoginErrorText(err))
	return 1
}

func usageLoginErrorText(err error) string {
	var failure *serverapi.ConnectionFailure
	if errors.As(err, &failure) {
		details := failure.Details
		switch details.GetReason() {
		case authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_FOUND:
			if id := details.GetConnectionId(); id != "" {
				return fmt.Sprintf("Connection %q is not defined.", id)
			}
			return "Connection is not defined."
		case authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_SUBSCRIPTION:
			if id := details.GetConnectionId(); id != "" {
				return fmt.Sprintf(
					"Connection %q does not support Qwen Cloud usage sign-in. Configure it with protocol responses, usage = \"qwen-cloud\", and an API-key environment variable.",
					id,
				)
			}
			return "Connection does not support Qwen Cloud usage sign-in. Configure it with protocol responses, usage = \"qwen-cloud\", and an API-key environment variable."
		}
	}
	return err.Error()
}
