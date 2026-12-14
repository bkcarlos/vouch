package cli

import (
	"context"
	"reflect"
	"testing"
)

func TestExtractEnvFlag(t *testing.T) {
	env, rest := extractEnvFlag([]string{"list", "--env", "/etc/vouch/vouch.env", "--status", "active"})
	if env != "/etc/vouch/vouch.env" {
		t.Fatalf("got env=%q, want /etc/vouch/vouch.env", env)
	}
	wantRest := []string{"list", "--status", "active"}
	if !reflect.DeepEqual(rest, wantRest) {
		t.Fatalf("got rest=%v, want %v", rest, wantRest)
	}

	env2, rest2 := extractEnvFlag([]string{"--env=/tmp/test.env", "create", "-u", "alice"})
	if env2 != "/tmp/test.env" {
		t.Fatalf("got env2=%q, want /tmp/test.env", env2)
	}
	wantRest2 := []string{"create", "-u", "alice"}
	if !reflect.DeepEqual(rest2, wantRest2) {
		t.Fatalf("got rest2=%v, want %v", rest2, wantRest2)
	}
}

func TestMoveLeadingPositionalToEnd(t *testing.T) {
	got := moveLeadingPositionalToEnd([]string{"alice", "--generate"})
	want := []string{"--generate", "alice"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	gotFlags := moveLeadingPositionalToEnd([]string{"-u", "alice", "--generate"})
	wantFlags := []string{"-u", "alice", "--generate"}
	if !reflect.DeepEqual(gotFlags, wantFlags) {
		t.Fatalf("got %v, want %v", gotFlags, wantFlags)
	}
}

func TestHelpDoesNotRequireDatabase(t *testing.T) {
	if err := RunUserCommand(context.Background(), []string{"--help"}); err != nil {
		t.Fatalf("expected --help to succeed without DB, got %v", err)
	}
	if err := RunUserCommand(context.Background(), []string{"create", "--help"}); err != nil {
		t.Fatalf("expected subcommand --help to succeed without DB, got %v", err)
	}
}
