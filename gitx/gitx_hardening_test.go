package gitx

import (
	"context"
	"strings"
	"testing"
)

func TestRunRejectsProtectedConfigOverrides(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		opts Options
		args []string
	}{
		{
			name: "ConfigArgs hooksPath",
			opts: Options{ConfigArgs: []string{"-c", "core.hooksPath=/tmp/evil"}},
			args: []string{"--version"},
		},
		{
			name: "ConfigArgs attached -c",
			opts: Options{ConfigArgs: []string{"-ccore.fsmonitor=/tmp/evil"}},
			args: []string{"--version"},
		},
		{
			name: "ConfigArgs alias",
			opts: Options{ConfigArgs: []string{"-c", "alias.st=!id"}},
			args: []string{"--version"},
		},
		{
			name: "leading args -c",
			opts: Options{},
			args: []string{"-c", "protocol.ext.allow=always", "--version"},
		},
		{
			name: "config-env override",
			opts: Options{ConfigArgs: []string{"--config-env=core.sshCommand=EVIL"}},
			args: []string{"--version"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Run(ctx, tc.opts, tc.args...)
			if err == nil || !strings.Contains(err.Error(), "refusing protected git config override") {
				t.Fatalf("expected protected override rejection, got err=%v", err)
			}
		})
	}

	// Benign config override must still succeed.
	res, err := Run(ctx, Options{ConfigArgs: []string{"-c", "user.name=GraftTest"}}, "--version")
	if err != nil || !strings.Contains(strings.ToLower(res.Stdout), "git version") {
		t.Fatalf("expected benign ConfigArgs to succeed, got stdout=%q err=%v", res.Stdout, err)
	}
}
