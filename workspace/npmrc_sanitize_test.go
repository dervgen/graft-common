package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeNpmrcContent(t *testing.T) {
	raw := strings.Join([]string{
		"# project pnpm settings",
		"node-linker=hoisted",
		"shamefully-hoist=true",
		"auto-install-peers=true",
		"strict-peer-dependencies=false",
		"public-hoist-pattern[]=*eslint*",
		"registry=https://registry.npmmirror.com/",
		"@dervgen:registry=https://npm.pkg.github.com/",
		"//registry.npmjs.org/:_authToken=npm_SUPERSECRET123",
		"//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}",
		"_auth=dXNlcjpwYXNz",
		"_password=hunter2",
		"username=alice",
		"email=alice@example.com",
		"keyfile=/etc/ssl/private.key",
		"registry=https://user:pass@evil.example.com/",
		"@bad:registry=https://tok@evil.example.com/",
		"unknown-custom-key=secret-value",
	}, "\n")

	gotBytes, stripped := SanitizeNpmrcContent([]byte(raw))
	got := string(gotBytes)

	for _, want := range []string{
		"node-linker=hoisted",
		"shamefully-hoist=true",
		"auto-install-peers=true",
		"strict-peer-dependencies=false",
		"public-hoist-pattern[]=*eslint*",
		"registry=https://registry.npmmirror.com/",
		"@dervgen:registry=https://npm.pkg.github.com/",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("sanitized .npmrc missing safe directive %q:\n%s", want, got)
		}
	}

	for _, forbidden := range []string{
		"npm_SUPERSECRET123",
		"GITHUB_TOKEN",
		"dXNlcjpwYXNz",
		"hunter2",
		"alice",
		"private.key",
		"evil.example.com",
		"unknown-custom-key",
	} {
		if strings.Contains(got, forbidden) {
			t.Errorf("sanitized .npmrc leaked forbidden content %q:\n%s", forbidden, got)
		}
	}

	if stripped != 10 {
		t.Fatalf("stripped count = %d, want 10", stripped)
	}
}

func TestCollectSensitiveBwrapMaskArgsWithSanitizedNpmrc(t *testing.T) {
	wsDir := t.TempDir()
	tmpDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(wsDir, ".npmrc"), []byte("node-linker=hoisted\n//registry.npmjs.org/:_authToken=secret_tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("API_KEY=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	args, err := CollectSensitiveBwrapMaskArgsWithOptions(wsDir, "/work", false, BwrapMaskOptions{
		SanitizedTempDir: tmpDir,
	})
	if err != nil {
		t.Fatalf("CollectSensitiveBwrapMaskArgsWithOptions failed: %v", err)
	}

	var npmrcSrc, envSrc string
	for i := 0; i+2 < len(args); i++ {
		if args[i] == "--ro-bind" {
			switch args[i+2] {
			case "/work/.npmrc":
				npmrcSrc = args[i+1]
			case "/work/.env":
				envSrc = args[i+1]
			}
		}
	}

	if envSrc != "/dev/null" {
		t.Fatalf("/work/.env source = %q, want /dev/null", envSrc)
	}
	if npmrcSrc == "" || npmrcSrc == "/dev/null" {
		t.Fatalf("/work/.npmrc source = %q, want sanitized temp file under %s", npmrcSrc, tmpDir)
	}
	if !strings.HasPrefix(npmrcSrc, tmpDir) {
		t.Fatalf("/work/.npmrc source %q not inside tmpDir %q", npmrcSrc, tmpDir)
	}
	data, err := os.ReadFile(npmrcSrc)
	if err != nil {
		t.Fatalf("read sanitized .npmrc: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "node-linker=hoisted") {
		t.Fatalf("sanitized .npmrc missing node-linker=hoisted: %q", content)
	}
	if strings.Contains(content, "secret_tok") {
		t.Fatalf("sanitized .npmrc leaked authToken: %q", content)
	}
}
