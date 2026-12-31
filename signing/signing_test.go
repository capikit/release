package signing

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aead.dev/minisign"

	"github.com/capikit/release"
)

// Making or opening a key takes seconds and 1 GB, so that nobody tries many
// passwords: the tests do it as few times as they can.
const password = "a long made-up one"

// say answers what is asked, in order.
func say(answers ...string) asker {
	return func(string) (string, error) { a := answers[0]; answers = answers[1:]; return a, nil }
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func missing(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, os.ErrNotExist)
}

const publicKey = "internal/release.pub"

// tool is a repository whose servers know this key, with a list of birds.
func tool(k string) Tool {
	return Tool{Program: release.Program{Name: "tool", Repository: "ana/tool", Key: k}, PublicKey: publicKey,
		KeyFile: "family/release.key", Variable: "TOOL_RELEASE_KEY",
		Lists: []List{{Name: "birds", File: "birds.txt", Sign: func(list []byte, key minisign.PrivateKey) (string, []byte, string, error) {
			if len(list) == 0 {
				return "", nil, "", errors.New("no birds")
			}
			return "birds.signed", minisign.Sign(key, list), "the birds", nil
		}}}}
}

// The whole way: the key is made once, opens with its password before
// anything runs, and signs only what the check lets through.
func TestFromTheKeyToTheSignatures(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("TOOL_RELEASE_KEY", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	if err := os.MkdirAll(filepath.Dir(publicKey), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := tool("").run([]string{"new"}, say(password, password)); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "config", "family", "release.key")
	if st, err := os.Stat(key); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the key is not where it should be, for its owner alone: %v %v", st, err)
	}
	if err := tool("").run([]string{"new"}, say()); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Errorf("a second key took the place of the first: %v", err)
	}
	pub, err := minisign.PublicKeyFromFile(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	ours := tool(pub.String())
	t.Setenv("TOOL_RELEASE_KEY", filepath.Join(dir, "moved.key"))
	if err := os.Rename(key, filepath.Join(dir, "moved.key")); err != nil {
		t.Fatal(err)
	}

	const text = "abc  tool_linux_amd64\n"
	sums := filepath.Join(dir, "SHA256SUMS")
	check := func(script string) []string {
		return []string{"sign", "v1.2.3", sums, "--", "sh", "-c", script, "sh", sums}
	}
	const make = `echo "abc  tool_linux_amd64" > "$1"`
	if err := ours.run(check(make), say("another password")); err == nil || !missing(sums) {
		t.Errorf("the check ran before the key was open: %v", err)
	}
	signature := filepath.Join(dir, release.SignatureFile)
	if err := ours.run(check(make+"; exit 1"), say(password)); err == nil || !missing(signature) {
		t.Errorf("signed what the check refused: %v", err)
	}
	if err := ours.run(check(make), say(password)); err != nil {
		t.Fatal(err)
	}
	sig, _ := os.ReadFile(signature)
	if err := ours.Program.VerifySums(pub, "v1.2.3", []byte(text), sig); err != nil {
		t.Error(err)
	}
	if err := ours.Program.VerifySums(pub, "v1.2.4", []byte(text), sig); err == nil {
		t.Error("the signature of one version was good for another")
	}

	list := filepath.Join(dir, "birds.txt")
	write(t, list, "wren")
	if err := ours.run([]string{"birds", list}, say(password)); err != nil {
		t.Fatal(err)
	}
	signed, _ := os.ReadFile(filepath.Join(dir, "birds.signed"))
	if !minisign.Verify(pub, []byte("wren"), signed) {
		t.Errorf("the list is not signed: %q", signed)
	}
}

// opened is a signer whose key was never in a file.
func opened(t *testing.T) signer {
	t.Helper()
	pub, private, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{private, pub}
}

func TestListToSign(t *testing.T) {
	s, dir, birds := opened(t), t.TempDir(), tool("").Lists[0]
	list := filepath.Join(dir, "birds.txt")
	if err := birds.sign(s, list, false); err == nil {
		t.Error("signed a list that is not there")
	}
	if err := birds.sign(s, list, true); err != nil {
		t.Errorf("the check found nothing to sign: %v", err)
	}
	write(t, list, "")
	if err := birds.sign(s, list, true); err == nil || !strings.Contains(err.Error(), "no birds") {
		t.Errorf("signed what the list refuses: %v", err)
	}
	if !missing(filepath.Join(dir, "birds.signed")) {
		t.Error("a list that was refused is signed")
	}
}

// Servers know one key: what another one signs would reach them and be refused.
func TestOnlyTheKeyServersKnow(t *testing.T) {
	s, other := opened(t), opened(t)
	if err := tool(other.public.String()).trusts(s.public); err == nil || !strings.Contains(err.Error(), publicKey) {
		t.Errorf("another key: %v", err)
	}
	if err := tool(s.public.String()).trusts(s.public); err != nil {
		t.Error(err)
	}
	for _, k := range []string{"", "unreadable"} {
		if err := tool(k).trusts(s.public); err == nil {
			t.Errorf("signed without knowing the key servers know: %q", k)
		}
	}
}

// What goes wrong is said, before a password is asked for when it can be.
func TestWhatGoesWrong(t *testing.T) {
	dir := t.TempDir()
	key, file := filepath.Join(dir, "release.key"), filepath.Join(dir, "file")
	write(t, file, "x")
	t.Setenv("TOOL_RELEASE_KEY", key)
	gone := errors.New("no terminal")
	noAnswer := func(string) (string, error) { return "", gone }
	onlyOne := func() asker {
		n := 0
		return func(string) (string, error) {
			if n++; n > 1 {
				return "", gone
			}
			return password, nil
		}
	}
	for _, c := range []struct {
		say  string
		args []string
		ask  asker
		want string
	}{
		{"no command", nil, say(), "use: "},
		{"no file", []string{"sign", "v1.2.3"}, say(), "use: "},
		{"an empty check", []string{"sign", "v1.2.3", file, "--"}, say(), "use: "},
		{"a check for a new key", []string{"new", "--", "true"}, say(), "use: "},
		{"not a version", []string{"sign", "latest", file}, say(), "not a release version"},
		{"a list there is not", []string{"fish", file}, say(), "birds birds.txt"},
		{"no key", []string{"sign", "v1.2.3", file}, say(), "TOOL_RELEASE_KEY"},
		{"no key for a list", []string{"birds", file}, say(), "TOOL_RELEASE_KEY"},
		{"no password", []string{"new"}, noAnswer, "no terminal"},
		{"no second password", []string{"new"}, onlyOne(), "no terminal"},
		{"a short password", []string{"new"}, say("short"), "too short"},
		{"two passwords", []string{"new"}, say(password, "another one"), "not the same"},
	} {
		if err := tool("").run(c.args, c.ask); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.say, err, c.want)
		}
	}
	if !missing(key) {
		t.Error("a key was made without its password")
	}
	t.Setenv("TOOL_RELEASE_KEY", file)
	if err := tool("").run([]string{"sign", "v1.2.3", file}, noAnswer); !errors.Is(err, gone) {
		t.Errorf("no password to sign: %v", err)
	}
	if err := tool("").run([]string{"sign", "v1.2.3", file}, say(password)); err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Errorf("a file that is not a key: %v", err)
	}
	if err := tool("").release(opened(t), "v1.2.3", filepath.Join(dir, "none")); err == nil {
		t.Error("signed sums that are not there")
	}
	t.Setenv("TOOL_RELEASE_KEY", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	if err := tool("").run([]string{"new"}, say(password, password)); err == nil {
		t.Error("no home folder")
	}
}
