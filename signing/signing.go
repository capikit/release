// Package signing is the command that signs what a program takes from GitHub:
// the sums of its releases, and the lists it has besides them.
//
// It runs on the machine of the releases' owner. The private key is encrypted
// with a password and never goes to GitHub. A repository has a small main with a
// Tool, and runs it with
//
//	release-sign new     # once: the key pair
//	release-sign sign VERSION SHA256SUMS [-- CHECK...]
//	release-sign LIST FILE [-- CHECK...]
//
// CHECK is a command that runs once the key is open and before the file is
// read: it may write it. Nothing is signed unless it succeeds, and a list it
// leaves out is one there is no need to sign.
package signing

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"aead.dev/minisign"
	"golang.org/x/term"

	"github.com/capikit/release"
)

// Tool is what a repository signs, and with which key.
type Tool struct {
	Program release.Program
	// PublicKey is the file, in the repository, that Program.Key comes from:
	// where the public half of a new key goes.
	PublicKey string
	// KeyFile is where the private key is, inside the user's folder of settings.
	// Variable is the one of the environment that names another file.
	KeyFile, Variable string
	Lists             []List
}

// List is what the key signs besides releases.
type List struct {
	Name string // the word of the command
	File string // what the file is usually called, for the help
	// Sign checks the list and signs it. name is the file that the result goes
	// to, beside the list, and said tells what was signed.
	Sign func(list []byte, key minisign.PrivateKey) (name string, signed []byte, said string, err error)
}

// asker asks for a password.
type asker func(label string) (string, error)

// Main runs the command with the arguments of the program.
func (t Tool) Main() {
	if err := t.run(os.Args[1:], ask); err != nil {
		fmt.Fprintln(os.Stderr, "release-sign:", err)
		os.Exit(1)
	}
}

func (t Tool) run(args []string, ask asker) error {
	path, err := t.keyPath()
	if err != nil {
		return err
	}
	var check []string
	whole := true // no "--" without a command after it
	if i := slices.Index(args, "--"); i >= 0 {
		args, check = args[:i], args[i+1:]
		whole = len(check) > 0
	}
	switch {
	case !whole:
	case len(args) == 1 && args[0] == "new" && check == nil:
		return newKey(path, t.PublicKey, ask)
	case len(args) == 3 && args[0] == "sign":
		if !release.Valid(args[1]) {
			return fmt.Errorf("%q is not a release version", args[1])
		}
		s, err := t.open(path, check, ask)
		if err != nil {
			return err
		}
		return t.release(s, args[1], args[2])
	case len(args) == 2:
		for _, l := range t.Lists {
			if l.Name == args[0] {
				s, err := t.open(path, check, ask)
				if err != nil {
					return err
				}
				return l.sign(s, args[1], len(check) > 0)
			}
		}
	}
	use := "use: release-sign new | release-sign sign VERSION SHA256SUMS [-- CHECK...]"
	for _, l := range t.Lists {
		use += " | release-sign " + l.Name + " " + l.File + " [-- CHECK...]"
	}
	return errors.New(use)
}

// keyPath is where the private key is.
func (t Tool) keyPath() (string, error) {
	if path := os.Getenv(t.Variable); path != "" {
		return path, nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, t.KeyFile), err
}

func ask(label string) (string, error) {
	fmt.Fprint(os.Stderr, label+": ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

// newKey makes the key, and writes its public half where the program takes it
// from. It never takes the place of another one.
func newKey(path, public string, ask asker) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s exists already: servers trust the key they have, so a new one is only for a lost or stolen key (move the old file away first)", path)
	}
	password, err := ask("Password for the new key (at least 12 characters)")
	if err != nil {
		return err
	}
	if len(password) < 12 {
		return errors.New("the password is too short")
	}
	if again, err := ask("The same password again"); err != nil {
		return err
	} else if again != password {
		return errors.New("the passwords are not the same")
	}
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sealed, err := minisign.EncryptKey(password, priv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, append(sealed, '\n'), 0o600); err != nil {
		return err
	}
	text, err := pub.MarshalText()
	if err != nil {
		return err
	}
	if err := os.WriteFile(public, append(text, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("Private key: %s (keep a copy somewhere safe, with its password)\nPublic key:  %s\n", path, public)
	return nil
}

// signer is the key once it is open, with its public half.
type signer struct {
	private minisign.PrivateKey
	public  minisign.PublicKey
}

// open asks for the password first: the check that follows takes a while, and
// whoever signs need not wait for it. The check never sees the password or the
// key.
func (t Tool) open(path string, check []string, ask asker) (signer, error) {
	if _, err := os.Stat(path); err != nil {
		return signer{}, fmt.Errorf("there is no key to sign with (%s says where it is, when it is not there): %w", t.Variable, err)
	}
	password, err := ask("Password of the release key")
	if err != nil {
		return signer{}, err
	}
	private, err := minisign.PrivateKeyFromFile(password, path)
	if err != nil {
		return signer{}, fmt.Errorf("the key does not open: %w", err)
	}
	public, _ := private.Public().(minisign.PublicKey)
	s := signer{private, public}
	if err := t.trusts(s.public); err != nil {
		return signer{}, err
	}
	if len(check) == 0 {
		return s, nil
	}
	fmt.Println("The key is open: there is nothing else to type.")
	cmd := exec.Command(check[0], check[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return signer{}, fmt.Errorf("not signed, the check failed: %w", err)
	}
	return s, nil
}

// trusts says whether servers, which know one key, take what this one signs.
func (t Tool) trusts(public minisign.PublicKey) error {
	k, err := t.Program.PublicKey("")
	if err != nil {
		return err
	}
	if !public.Equal(k) {
		return fmt.Errorf("this is not the key servers know (%s): they would refuse what it signs", t.PublicKey)
	}
	return nil
}

// release signs the sums of a version's files, next to them.
func (t Tool) release(s signer, version, sumsFile string) error {
	sums, err := os.ReadFile(sumsFile)
	if err != nil {
		return err
	}
	sig := minisign.SignWithComments(s.private, sums, t.Program.SignedAs(version), "signature of "+t.Program.Name+"'s "+filepath.Base(sumsFile))
	if err := t.Program.VerifySums(s.public, version, sums, sig); err != nil {
		return err
	}
	out := filepath.Join(filepath.Dir(sumsFile), release.SignatureFile)
	if err := os.WriteFile(out, sig, 0o644); err != nil {
		return err
	}
	fmt.Println("Signed:", out)
	return nil
}

// sign signs a list, next to it. A check that leaves no list said why there is
// nothing to sign.
func (l List) sign(s signer, file string, checked bool) error {
	b, err := os.ReadFile(file)
	if checked && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	name, signed, said, err := l.Sign(b, s.private)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(file), name), signed, 0o644); err != nil {
		return err
	}
	fmt.Println("Signed:", said)
	return nil
}
