package signing

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"aead.dev/minisign"
	"golang.org/x/term"
)

const shortest = 16 // characters of a password

// asker asks for a password.
type asker func(ctx context.Context, label string) (string, error)

// askTerminal does not show what is typed. Ctrl+C gives the terminal back as it
// was.
func askTerminal(ctx context.Context, label string) (string, error) {
	in := int(os.Stdin.Fd())
	before, err := term.GetState(in)
	if err != nil {
		return "", errors.New("the password has to be typed in a terminal, and this is not one")
	}
	fmt.Fprint(os.Stderr, label+": ")
	defer fmt.Fprintln(os.Stderr)
	type answer struct {
		text []byte
		err  error
	}
	typed := make(chan answer, 1)
	go func() {
		text, err := term.ReadPassword(in)
		typed <- answer{text, err}
	}()
	select {
	case a := <-typed:
		return string(a.text), a.err
	case <-ctx.Done():
		return "", errors.Join(ctx.Err(), term.Restore(in, before))
	}
}

// keyPath is where the private key is.
func (j *job) keyPath() (string, error) {
	if path := os.Getenv(j.Variable); path != "" {
		return path, nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, j.KeyFile), err
}

// orVariable tells how to use a key that is in another file.
func (j *job) orVariable() string {
	if j.Variable == "" {
		return ""
	}
	return " (" + j.Variable + " can name another file)"
}

// newKey makes the key, and writes its public half where the program and its
// installer take it from. It never takes the place of another key.
func (j *job) newKey(ctx context.Context) error {
	path, err := j.keyPath()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return existing(path)
	}
	// What can go wrong is seen before there is a key.
	for _, p := range j.AlsoIn {
		if _, _, err := j.look(p); err != nil {
			return err
		}
	}
	password, err := j.ask(ctx, fmt.Sprintf("Password for the new key (at least %d characters)", shortest))
	if err != nil {
		return err
	}
	if len(password) < shortest {
		return fmt.Errorf("the password is too short: it needs at least %d characters", shortest)
	}
	if again, err := j.ask(ctx, "The same password again"); err != nil {
		return err
	} else if again != password {
		return errors.New("the two passwords are not the same: no key was made")
	}
	public, private, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sealed, err := minisign.EncryptKey(password, private)
	if err != nil {
		return err
	}
	if err := writeNew(path, append(sealed, '\n')); err != nil {
		return err
	}
	before, _ := os.ReadFile(filepath.Join(j.root, j.PublicKey))
	files, err := j.writePublic(public)
	if err != nil {
		return fmt.Errorf("the key was made, in %s, but its public half (%s) could not be written: %w", path, public, err)
	}
	j.screen.say(fmt.Sprintf(`
The key is made. It is this file:

  %s

It is the private key that signs the versions of %s, closed with your password.
Without this file and its password, no version can be signed: do not delete it.

Now:
  1. Keep a copy of the file, with its password, in a password manager outside of this computer.
  2. Commit the public half, which is not a secret: %s.`, path, j.Program.Name, strings.Join(files, ", ")))
	if len(strings.TrimSpace(string(before))) > 0 {
		j.screen.say(`
There was another key before this one. What is installed trusts only that one, and will refuse
the versions that this one signs: it has to be installed again.`)
	}
	return nil
}

func existing(path string) error {
	return fmt.Errorf(`there is a key already, and nothing was changed: %s
What is installed trusts only the key it has, so another one is only for when that one was lost or stolen.
In that case, move the file to a safe place first`, path)
}

// writeNew writes a key where there is no file.
func writeNew(path string, sealed []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return existing(path)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(sealed)
	return errors.Join(err, f.Sync(), f.Close())
}

// writePublic puts the public half everywhere, and says in which files.
func (j *job) writePublic(public minisign.PublicKey) (files []string, err error) {
	text, err := public.MarshalText()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(j.root, j.PublicKey), append(text, '\n'), 0o644); err != nil {
		return nil, err
	}
	files = []string{j.PublicKey}
	for _, p := range j.AlsoIn {
		content, at, err := j.look(p)
		if err != nil {
			return nil, err
		}
		var out strings.Builder
		end := 0
		for _, m := range at {
			out.WriteString(content[end:m[2]] + public.String())
			end = m[3]
		}
		// A file that exists keeps its permissions.
		if err := os.WriteFile(filepath.Join(j.root, p.File), []byte(out.String()+content[end:]), 0o644); err != nil {
			return nil, err
		}
		files = append(files, p.File)
	}
	return files, nil
}

// look finds the key in a file: at has where each match and its group are.
func (j *job) look(p Place) (content string, at [][]int, err error) {
	re, err := regexp.Compile(p.Pattern)
	if err != nil {
		return "", nil, err
	}
	if re.NumSubexp() != 1 {
		return "", nil, fmt.Errorf("the pattern for %s needs one group, which is the key", p.File)
	}
	b, err := os.ReadFile(filepath.Join(j.root, p.File))
	if err != nil {
		return "", nil, err
	}
	at = re.FindAllStringSubmatchIndex(string(b), -1)
	for _, m := range at {
		if m[2] < 0 {
			return "", nil, fmt.Errorf("the pattern for %s matches without a key", p.File)
		}
	}
	if len(at) == 0 {
		return "", nil, fmt.Errorf("found no public key in %s: nothing there is like %s", p.File, p.Pattern)
	}
	return string(b), at, nil
}

// signer is the key once it is open, with its public half.
type signer struct {
	private minisign.PrivateKey
	public  minisign.PublicKey
}

// hasKey sees that there is a key to open, before any work.
func (j *job) hasKey() (path string, err error) {
	if path, err = j.keyPath(); err != nil {
		return "", err
	}
	_, err = os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf(`the key that signs the versions of %s is not here. It was looked for in
  %s%s
If you have a copy of it, put it there again.
If there is no copy, make another one with: make new-key`, j.Program.Name, path, j.orVariable())
	}
	return path, err
}

func (j *job) openKey(ctx context.Context) (signer, error) {
	path, err := j.hasKey()
	if err != nil {
		return signer{}, err
	}
	password, err := j.ask(ctx, "Password of the release key")
	if err != nil {
		return signer{}, err
	}
	private, err := minisign.PrivateKeyFromFile(password, path)
	if err != nil {
		return signer{}, fmt.Errorf("the key in %s does not open. Is this its password? (%w)", path, err)
	}
	public, _ := private.Public().(minisign.PublicKey)
	if err := j.trusts(public); err != nil {
		return signer{}, fmt.Errorf("the key in %s is not the right one: %w", path, err)
	}
	return signer{private, public}, nil
}

// trusts says whether what is installed, which knows one key, takes what this
// one signs. All the places have to have it.
func (j *job) trusts(public minisign.PublicKey) error {
	refuse := func(file string) error {
		return fmt.Errorf(`%s has another public key, so what is installed would refuse what this one signs.
Use the key that is the pair of that file%s. If this one is new, write its public half there first:
  %s`, file, j.orVariable(), public)
	}
	known, err := j.Program.PublicKey("")
	if err != nil {
		return fmt.Errorf("%s: %w", j.PublicKey, err)
	}
	if !public.Equal(known) {
		return refuse(j.PublicKey)
	}
	for _, p := range j.AlsoIn {
		content, at, err := j.look(p)
		if err != nil {
			return err
		}
		for _, m := range at {
			if content[m[2]:m[3]] != public.String() {
				return refuse(p.File)
			}
		}
	}
	return nil
}
