// Package release finds the signed releases of a program on GitHub, checks who
// signed them and installs them.
//
// A release has one binary for each platform, named NAME_<os>_<arch> (with
// ".exe" on Windows), their sums (SHA256SUMS) and the signature of the sums
// (SHA256SUMS.minisig). The signature is made with minisign and a key that its
// owner keeps outside GitHub: whoever could change the files of a release could
// change its sums too, but not sign them. The comment that the signature covers
// says which program and version it is of.
//
// Install does everything in order. A program that shows or asks something
// between the steps calls them one by one: Check, Fetch, Try and Replace.
// What is replaced is kept, and Rollback puts it back.
package release

import (
	"errors"
	"fmt"
	"strings"

	"aead.dev/minisign"
)

// The files of a release beside its binaries.
const (
	SumsFile      = "SHA256SUMS"
	SignatureFile = SumsFile + ".minisig" // the signature of SumsFile
)

// Program is whose releases they are. All of it is needed: nothing is found or
// installed for a program that does not say its name, repository and key.
type Program struct {
	Name       string // of the command, the files and the signatures
	Repository string // on GitHub, as owner/name
	Key        string // the minisign public key that signs the releases
}

func (p Program) check() error {
	if p.Name == "" || p.Repository == "" || strings.TrimSpace(p.Key) == "" {
		return errors.New("the program does not say its name, its repository and the key of its releases")
	}
	return nil
}

// Asset is the name of the binary of a release for a platform.
func (p Program) Asset(goos, goarch string) string {
	n := p.Name + "_" + goos + "_" + goarch
	if goos == "windows" {
		n += ".exe"
	}
	return n
}

// SignedAs is the comment a signature covers: it ties the sums to their program
// and version, so those of one release are not taken for another's.
func (p Program) SignedAs(version string) string {
	return p.Name + " v" + strings.TrimPrefix(version, "v")
}

// PublicKey reads a minisign public key; "" is the one of the program.
func (p Program) PublicKey(text string) (minisign.PublicKey, error) {
	if text = strings.TrimSpace(text); text == "" {
		text = strings.TrimSpace(p.Key)
	}
	var k minisign.PublicKey
	if err := k.UnmarshalText([]byte(text)); err != nil {
		return k, fmt.Errorf("the public key cannot be read: %w", err)
	}
	return k, nil
}

// VerifySums checks that k signed the sums, and for this program and version.
func (p Program) VerifySums(k minisign.PublicKey, version string, sums, signature []byte) error {
	if !minisign.Verify(k, sums, signature) {
		return fmt.Errorf("the signature of release %s is not from %s's key; nothing was installed", version, p.Name)
	}
	var s minisign.Signature
	if err := s.UnmarshalText(signature); err != nil {
		return err
	}
	if s.TrustedComment != p.SignedAs(version) {
		return errors.New("the signature belongs to another release (" + s.TrustedComment + "); nothing was installed")
	}
	return nil
}
