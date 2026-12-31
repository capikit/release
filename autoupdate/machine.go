package autoupdate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Machine says where to look for a server of a program on this machine. The
// zero value is not useful: start from ThisMachine, which tests replace.
type Machine struct {
	// Name is the one of the program: its database is NAME.db.
	Name string
	// Executable is the running binary, symlinks resolved.
	Executable string
	// ServiceBinary is the binary the service runs (/opt/NAME/bin/NAME).
	ServiceBinary string
	// Units are the systemd unit files of the service.
	Units []string
	// DataDirs are folders a server on this machine keeps its database in.
	DataDirs []string
}

// ThisMachine is the layout that installing a server creates: /opt/NAME, with
// bin/NAME and data in it, and the unit NAME.service. dataDir is the folder that
// the settings name, when they do. For a binary under /opt, the folder data
// beside it counts too (PREFIX/bin/NAME and PREFIX/data).
func ThisMachine(name, dataDir string) Machine {
	unit := name + ".service"
	m := Machine{
		Name:          name,
		ServiceBinary: "/opt/" + name + "/bin/" + name,
		Units:         []string{"/etc/systemd/system/" + unit, "/lib/systemd/system/" + unit, "/usr/lib/systemd/system/" + unit},
		DataDirs:      []string{"/opt/" + name + "/data"},
	}
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		m.Executable = exe
		// A server installed for everyone keeps its data beside its binary.
		// A person's own ~/.NAME/data does not make the machine a server:
		// the update replaces the file, and that server picks the new version
		// up when it is started again.
		if strings.HasPrefix(exe, "/opt/") {
			m.DataDirs = append(m.DataDirs, filepath.Join(filepath.Dir(filepath.Dir(exe)), "data"))
		}
	}
	if dataDir != "" {
		m.DataDirs = append(m.DataDirs, dataDir)
	}
	return m
}

// IsServer reports whether this machine runs a server of the program, and why:
// the running binary is the service's, the service's unit is installed, or a
// server's database is in one of the data folders. A file that exists but
// cannot be read (the service's 0700 data folder) still counts.
func (m Machine) IsServer() (bool, string) {
	if m.Executable != "" && m.ServiceBinary != "" && filepath.Clean(m.Executable) == filepath.Clean(m.ServiceBinary) {
		return true, "this " + m.Name + " is the service's binary " + m.ServiceBinary
	}
	for _, u := range m.Units {
		if exists(u) {
			return true, "the service unit " + u + " is installed"
		}
	}
	for _, d := range m.DataDirs {
		if exists(filepath.Join(d, m.Name+".db")) {
			return true, "a server's database is in " + d
		}
	}
	return false, ""
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil || errors.Is(err, fs.ErrPermission)
}
