package setup

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/transport"
)

type savedFile struct {
	path    string
	data    []byte
	mode    os.FileMode
	existed bool
	// derived files are rebuilt from SQLite, so they skip fsync.
	derived bool
}

func (f savedFile) write(data []byte, mode os.FileMode) error {
	if f.derived {
		return config.WriteFileAtomicNoSync(f.path, data, mode)
	}
	return config.WriteFileAtomic(f.path, data, mode)
}

type journal []savedFile

func (j *journal) replace(path string, data []byte, mode os.FileMode) error {
	return j.update(savedFile{path: path}, data, mode, false)
}

func (j *journal) remove(path string) error {
	return j.update(savedFile{path: path}, nil, 0, true)
}

func (j *journal) update(old savedFile, data []byte, mode os.FileMode, del bool) error {
	path := old.path
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if !info.Mode().IsRegular() {
			return fmt.Errorf("expected a regular file at %s", path)
		}
		old.existed = true
		old.mode = info.Mode().Perm()
		old.data, err = os.ReadFile(path)
		if err != nil {
			return err
		}
		if !del && bytes.Equal(data, old.data) && mode == old.mode {
			return nil
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	case del:
		return nil
	}
	if del {
		err = os.Remove(path)
	} else {
		if err = os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			err = old.write(data, mode)
		}
	}
	if err != nil {
		return err
	}
	*j = append(*j, old)
	return nil
}

func (j *journal) write(files map[string][]byte, mode os.FileMode) (bool, error) {
	before := len(*j)
	for path, data := range files {
		if err := j.replace(path, data, mode); err != nil {
			return false, err
		}
	}
	return len(*j) != before, nil
}

func (j journal) rollback() error {
	var errs []error
	for i := len(j) - 1; i >= 0; i-- {
		f := j[i]
		var err error
		if f.existed {
			err = f.write(f.data, f.mode)
		} else {
			err = os.Remove(f.path)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("restore file: %w", err))
		}
	}
	return errors.Join(errs...)
}

// subsMode returns 0640 only when new files in dir belong to the nginx group; otherwise nginx workers need world read.
func subsMode(dir string) os.FileMode {
	group, err := user.LookupGroup("nginx")
	if err != nil {
		return 0o644
	}
	info, err := os.Stat(dir)
	if err != nil {
		return 0o644
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || strconv.FormatUint(uint64(st.Gid), 10) != group.Gid {
		return 0o644
	}
	// Only a setgid directory passes its group on to the files the root daemon creates.
	if info.Mode()&os.ModeSetgid == 0 {
		return 0o644
	}
	return 0o640
}

func (j *journal) publish(subsDir string, s config.Settings, clients []config.Client) error {
	if err := os.MkdirAll(subsDir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(subsDir)
	if err != nil {
		return err
	}
	mode := subsMode(subsDir)
	keep := make(map[string]bool, len(clients))
	for _, c := range clients {
		if !transport.IsValidSubHash(c.SubHash) || keep[c.SubHash] {
			return fmt.Errorf("client %s has an invalid or duplicate subscription token", c.Name)
		}
		keep[c.SubHash] = true
		data := []byte(links.GenerateSubscriptionPayload(c, s))
		if err := j.update(savedFile{path: filepath.Join(subsDir, c.SubHash), derived: true}, data, mode, false); err != nil {
			return err
		}
	}
	for _, e := range entries {
		if !e.IsDir() && !keep[e.Name()] {
			if err := j.update(savedFile{path: filepath.Join(subsDir, e.Name()), derived: true}, nil, 0, true); err != nil {
				return err
			}
		}
	}
	return nil
}
