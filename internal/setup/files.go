package setup

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
)

type savedFile struct {
	path    string
	data    []byte
	mode    os.FileMode
	existed bool
}

type journal []savedFile

func (j *journal) replace(path string, data []byte, mode os.FileMode) error {
	return j.update(path, data, mode, false)
}

func (j *journal) remove(path string) error {
	return j.update(path, nil, 0, true)
}

func (j *journal) update(path string, data []byte, mode os.FileMode, del bool) error {
	old := savedFile{path: path}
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
	}
	if del {
		err = os.Remove(path)
	} else {
		if err = os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			err = config.WriteFileAtomic(path, data, mode)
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
			err = config.WriteFileAtomic(f.path, f.data, f.mode)
		} else {
			err = os.Remove(f.path)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("restore file: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (j *journal) publish(subsDir string, s config.Settings, clients []config.Client) error {
	if err := os.MkdirAll(subsDir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(subsDir)
	if err != nil {
		return err
	}
	keep := make(map[string]bool, len(clients))
	for _, c := range clients {
		if !filepath.IsLocal(c.SubHash) || filepath.Base(c.SubHash) != c.SubHash || c.SubHash == "." || keep[c.SubHash] {
			return errors.New("invalid or duplicate subscription name")
		}
		keep[c.SubHash] = true
		data := []byte(links.GenerateSubscriptionPayload(c, s))
		if err := j.replace(filepath.Join(subsDir, c.SubHash), data, 0644); err != nil {
			return err
		}
	}
	for _, e := range entries {
		if !e.IsDir() && !keep[e.Name()] {
			if err := j.remove(filepath.Join(subsDir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
