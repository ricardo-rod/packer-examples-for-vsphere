package safepath

import (
	"fmt"
	"os"
	"path/filepath"
)

func Absolute(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("path must be absolute and normalized")
	}
	for _, r := range path {
		if r < 32 {
			return "", fmt.Errorf("path contains control characters")
		}
	}
	return path, nil
}

func SafeParents(path string) error {
	current := filepath.Dir(path)
	for {
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("inspect parent: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("unsafe path parent")
		}
		uid, _, ok := syscallStatInfo(info.Sys())
		rootSticky := uid == 0 && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky != 0
		if !ok || (uid != 0 && uid != os.Getuid()) || (info.Mode().Perm()&0o022 != 0 && !rootSticky) {
			return fmt.Errorf("unsafe path parent ownership or mode")
		}
		next := filepath.Dir(current)
		if next == current {
			break
		}
		current = next
	}
	return nil
}

func ExistingRegular(path string, mode os.FileMode, max int64) (*os.File, error) {
	if _, err := Absolute(path); err != nil {
		return nil, err
	}
	if err := SafeParents(path); err != nil {
		return nil, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode().Perm() != mode || before.Size() > max {
		return nil, fmt.Errorf("unsafe file type, mode, or size")
	}
	uid, links, ok := syscallStatInfo(before.Sys())
	if !ok || uid != os.Getuid() || links != 1 {
		return nil, fmt.Errorf("unsafe file ownership or link count")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscallNoFollow, 0)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		file.Close()
		return nil, fmt.Errorf("file changed during validation")
	}
	return file, nil
}
