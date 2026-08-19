package securefile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type Result struct{ Committed bool }

type CommitUncertainError struct{ Err error }

func (e *CommitUncertainError) Error() string {
	return "file committed but directory durability is uncertain: " + e.Err.Error()
}
func (e *CommitUncertainError) Unwrap() error { return e.Err }

type Hooks struct {
	BeforeRename  func()
	SyncDirectory func(int) error
}

func CheckNewTarget(path string) error {
	directory, name, err := openParent(path)
	if err != nil {
		return err
	}
	defer unix.Close(directory)
	return requireAbsent(directory, name)
}

func WriteNew(path string, payload []byte) (Result, error) {
	return WriteNewWithHooks(path, payload, Hooks{})
}

func Replace(path string, payload []byte) (Result, error) {
	directory, name, err := openParent(path)
	if err != nil {
		return Result{}, err
	}
	defer unix.Close(directory)
	if _, err := requireSafeExisting(directory, name); err != nil {
		return Result{}, err
	}
	temporary, err := temporaryName(name)
	if err != nil {
		return Result{}, err
	}
	fd, err := unix.Openat(directory, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return Result{}, fmt.Errorf("create replacement file: %w", err)
	}
	published := false
	defer func() {
		if !published {
			_ = unix.Unlinkat(directory, temporary, 0)
		}
	}()
	file := os.NewFile(uintptr(fd), temporary)
	if file == nil {
		unix.Close(fd)
		return Result{}, fmt.Errorf("open replacement file descriptor")
	}
	if _, err := file.Write(payload); err != nil {
		file.Close()
		return Result{}, fmt.Errorf("write replacement file: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return Result{}, fmt.Errorf("sync replacement file: %w", err)
	}
	if err := file.Close(); err != nil {
		return Result{}, fmt.Errorf("close replacement file: %w", err)
	}
	if err := unix.Renameat(directory, temporary, directory, name); err != nil {
		return Result{}, fmt.Errorf("publish replacement file: %w", err)
	}
	published = true
	if err := unix.Fsync(directory); err != nil {
		return Result{Committed: true}, &CommitUncertainError{Err: err}
	}
	return Result{Committed: true}, nil
}

func Read(path string, limit int) ([]byte, error) {
	directory, name, err := openParent(path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(directory)
	before, err := requireSafeExisting(directory, name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open secure file: %w", err)
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		unix.Close(fd)
		return nil, fmt.Errorf("open secure file descriptor")
	}
	defer file.Close()
	var opened unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil || opened.Dev != before.Dev || opened.Ino != before.Ino {
		return nil, fmt.Errorf("secure file changed while opening")
	}
	if err := validateExisting(opened); err != nil {
		return nil, err
	}
	payload, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(payload) > limit {
		return nil, fmt.Errorf("secure file is unreadable or exceeds size bound")
	}
	return payload, nil
}

func WriteNewWithHooks(path string, payload []byte, hooks Hooks) (Result, error) {
	directory, name, err := openParent(path)
	if err != nil {
		return Result{}, err
	}
	defer unix.Close(directory)
	if err := requireAbsent(directory, name); err != nil {
		return Result{}, err
	}
	temporary, err := temporaryName(name)
	if err != nil {
		return Result{}, err
	}
	fd, err := unix.Openat(directory, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return Result{}, fmt.Errorf("create temporary file: %w", err)
	}
	published := false
	defer func() {
		if !published {
			_ = unix.Unlinkat(directory, temporary, 0)
		}
	}()
	file := os.NewFile(uintptr(fd), temporary)
	if file == nil {
		unix.Close(fd)
		return Result{}, fmt.Errorf("open temporary file descriptor")
	}
	if _, err := file.Write(payload); err != nil {
		file.Close()
		return Result{}, fmt.Errorf("write temporary file: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return Result{}, fmt.Errorf("sync temporary file: %w", err)
	}
	if err := file.Close(); err != nil {
		return Result{}, fmt.Errorf("close temporary file: %w", err)
	}
	if hooks.BeforeRename != nil {
		hooks.BeforeRename()
	}
	if err := unix.Renameat2(directory, temporary, directory, name, unix.RENAME_NOREPLACE); err != nil {
		return Result{}, fmt.Errorf("publish file without replacement: %w", err)
	}
	published = true
	syncDirectory := unix.Fsync
	if hooks.SyncDirectory != nil {
		syncDirectory = hooks.SyncDirectory
	}
	if err := syncDirectory(directory); err != nil {
		return Result{Committed: true}, &CommitUncertainError{Err: err}
	}
	return Result{Committed: true}, nil
}

func openParent(path string) (int, string, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, "", fmt.Errorf("path must be absolute and normalized")
	}
	for _, character := range path {
		if character < 32 {
			return -1, "", fmt.Errorf("path contains control characters")
		}
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) == 0 || parts[len(parts)-1] == "" || parts[len(parts)-1] == "." || parts[len(parts)-1] == ".." {
		return -1, "", fmt.Errorf("path target is invalid")
	}
	directory, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", err
	}
	if err := safeDirectory(directory); err != nil {
		unix.Close(directory)
		return -1, "", err
	}
	for _, component := range parts[:len(parts)-1] {
		if component == "" || component == "." || component == ".." {
			unix.Close(directory)
			return -1, "", fmt.Errorf("path parent is invalid")
		}
		child, openErr := unix.Openat(directory, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			unix.Close(directory)
			return -1, "", fmt.Errorf("open path parent: %w", openErr)
		}
		unix.Close(directory)
		directory = child
		if err := safeDirectory(directory); err != nil {
			unix.Close(directory)
			return -1, "", err
		}
	}
	return directory, parts[len(parts)-1], nil
}

func safeDirectory(fd int) error {
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return err
	}
	mode := info.Mode & 0o7777
	rootSticky := info.Uid == 0 && mode&0o022 != 0 && mode&unix.S_ISVTX != 0
	if info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Nlink == 0 {
		return fmt.Errorf("unsafe path parent type")
	}
	if info.Uid != 0 && info.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("unsafe path parent owner")
	}
	if mode&0o022 != 0 && !rootSticky {
		return fmt.Errorf("unsafe path parent mode")
	}
	return nil
}

func requireSafeExisting(directory int, name string) (unix.Stat_t, error) {
	var info unix.Stat_t
	if err := unix.Fstatat(directory, name, &info, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return info, fmt.Errorf("inspect existing file: %w", err)
	}
	return info, validateExisting(info)
}

func validateExisting(info unix.Stat_t) error {
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Uid != uint32(os.Getuid()) || info.Mode&0o7777 != 0o600 || info.Nlink != 1 {
		return fmt.Errorf("existing file is unsafe")
	}
	return nil
}

func requireAbsent(directory int, name string) error {
	var info unix.Stat_t
	err := unix.Fstatat(directory, name, &info, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return fmt.Errorf("target already exists")
	}
	if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("inspect target: %w", err)
	}
	return nil
}

func temporaryName(target string) (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return "." + target + "." + hex.EncodeToString(random), nil
}
