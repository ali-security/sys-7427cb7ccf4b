//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris
// +build darwin dragonfly freebsd linux netbsd openbsd solaris

package user

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestLookupFileFilterCapsReads verifies that the passwd and group lookups
// backing LookupUser, LookupUid, LookupGroup and LookupGid bound how much of
// the file is read, and do not read from non-regular files.
func TestLookupFileFilterCapsReads(t *testing.T) {
	tmpDir := t.TempDir()

	writeFile := func(name string, pad int, entry string) string {
		fileName := filepath.Join(tmpDir, name)
		data := append(bytes.Repeat([]byte("\n"), pad), entry...)
		if err := os.WriteFile(fileName, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return fileName
	}

	const (
		passwdEntry = "beyond:x:42:42::/home/beyond:/bin/sh\n"
		groupEntry  = "beyond:x:42:\n"
	)
	smallPasswd := writeFile("etc-passwd", 100, passwdEntry)
	smallGroup := writeFile("etc-group", 100, groupEntry)
	oversizedPasswd := writeFile("etc-passwd-large", maxUserFileBytes, passwdEntry)
	oversizedGroup := writeFile("etc-group-large", maxUserFileBytes, groupEntry)

	byUserName := func(u User) bool { return u.Name == "beyond" }
	byGroupName := func(g Group) bool { return g.Name == "beyond" }

	t.Run("below cap", func(t *testing.T) {
		u, err := lookupUserFileFilter(smallPasswd, byUserName)
		if err != nil {
			t.Fatal(err)
		}
		if u.Uid != 42 {
			t.Fatalf("unexpected uid: got %d, want 42", u.Uid)
		}
		g, err := lookupGroupFileFilter(smallGroup, byGroupName)
		if err != nil {
			t.Fatal(err)
		}
		if g.Gid != 42 {
			t.Fatalf("unexpected gid: got %d, want 42", g.Gid)
		}
	})

	t.Run("no match", func(t *testing.T) {
		_, err := lookupUserFileFilter(smallPasswd, func(u User) bool { return false })
		if !errors.Is(err, ErrNoPasswdEntries) {
			t.Fatalf("expected error %v, got %v", ErrNoPasswdEntries, err)
		}
		_, err = lookupGroupFileFilter(smallGroup, func(g Group) bool { return false })
		if !errors.Is(err, ErrNoGroupEntries) {
			t.Fatalf("expected error %v, got %v", ErrNoGroupEntries, err)
		}
	})

	t.Run("past cap", func(t *testing.T) {
		const expErr = "file exceeds"
		_, err := lookupUserFileFilter(oversizedPasswd, byUserName)
		if err == nil || !strings.Contains(err.Error(), expErr) {
			t.Fatalf("want %q, got %v", expErr, err)
		}
		_, err = lookupGroupFileFilter(oversizedGroup, byGroupName)
		if err == nil || !strings.Contains(err.Error(), expErr) {
			t.Fatalf("want %q, got %v", expErr, err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		_, err := lookupUserFileFilter(tmpDir, byUserName)
		if !errors.Is(err, errNotRegularFile) {
			t.Fatalf("expected error %v, got %v", errNotRegularFile, err)
		}
		_, err = lookupGroupFileFilter(tmpDir, byGroupName)
		if !errors.Is(err, errNotRegularFile) {
			t.Fatalf("expected error %v, got %v", errNotRegularFile, err)
		}
	})

	t.Run("device", func(t *testing.T) {
		if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
			t.Skip("depends on /dev/zero")
		}
		_, err := lookupUserFileFilter("/dev/zero", byUserName)
		if !errors.Is(err, errNotRegularFile) {
			t.Fatalf("expected error %v, got %v", errNotRegularFile, err)
		}
		_, err = lookupGroupFileFilter("/dev/zero", byGroupName)
		if !errors.Is(err, errNotRegularFile) {
			t.Fatalf("expected error %v, got %v", errNotRegularFile, err)
		}
	})
}
