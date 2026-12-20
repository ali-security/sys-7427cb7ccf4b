package user

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestUserParseLine(t *testing.T) {
	var (
		a, b string
		c    []string
		d    int
	)

	parseLine([]byte(""), &a, &b)
	if a != "" || b != "" {
		t.Fatalf("a and b should be empty ('%v', '%v')", a, b)
	}

	parseLine([]byte("a"), &a, &b)
	if a != "a" || b != "" {
		t.Fatalf("a should be 'a' and b should be empty ('%v', '%v')", a, b)
	}

	parseLine([]byte("bad boys:corny cows"), &a, &b)
	if a != "bad boys" || b != "corny cows" {
		t.Fatalf("a should be 'bad boys' and b should be 'corny cows' ('%v', '%v')", a, b)
	}

	parseLine([]byte(""), &c)
	if len(c) != 0 {
		t.Fatalf("c should be empty (%#v)", c)
	}

	parseLine([]byte("d,e,f:g:h:i,j,k"), &c, &a, &b, &c)
	if a != "g" || b != "h" || len(c) != 3 || c[0] != "i" || c[1] != "j" || c[2] != "k" {
		t.Fatalf("a should be 'g', b should be 'h', and c should be ['i','j','k'] ('%v', '%v', '%#v')", a, b, c)
	}

	parseLine([]byte("::::::::::"), &a, &b, &c)
	if a != "" || b != "" || len(c) != 0 {
		t.Fatalf("a, b, and c should all be empty ('%v', '%v', '%#v')", a, b, c)
	}

	parseLine([]byte("not a number"), &d)
	if d != 0 {
		t.Fatalf("d should be 0 (%v)", d)
	}

	parseLine([]byte("b:12:c"), &a, &d, &b)
	if a != "b" || b != "c" || d != 12 {
		t.Fatalf("a should be 'b' and b should be 'c', and d should be 12 ('%v', '%v', %v)", a, b, d)
	}
}

func TestUserParsePasswd(t *testing.T) {
	users, err := ParsePasswdFilter(strings.NewReader(`
root:x:0:0:root:/root:/bin/bash
adm:x:3:4:adm:/var/adm:/bin/false
this is just some garbage data
`), nil)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("Expected 3 users, got %v", len(users))
	}
	if users[0].Uid != 0 || users[0].Name != "root" {
		t.Fatalf("Expected users[0] to be 0 - root, got %v - %v", users[0].Uid, users[0].Name)
	}
	if users[1].Uid != 3 || users[1].Name != "adm" {
		t.Fatalf("Expected users[1] to be 3 - adm, got %v - %v", users[1].Uid, users[1].Name)
	}
}

// TestParsePasswdFileCapsReads asserts the boundary behavior of the read cap:
// well below, ending exactly at, and past maxUserFileBytes.
func TestParsePasswdFileCapsReads(t *testing.T) {
	beyond := []byte("\nbeyond:x:42:42::/home/beyond:/bin/sh\n")

	for _, tc := range []struct {
		name     string
		padBytes int
		expUIDs  []int
		expErr   string
	}{
		{
			name:     "pad below cap, beyond is parsed",
			padBytes: 100,
			expUIDs:  []int{42},
		},
		{
			name:     "beyond ends exactly at cap, is parsed",
			padBytes: maxUserFileBytes - len(beyond),
			expUIDs:  []int{42},
		},
		{
			name:     "pad past cap, read errors out",
			padBytes: maxUserFileBytes,
			expErr:   "file exceeds",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			fileName := filepath.Join(tmpDir, "etc-passwd")

			// Pad with blank lines, which ParsePasswdFilter skips.
			pad := bytes.Repeat([]byte("\n"), tc.padBytes)

			data := append(pad, beyond...)
			err := os.WriteFile(fileName, data, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			users, err := ParsePasswdFile(fileName)
			if tc.expErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tc.expErr) {
					t.Fatalf("unexpected error: %s", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			haveUIDs := make([]int, 0, len(users))
			for _, u := range users {
				haveUIDs = append(haveUIDs, u.Uid)
			}
			if !reflect.DeepEqual(haveUIDs, tc.expUIDs) {
				t.Fatalf("unexpected uids: got %v, want %v", haveUIDs, tc.expUIDs)
			}
		})
	}
}

// TestParsePasswdFileOpenErrors verifies that non-regular and missing files are rejected.
func TestParsePasswdFileOpenErrors(t *testing.T) {
	tmpDir := t.TempDir()

	tests := []struct {
		doc      string
		fileName string
		expError error
	}{
		{
			doc:      "directory",
			fileName: tmpDir,
			expError: errNotRegularFile,
		},
		{
			doc:      "device",
			fileName: "/dev/zero",
			expError: errNotRegularFile,
		},
		{
			doc:      "not found",
			fileName: filepath.Join(tmpDir, "missing"),
			expError: os.ErrNotExist,
		},
	}
	for _, tc := range tests {
		t.Run(tc.doc, func(t *testing.T) {
			if tc.doc == "device" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
				t.Skip("depends on /dev/zero")
			}

			_, err := ParsePasswdFile(tc.fileName)
			if !errors.Is(err, tc.expError) {
				t.Fatalf("expected error %v, got %v", tc.expError, err)
			}
		})
	}
}

func TestParsePasswdFilterDevZero(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("depends on /dev/zero")
	}
	dn, err := os.Open("/dev/zero")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dn.Close() }()

	const expErr = "bufio.Scanner: token too long"
	_, err = ParsePasswdFilter(dn, nil)
	if err == nil || !strings.Contains(err.Error(), expErr) {
		t.Fatalf("want %q, got %v", expErr, err)
	}
}

func TestUserParseGroup(t *testing.T) {
	groups, err := ParseGroupFilter(strings.NewReader(`
root:x:0:root
adm:x:4:root,adm,daemon
this is just some garbage data
`+largeGroup()), nil)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if len(groups) != 4 {
		t.Fatalf("Expected 4 groups, got %v", len(groups))
	}
	if groups[0].Gid != 0 || groups[0].Name != "root" || len(groups[0].List) != 1 {
		t.Fatalf("Expected groups[0] to be 0 - root - 1 member, got %v - %v - %v", groups[0].Gid, groups[0].Name, len(groups[0].List))
	}
	if groups[1].Gid != 4 || groups[1].Name != "adm" || len(groups[1].List) != 3 {
		t.Fatalf("Expected groups[1] to be 4 - adm - 3 members, got %v - %v - %v", groups[1].Gid, groups[1].Name, len(groups[1].List))
	}
}

// TestParseGroupFileCapsReads asserts the boundary behavior of the read cap:
// well below, ending exactly at, and past maxUserFileBytes.
func TestParseGroupFileCapsReads(t *testing.T) {
	beyond := []byte("\nbeyond:x:42:\n")

	for _, tc := range []struct {
		name     string
		padBytes int
		expGIDs  []int
		expErr   string
	}{
		{
			name:     "pad below cap, beyond is parsed",
			padBytes: 100,
			expGIDs:  []int{42},
		},
		{
			name:     "beyond ends exactly at cap, is parsed",
			padBytes: maxUserFileBytes - len(beyond),
			expGIDs:  []int{42},
		},
		{
			name:     "pad past cap, read errors out",
			padBytes: maxUserFileBytes,
			expErr:   "file exceeds",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			fileName := filepath.Join(tmpDir, "etc-group")

			pattern := []byte("# padding\n")
			pad := bytes.Repeat(pattern, (tc.padBytes+len(pattern)-1)/len(pattern))[:tc.padBytes]
			if len(pad) > 0 && pad[len(pad)-1] != '\n' {
				pad[len(pad)-1] = '\n'
			}

			data := append(pad, beyond...)
			err := os.WriteFile(fileName, data, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			gids, err := ParseGroupFile(fileName)
			if tc.expErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tc.expErr) {
					t.Fatalf("unexpected error: %s", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			haveGids := make([]int, 0, len(gids))
			for _, g := range gids {
				haveGids = append(haveGids, g.Gid)
			}
			if !reflect.DeepEqual(haveGids, tc.expGIDs) {
				t.Fatalf("unexpected gids: got %v, want %v", gids, tc.expGIDs)
			}
		})
	}
}

// TestParseGroupFileOpenErrors verifies that non-regular and missing files are rejected.
func TestParseGroupFileOpenErrors(t *testing.T) {
	tests := []struct {
		doc      string
		fileName string
		expError error
	}{
		{
			doc:      "directory",
			fileName: t.TempDir(),
			expError: errNotRegularFile,
		},
		{
			doc:      "device",
			fileName: "/dev/zero",
			expError: errNotRegularFile,
		},
		{
			doc:      "not found",
			fileName: filepath.Join(t.TempDir(), "missing"),
			expError: os.ErrNotExist,
		},
	}
	for _, tc := range tests {
		t.Run(tc.doc, func(t *testing.T) {
			if tc.doc == "device" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
				t.Skip("depends on /dev/zero")
			}

			_, err := ParseGroupFile(tc.fileName)
			if !errors.Is(err, tc.expError) {
				t.Fatalf("expected error %v, got %v", tc.expError, err)
			}
		})
	}
}

func TestParseGroupFilterDevZero(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("depends on /dev/zero")
	}
	dn, err := os.Open("/dev/zero")
	if err != nil {
		t.Fatal(err)
	}
	const expErr = "bufio.Scanner: token too long"
	_, err = ParseGroupFilter(dn, nil)
	if err == nil || !strings.Contains(err.Error(), expErr) {
		t.Fatalf("want %q, got %v", expErr, err)
	}
}

// TestGetExecUserPathCapsReads verifies that GetExecUserPath and
// ParseGroupFileFilter bound how much of a user-database file is read, and
// do not read from non-regular files.
func TestGetExecUserPathCapsReads(t *testing.T) {
	tmpDir := t.TempDir()
	passwdPath := filepath.Join(tmpDir, "etc-passwd")
	if err := os.WriteFile(passwdPath, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pattern := []byte("# padding\n")
	data := append(bytes.Repeat(pattern, maxUserFileBytes/len(pattern)+1), []byte("grp:x:1234:root\n")...)
	groupPath := filepath.Join(tmpDir, "etc-group")
	if err := os.WriteFile(groupPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("oversized group file", func(t *testing.T) {
		const expErr = "file exceeds"
		_, err := GetExecUserPath("root", nil, passwdPath, groupPath)
		if err == nil || !strings.Contains(err.Error(), expErr) {
			t.Fatalf("want %q, got %v", expErr, err)
		}
		_, err = ParseGroupFileFilter(groupPath, nil)
		if err == nil || !strings.Contains(err.Error(), expErr) {
			t.Fatalf("want %q, got %v", expErr, err)
		}
	})

	t.Run("oversized passwd file", func(t *testing.T) {
		const expErr = "file exceeds"
		_, err := GetExecUserPath("root", nil, groupPath, passwdPath)
		if err == nil || !strings.Contains(err.Error(), expErr) {
			t.Fatalf("want %q, got %v", expErr, err)
		}
	})

	t.Run("device group file", func(t *testing.T) {
		if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
			t.Skip("depends on /dev/zero")
		}
		execUser, err := GetExecUserPath("root", nil, passwdPath, "/dev/zero")
		if err != nil {
			t.Fatal(err)
		}
		if execUser.Uid != 0 || execUser.Gid != 0 || len(execUser.Sgids) != 0 {
			t.Fatalf("unexpected user: %#v", execUser)
		}
	})
}

// TestParseSubIDFileCapsReads asserts the boundary behavior of the read cap:
// well below, ending exactly at, and past maxUserFileBytes.
func TestParseSubIDFileCapsReads(t *testing.T) {
	beyond := []byte("\nbeyond:100000:65536\n")

	for _, tc := range []struct {
		name      string
		padBytes  int
		expSubIDs []SubID
		expErr    string
	}{
		{
			name:      "pad below cap, beyond is parsed",
			padBytes:  100,
			expSubIDs: []SubID{{Name: "beyond", SubID: 100000, Count: 65536}},
		},
		{
			name:      "beyond ends exactly at cap, is parsed",
			padBytes:  maxUserFileBytes - len(beyond),
			expSubIDs: []SubID{{Name: "beyond", SubID: 100000, Count: 65536}},
		},
		{
			name:     "pad past cap, read errors out",
			padBytes: maxUserFileBytes,
			expErr:   "file exceeds",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			fileName := filepath.Join(tmpDir, "etc-subuid")

			pad := bytes.Repeat([]byte("\n"), tc.padBytes)
			data := append(pad, beyond...)

			if err := os.WriteFile(fileName, data, 0o644); err != nil {
				t.Fatal(err)
			}

			subids, err := ParseSubIDFile(fileName)
			if tc.expErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tc.expErr) {
					t.Fatalf("unexpected error: %s", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(subids, tc.expSubIDs) {
				t.Fatalf("unexpected subids: got %v, want %v", subids, tc.expSubIDs)
			}
		})
	}
}

// TestParseSubIDFileOpenErrors verifies that non-regular and missing files are rejected.
func TestParseSubIDFileOpenErrors(t *testing.T) {
	tmpDir := t.TempDir()

	tests := []struct {
		doc      string
		fileName string
		expError error
	}{
		{
			doc:      "directory",
			fileName: tmpDir,
			expError: errNotRegularFile,
		},
		{
			doc:      "device",
			fileName: "/dev/zero",
			expError: errNotRegularFile,
		},
		{
			doc:      "not found",
			fileName: filepath.Join(tmpDir, "missing"),
			expError: os.ErrNotExist,
		},
	}
	for _, tc := range tests {
		t.Run(tc.doc, func(t *testing.T) {
			if tc.doc == "device" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
				t.Skip("depends on /dev/zero")
			}

			_, err := ParseSubIDFile(tc.fileName)
			if !errors.Is(err, tc.expError) {
				t.Fatalf("expected error %v, got %v", tc.expError, err)
			}
		})
	}
}

func TestValidGetExecUser(t *testing.T) {
	const passwdContent = `
root:x:0:0:root user:/root:/bin/bash
adm:x:42:43:adm:/var/adm:/bin/false
111:x:222:333::/var/garbage
odd:x:111:112::/home/odd:::::
user7456:x:7456:100:Vasya:/home/user7456
this is just some garbage data
`
	groupContent := `
root:x:0:root
adm:x:43:
grp:x:1234:root,adm,user7456
444:x:555:111
odd:x:444:
this is just some garbage data
` + largeGroup()

	defaultExecUser := ExecUser{
		Uid:   8888,
		Gid:   8888,
		Sgids: []int{8888},
		Home:  "/8888",
	}

	tests := []struct {
		ref      string
		expected ExecUser
	}{
		{
			ref: "root",
			expected: ExecUser{
				Uid:   0,
				Gid:   0,
				Sgids: []int{0, 1234},
				Home:  "/root",
			},
		},
		{
			ref: "adm",
			expected: ExecUser{
				Uid:   42,
				Gid:   43,
				Sgids: []int{1234},
				Home:  "/var/adm",
			},
		},
		{
			ref: "root:adm",
			expected: ExecUser{
				Uid:   0,
				Gid:   43,
				Sgids: defaultExecUser.Sgids,
				Home:  "/root",
			},
		},
		{
			ref: "adm:1234",
			expected: ExecUser{
				Uid:   42,
				Gid:   1234,
				Sgids: defaultExecUser.Sgids,
				Home:  "/var/adm",
			},
		},
		{
			ref: "42:1234",
			expected: ExecUser{
				Uid:   42,
				Gid:   1234,
				Sgids: defaultExecUser.Sgids,
				Home:  "/var/adm",
			},
		},
		{
			ref: "1337:1234",
			expected: ExecUser{
				Uid:   1337,
				Gid:   1234,
				Sgids: defaultExecUser.Sgids,
				Home:  defaultExecUser.Home,
			},
		},
		{
			ref: "1337",
			expected: ExecUser{
				Uid:   1337,
				Gid:   defaultExecUser.Gid,
				Sgids: defaultExecUser.Sgids,
				Home:  defaultExecUser.Home,
			},
		},
		{
			ref: "",
			expected: ExecUser{
				Uid:   defaultExecUser.Uid,
				Gid:   defaultExecUser.Gid,
				Sgids: defaultExecUser.Sgids,
				Home:  defaultExecUser.Home,
			},
		},

		// Regression tests for #695.
		{
			ref: "111",
			expected: ExecUser{
				Uid:   111,
				Gid:   112,
				Sgids: defaultExecUser.Sgids,
				Home:  "/home/odd",
			},
		},
		{
			ref: "111:444",
			expected: ExecUser{
				Uid:   111,
				Gid:   444,
				Sgids: defaultExecUser.Sgids,
				Home:  "/home/odd",
			},
		},
		// Test for #3036.
		{
			ref: "7456",
			expected: ExecUser{
				Uid:   7456,
				Gid:   100,
				Sgids: []int{1234, 1000}, // 1000 is largegroup GID
				Home:  "/home/user7456",
			},
		},
	}

	for _, test := range tests {
		passwd := strings.NewReader(passwdContent)
		group := strings.NewReader(groupContent)

		execUser, err := GetExecUser(test.ref, &defaultExecUser, passwd, group)
		if err != nil {
			t.Logf("got unexpected error when parsing '%s': %s", test.ref, err.Error())
			t.Fail()
			continue
		}

		if !reflect.DeepEqual(test.expected, *execUser) {
			t.Logf("ref:      %v", test.ref)
			t.Logf("got:      %#v", execUser)
			t.Logf("expected: %#v", test.expected)
			t.Fail()
			continue
		}
	}
}

func TestInvalidGetExecUser(t *testing.T) {
	const passwdContent = `
root:x:0:0:root user:/root:/bin/bash
adm:x:42:43:adm:/var/adm:/bin/false
-42:x:12:13:broken:/very/broken
this is just some garbage data
`
	const groupContent = `
root:x:0:root
adm:x:43:
grp:x:1234:root,adm
this is just some garbage data
`

	tests := []string{
		// No such user/group.
		"notuser",
		"notuser:notgroup",
		"root:notgroup",
		"notuser:adm",
		"8888:notgroup",
		"notuser:8888",

		// Invalid user/group values.
		"-1:0",
		"0:-3",
		"-5:-2",
		"-42",
		"-43",
	}

	for _, test := range tests {
		passwd := strings.NewReader(passwdContent)
		group := strings.NewReader(groupContent)

		execUser, err := GetExecUser(test, nil, passwd, group)
		if err == nil {
			t.Logf("got unexpected success when parsing '%s': %#v", test, execUser)
			t.Fail()
			continue
		}
	}
}

func TestGetExecUserNilSources(t *testing.T) {
	const passwdContent = `
root:x:0:0:root user:/root:/bin/bash
adm:x:42:43:adm:/var/adm:/bin/false
this is just some garbage data
`
	const groupContent = `
root:x:0:root
adm:x:43:
grp:x:1234:root,adm
this is just some garbage data
`

	defaultExecUser := ExecUser{
		Uid:   8888,
		Gid:   8888,
		Sgids: []int{8888},
		Home:  "/8888",
	}

	tests := []struct {
		ref           string
		passwd, group bool
		expected      ExecUser
	}{
		{
			ref:    "",
			passwd: false,
			group:  false,
			expected: ExecUser{
				Uid:   8888,
				Gid:   8888,
				Sgids: []int{8888},
				Home:  "/8888",
			},
		},
		{
			ref:    "root",
			passwd: true,
			group:  false,
			expected: ExecUser{
				Uid:   0,
				Gid:   0,
				Sgids: []int{8888},
				Home:  "/root",
			},
		},
		{
			ref:    "0",
			passwd: false,
			group:  false,
			expected: ExecUser{
				Uid:   0,
				Gid:   8888,
				Sgids: []int{8888},
				Home:  "/8888",
			},
		},
		{
			ref:    "0:0",
			passwd: false,
			group:  false,
			expected: ExecUser{
				Uid:   0,
				Gid:   0,
				Sgids: []int{8888},
				Home:  "/8888",
			},
		},
	}

	for _, test := range tests {
		var passwd, group io.Reader

		if test.passwd {
			passwd = strings.NewReader(passwdContent)
		}

		if test.group {
			group = strings.NewReader(groupContent)
		}

		execUser, err := GetExecUser(test.ref, &defaultExecUser, passwd, group)
		if err != nil {
			t.Logf("got unexpected error when parsing '%s': %s", test.ref, err.Error())
			t.Fail()
			continue
		}

		if !reflect.DeepEqual(test.expected, *execUser) {
			t.Logf("got:      %#v", execUser)
			t.Logf("expected: %#v", test.expected)
			t.Fail()
			continue
		}
	}
}

func TestGetAdditionalGroups(t *testing.T) {
	type foo struct {
		groups   []string
		expected []int
		hasError bool
	}

	groupContent := `
root:x:0:root
adm:x:43:
grp:x:1234:root,adm
adm:x:4343:root,adm-duplicate
this is just some garbage data
` + largeGroup()
	tests := []foo{
		{
			// empty group
			groups:   []string{},
			expected: []int{},
		},
		{
			// single group
			groups:   []string{"adm"},
			expected: []int{43},
		},
		{
			// multiple groups
			groups:   []string{"adm", "grp"},
			expected: []int{43, 1234},
		},
		{
			// invalid group
			groups:   []string{"adm", "grp", "not-exist"},
			expected: nil,
			hasError: true,
		},
		{
			// group with numeric id
			groups:   []string{"43"},
			expected: []int{43},
		},
		{
			// group with unknown numeric id
			groups:   []string{"adm", "10001"},
			expected: []int{43, 10001},
		},
		{
			// groups specified twice with numeric and name
			groups:   []string{"adm", "43"},
			expected: []int{43},
		},
		{
			// groups with too small id
			groups:   []string{"-1"},
			expected: nil,
			hasError: true,
		},
		{
			// groups with too large id
			groups:   []string{strconv.FormatInt(1<<31, 10)},
			expected: nil,
			hasError: true,
		},
		{
			// group with very long list of users
			groups:   []string{"largegroup"},
			expected: []int{1000},
		},
	}

	for _, test := range tests {
		group := strings.NewReader(groupContent)

		gids, err := GetAdditionalGroups(test.groups, group)
		if test.hasError && err == nil {
			t.Errorf("Parse(%#v) expects error but has none", test)
			continue
		}
		if !test.hasError && err != nil {
			t.Errorf("Parse(%#v) has error %v", test, err)
			continue
		}
		sort.Ints(gids)
		if !reflect.DeepEqual(gids, test.expected) {
			t.Errorf("Gids(%v), expect %v from groups %v", gids, test.expected, test.groups)
		}
	}
}

func TestGetAdditionalGroupsNumeric(t *testing.T) {
	tests := []struct {
		groups   []string
		expected []int
		hasError bool
	}{
		{
			// numeric groups only
			groups:   []string{"1234", "5678"},
			expected: []int{1234, 5678},
		},
		{
			// numeric and alphabetic
			groups:   []string{"1234", "fake"},
			expected: nil,
			hasError: true,
		},
	}

	for _, test := range tests {
		gids, err := GetAdditionalGroups(test.groups, nil)
		if test.hasError && err == nil {
			t.Errorf("Parse(%#v) expects error but has none", test)
			continue
		}
		if !test.hasError && err != nil {
			t.Errorf("Parse(%#v) has error %v", test, err)
			continue
		}
		sort.Ints(gids)
		if !reflect.DeepEqual(gids, test.expected) {
			t.Errorf("Gids(%v), expect %v from groups %v", gids, test.expected, test.groups)
		}
	}
}

func TestGetAdditionalGroupsPathCapsReads(t *testing.T) {
	entry := []byte("beyond:x:42:\n")
	for _, tc := range []struct {
		name    string
		size    int
		wantErr bool
	}{
		{name: "below cap", size: 100},
		{name: "exactly at cap", size: maxUserFileBytes},
		{name: "past cap", size: maxUserFileBytes + 1, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fileName := filepath.Join(t.TempDir(), "etc-group")
			data := append([]byte(nil), entry...)
			data = append(data, bytes.Repeat([]byte("\n"), tc.size-len(entry))...)
			if err := os.WriteFile(fileName, data, 0o644); err != nil {
				t.Fatal(err)
			}
			gids, err := GetAdditionalGroupsPath([]string{"beyond"}, fileName)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "file exceeds") {
					t.Fatalf("expected file size error, got %v", err)
				}
				if len(gids) != 0 {
					t.Fatalf("unexpected partial results: %v", gids)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gids, []int{42}) {
				t.Fatalf("unexpected gids: got %v, want [42]", gids)
			}
		})
	}
}

// TestGetAdditionalGroupsPathOpenErrors verifies that non-regular and missing
// files are handled correctly.
func TestGetAdditionalGroupsPathOpenErrors(t *testing.T) {
	tempDir := t.TempDir()

	tests := []struct {
		doc      string
		fileName string
		expError error
	}{
		{
			doc:      "directory",
			fileName: tempDir,
			expError: errNotRegularFile,
		},
		{
			doc:      "device",
			fileName: "/dev/zero",
			expError: errNotRegularFile,
		},
		{
			doc:      "not found",
			fileName: filepath.Join(tempDir, "missing"),
			expError: ErrNoGroupEntries,
		},
	}
	for _, tc := range tests {
		t.Run(tc.doc, func(t *testing.T) {
			if tc.doc == "device" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
				t.Skip("depends on /dev/zero")
			}

			_, err := GetAdditionalGroupsPath([]string{"beyond"}, tc.fileName)
			if !errors.Is(err, tc.expError) {
				t.Fatalf("expected error %v, got %v", tc.expError, err)
			}
		})
	}
}

// Generate a proper "largegroup" entry for group tests.
func largeGroup() (res string) {
	var b strings.Builder
	b.WriteString("largegroup:x:1000:user1")
	for i := 2; i <= 7500; i++ {
		fmt.Fprintf(&b, ",user%d", i)
	}
	return b.String()
}

// TestParseIDMapFileCapsReads asserts the boundary behavior of the read cap:
// well below, ending exactly at, and past maxUserFileBytes.
func TestParseIDMapFileCapsReads(t *testing.T) {
	beyond := []byte("\n0 100000 65536\n")

	for _, tc := range []struct {
		name      string
		padBytes  int
		expIDMaps []IDMap
		expErr    string
	}{
		{
			name:      "pad below cap, beyond is parsed",
			padBytes:  100,
			expIDMaps: []IDMap{{ID: 0, ParentID: 100000, Count: 65536}},
		},
		{
			name:      "beyond ends exactly at cap, is parsed",
			padBytes:  maxUserFileBytes - len(beyond),
			expIDMaps: []IDMap{{ID: 0, ParentID: 100000, Count: 65536}},
		},
		{
			name:     "pad past cap, read errors out",
			padBytes: maxUserFileBytes,
			expErr:   "file exceeds",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fileName := filepath.Join(t.TempDir(), "uid_map")

			pad := bytes.Repeat([]byte("\n"), tc.padBytes)
			data := append(pad, beyond...)

			if err := os.WriteFile(fileName, data, 0o644); err != nil {
				t.Fatal(err)
			}

			idmaps, err := ParseIDMapFile(fileName)
			if tc.expErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.expErr) {
					t.Fatalf("expected %q error, got %v", tc.expErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(idmaps, tc.expIDMaps) {
				t.Fatalf("unexpected idmaps: got %v, want %v", idmaps, tc.expIDMaps)
			}
		})
	}
}

// TestParseIDMapFileProcfs verifies that procfs-backed ID mapping files
// remain supported.
func TestParseIDMapFileProcfs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux procfs")
	}

	for _, path := range []string{
		"/proc/self/uid_map",
		"/proc/self/gid_map",
	} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			idmaps, err := ParseIDMapFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(idmaps) == 0 {
				t.Fatal("expected at least one ID mapping")
			}
		})
	}
}
