package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileAliasesUseOneLockAndOneReplacementTarget(t *testing.T) {
	for _, openAliasFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "real_first", true: "alias_first"}[openAliasFirst], func(t *testing.T) {
			directory := t.TempDir()
			real := filepath.Join(directory, "state.json")
			first, err := OpenFile(real, testSnapshot(), func() uint64 { return 200 })
			if err != nil {
				t.Fatal(err)
			}
			if err := first.SaveChallenge(testSession(), 100); err != nil {
				t.Fatal(err)
			}
			first.Close()
			alias := filepath.Join(directory, "alias.json")
			if err := os.Symlink("state.json", alias); err != nil {
				t.Fatal(err)
			}
			paths := []string{real, alias}
			if openAliasFirst {
				paths[0], paths[1] = paths[1], paths[0]
			}
			store, err := OpenFile(paths[0], testSnapshot(), func() uint64 { return 200 })
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if duplicate, err := OpenFile(paths[1], testSnapshot(), func() uint64 { return 200 }); err == nil {
				duplicate.Close()
				t.Fatal("file alias bypassed process lock")
			}
			if _, err := store.CommitVerification(testSession().ID, 1, testVerification()); err != nil {
				t.Fatal(err)
			}
			store.Close()
			info, err := os.Lstat(alias)
			if err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatal("write replaced alias instead of target")
			}
			reopened, err := OpenFile(paths[1], testSnapshot(), func() uint64 { return 200 })
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if _, err := reopened.CommitVerification(testSession().ID, 1, testVerification()); errorCode(err) != "replay" {
				t.Fatalf("consumption not shared: %v", err)
			}
		})
	}
}

func TestDirectoryAliasLocksANewStateFile(t *testing.T) {
	directory := t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(directory, alias); err != nil {
		t.Fatal(err)
	}
	store, err := OpenFile(filepath.Join(alias, "new", "state.json"), testSnapshot(), func() uint64 { return 200 })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if duplicate, err := OpenFile(filepath.Join(directory, "new", "state.json"), testSnapshot(), func() uint64 { return 200 }); err == nil {
		duplicate.Close()
		t.Fatal("directory alias bypassed process lock")
	}
}

func TestDanglingStateSymlinkIsNotOverwritten(t *testing.T) {
	alias := filepath.Join(t.TempDir(), "state.json")
	if err := os.Symlink("missing.json", alias); err != nil {
		t.Fatal(err)
	}
	if store, err := OpenFile(alias, testSnapshot(), func() uint64 { return 200 }); err == nil {
		store.Close()
		t.Fatal("dangling symlink accepted")
	}
	if _, err := os.Readlink(alias); err != nil {
		t.Fatal(err)
	}
}
