package imagestore

import (
	"errors"
	"path"
	"strings"
	"testing"

	"github.com/distribution/distribution/v3/registry/storage/driver"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

type missingUploadDriver struct {
	storageTypes.Driver
}

func (*missingUploadDriver) Name() string {
	return constants.LocalStorageDriverName
}

type successfulDeleteDriver struct {
	storageTypes.Driver
	deleted bool
}

func (*successfulDeleteDriver) Name() string {
	return constants.LocalStorageDriverName
}

func (d *successfulDeleteDriver) Delete(string) error {
	d.deleted = true

	return nil
}

func (d *successfulDeleteDriver) Stat(string) (driver.FileInfo, error) {
	if d.deleted {
		return nil, errclass.MarkMissing(errors.New("missing upload")) //nolint:err113 // test driver
	}

	return nil, nil //nolint:nilnil // test driver
}

func (d *missingUploadDriver) Stat(string) (driver.FileInfo, error) {
	return nil, errclass.MarkMissing(errors.New("missing upload")) //nolint:err113 // test driver
}

func TestCleanupUploadSessionIfMissingRemovesEntry(t *testing.T) {
	root := t.TempDir()
	store := &ImageStore{rootDir: root, storeDriver: &missingUploadDriver{}, uploads: newUploadSessionRegistry()}
	src := path.Join(root, "repo", constants.BlobUploadDir, "missing")
	session := store.uploads.get(src)

	store.cleanupUploadSessionIfMissing(src, session)

	store.uploads.lock.Lock()
	_, exists := store.uploads.sessions[src]
	store.uploads.lock.Unlock()
	if exists {
		t.Fatal("missing upload session was retained in the registry")
	}
}

func TestInvalidUploadIDDoesNotRegisterSession(t *testing.T) {
	root := t.TempDir()
	store := &ImageStore{rootDir: root, storeDriver: &missingUploadDriver{}, uploads: newUploadSessionRegistry()}
	uuids := []string{
		strings.Repeat("x", maxUploadSessionIDLength+1),
		"missing\x00one",
		".",
		"..",
		"../blobs",
		"..\\blobs",
		"nested/upload",
	}

	for _, uuid := range uuids {
		if err := store.DeleteBlobUpload("repo", uuid); !errors.Is(err, zerr.ErrUploadNotFound) {
			t.Fatalf("DeleteBlobUpload(%q) error = %v, want ErrUploadNotFound", uuid, err)
		}

		store.uploads.lock.Lock()
		_, exists := store.uploads.sessions[store.BlobUploadPath("repo", uuid)]
		store.uploads.lock.Unlock()
		if exists {
			t.Fatalf("invalid upload ID %q was retained in the registry", uuid)
		}
	}
}

func TestOverlongRepositoryPathDoesNotRegisterSession(t *testing.T) {
	root := t.TempDir()
	store := &ImageStore{rootDir: root, storeDriver: &missingUploadDriver{}, uploads: newUploadSessionRegistry()}
	repo := strings.Repeat("r", maxStoragePathComponentLength+1)
	uuid := "upload"

	if err := store.DeleteBlobUpload(repo, uuid); !errors.Is(err, zerr.ErrUploadNotFound) {
		t.Fatalf("DeleteBlobUpload error = %v, want ErrUploadNotFound", err)
	}

	src := store.BlobUploadPath(repo, uuid)
	store.uploads.lock.Lock()
	_, exists := store.uploads.sessions[src]
	store.uploads.lock.Unlock()
	if exists {
		t.Fatal("overlong repository path was retained in the registry")
	}
}

func TestOverlongUploadPathDoesNotRegisterSession(t *testing.T) {
	root := t.TempDir()
	store := &ImageStore{rootDir: root, storeDriver: &missingUploadDriver{}, uploads: newUploadSessionRegistry()}
	component := strings.Repeat("r", 240)
	repo := strings.TrimSuffix(strings.Repeat(component+"/", 18), "/")
	uuid := "upload"

	if err := store.DeleteBlobUpload(repo, uuid); !errors.Is(err, zerr.ErrUploadNotFound) {
		t.Fatalf("DeleteBlobUpload error = %v, want ErrUploadNotFound", err)
	}

	src := store.BlobUploadPath(repo, uuid)
	store.uploads.lock.Lock()
	_, exists := store.uploads.sessions[src]
	store.uploads.lock.Unlock()
	if exists {
		t.Fatal("overlong upload path was retained in the registry")
	}
}

func TestSuccessfulIdleDeleteRemovesSession(t *testing.T) {
	driver := &successfulDeleteDriver{}
	store := &ImageStore{rootDir: t.TempDir(), storeDriver: driver, uploads: newUploadSessionRegistry()}
	src := store.BlobUploadPath("repo", "upload")
	store.uploads.get(src)

	deleted, err := store.DeleteBlobUploadIfIdle("repo", "upload")
	if err != nil {
		t.Fatal(err)
	}
	if !deleted || !driver.deleted {
		t.Fatalf("idle delete result = (%t, %t), want (true, true)", deleted, driver.deleted)
	}

	store.uploads.lock.Lock()
	_, exists := store.uploads.sessions[src]
	store.uploads.lock.Unlock()
	if exists {
		t.Fatal("successfully deleted upload session was retained in the registry")
	}
}

func TestBlockIfIdleRefusesWritersOnlyAfterTheCheck(t *testing.T) {
	registry := newUploadSessionRegistry()

	// A child upload lives under the parent directory that Delete removes.
	active := "/root/repo/child/.uploads/active"
	if err := registry.startInProgress(active); err != nil {
		t.Fatal(err)
	}

	release, idle := registry.blockIfIdle("/root/repo")
	if idle || release != nil {
		t.Fatal("parent was treated as idle while a child upload was in progress")
	}

	registry.finishInProgress(active)

	release, idle = registry.blockIfIdle("/root/repo")
	if !idle {
		t.Fatal("parent stayed busy after the child upload finished")
	}
	defer release()

	if err := registry.startInProgress("/root/repo/.uploads/next"); !errors.Is(err, zerr.ErrUploadNotFound) {
		t.Fatalf("parent start during blocked delete = %v, want ErrUploadNotFound", err)
	}
	if err := registry.startInProgress("/root/repo/child/.uploads/next"); !errors.Is(err, zerr.ErrUploadNotFound) {
		t.Fatalf("child start during blocked delete = %v, want ErrUploadNotFound", err)
	}
	if err := registry.startInProgress("/root/repo-extra/.uploads/next"); err != nil {
		t.Fatal(err)
	}
	if err := registry.startInProgress("/root/other/.uploads/next"); err != nil {
		t.Fatal(err)
	}

	registry.finishInProgress("/root/repo-extra/.uploads/next")
	registry.finishInProgress("/root/other/.uploads/next")
}

// TestFinalizeIfIdle covers the cases finalizeIfIdle answers without waiting: a writer is active (the
// session stays open), another finalizer holds the session, or it is already sealed.
func TestFinalizeIfIdle(t *testing.T) {
	commit := func() error { return nil }

	t.Run("busy writer leaves the session open", func(t *testing.T) {
		session := newUploadSession("", false)
		session.operationMu.Lock()

		err := session.finalizeIfIdle(commit)
		session.operationMu.Unlock()

		if !errors.Is(err, zerr.ErrUploadBusy) {
			t.Fatalf("expected ErrUploadBusy, got %v", err)
		}

		if uploadSessionState(session.state.Load()) != uploadSessionOpen {
			t.Fatal("session was not left open")
		}

		if err := session.finalizeIfIdle(commit); err != nil || !session.isSealed() {
			t.Fatalf("idle session not finalized: %v", err)
		}
	})

	t.Run("another finalizer holds the session", func(t *testing.T) {
		session := newUploadSession("", false)
		session.state.Store(uint32(uploadSessionSealing))
		session.operationMu.Lock()
		defer session.operationMu.Unlock()

		if err := session.finalizeIfIdle(commit); !errors.Is(err, zerr.ErrUploadNotFound) {
			t.Fatalf("expected ErrUploadNotFound, got %v", err)
		}
	})

	t.Run("sealed session", func(t *testing.T) {
		session := newUploadSession("", false)
		session.state.Store(uint32(uploadSessionSealed))

		if err := session.finalizeIfIdle(commit); !errors.Is(err, zerr.ErrUploadNotFound) {
			t.Fatalf("expected ErrUploadNotFound, got %v", err)
		}
	})

	t.Run("failed commit reopens the session", func(t *testing.T) {
		session := newUploadSession("", false)

		if err := session.finalizeIfIdle(func() error { return errors.New("commit failed") }); err == nil {
			t.Fatal("expected the commit error")
		}

		if uploadSessionState(session.state.Load()) != uploadSessionOpen {
			t.Fatal("session was not reopened")
		}
	})
}
