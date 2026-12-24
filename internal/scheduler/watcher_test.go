package scheduler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
)

func TestFolderWatcherValidation(t *testing.T) {
	st := openTestStore(t)
	runner := newMockTaskRunner()

	if _, err := NewFolderWatcher(nil, runner, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewFolderWatcher(nil store) = %v, want ErrInvalidInput", err)
	}
	if _, err := NewFolderWatcher(st, nil, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewFolderWatcher(nil runner) = %v, want ErrInvalidInput", err)
	}
}

func TestFolderWatcherDebounceIgnoreAndBusEvent(t *testing.T) {
	st := openTestStore(t)
	bus := events.NewBus(64)
	evCh, unsub := bus.Subscribe(64, 0)
	defer unsub()

	root := t.TempDir()
	// Pre-create an ignored directory to ensure Reload skips watching it.
	if err := os.MkdirAll(filepath.Join(root, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir node_modules: %v", err)
	}

	ctx := context.Background()
	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:          "pf-watch-1",
		Label:       "Workspace",
		LocalPath:   root,
		IgnoreRules: []string{"node_modules/", "*.log"},
		WatchFS:     true,
		Enabled:     true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder failed: %v", err)
	}

	// Non-watched and missing-path folders should be skipped gracefully.
	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:        "pf-nowatch",
		Label:     "No Watch",
		LocalPath: t.TempDir(),
		WatchFS:   false,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder no-watch failed: %v", err)
	}
	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:        "pf-missing",
		Label:     "Missing Drive",
		LocalPath: filepath.Join(t.TempDir(), "does-not-exist"),
		WatchFS:   true,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder missing failed: %v", err)
	}

	runner := newMockTaskRunner()
	fw, err := NewFolderWatcher(st, runner, bus)
	if err != nil {
		t.Fatalf("NewFolderWatcher failed: %v", err)
	}
	fw.Debounce = 120 * time.Millisecond
	t.Cleanup(func() {
		_ = fw.Close()
	})

	if err := fw.Reload(ctx); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	// Write ignored files first: should NOT trigger anything.
	if err := os.WriteFile(filepath.Join(root, "temp.tmp"), []byte("tmp"), 0o644); err != nil {
		t.Fatalf("write .tmp: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "debug.log"), []byte("log"), 0o644); err != nil {
		t.Fatalf("write .log: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "node_modules", "pkg", "index.js"), []byte("js"), 0o644); err != nil {
		t.Fatalf("write node_modules file: %v", err)
	}

	time.Sleep(260 * time.Millisecond)
	if calls := runner.getPinnedCalls("pf-watch-1"); calls != 0 {
		t.Fatalf("ignored files triggered %d syncs, want 0", calls)
	}

	// Burst writes to two real files (and repeated write to alpha.txt) within debounce window.
	if err := os.WriteFile(filepath.Join(root, "alpha.txt"), []byte("v1"), 0o644); err != nil {
		t.Fatalf("write alpha.txt v1: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(root, "alpha.txt"), []byte("v2"), 0o644); err != nil {
		t.Fatalf("write alpha.txt v2: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(root, "beta.txt"), []byte("b1"), 0o644); err != nil {
		t.Fatalf("write beta.txt: %v", err)
	}

	waitUntil(t, 3*time.Second, func() bool {
		return runner.getPinnedCalls("pf-watch-1") >= 1
	}, "debounced TriggerPinnedFolder call")

	// Wait a little to ensure the burst collapsed into a single trigger.
	time.Sleep(200 * time.Millisecond)
	if calls := runner.getPinnedCalls("pf-watch-1"); calls != 1 {
		t.Fatalf("expected 1 debounced call for burst, got %d", calls)
	}

	runner.mu.Lock()
	gotPaths := runner.pinnedPaths["pf-watch-1"][0]
	runner.mu.Unlock()

	wantPaths := []string{"alpha.txt", "beta.txt"}
	if !slices.Equal(gotPaths, wantPaths) {
		t.Fatalf("triggered paths = %v, want %v", gotPaths, wantPaths)
	}

	// Verify watcher.triggered event was published on bus.
	select {
	case ev := <-evCh:
		if ev.Type != EventWatcherTriggered {
			t.Fatalf("event type = %q, want %q", ev.Type, EventWatcherTriggered)
		}
		payload, ok := ev.Payload.(WatcherTriggerEvent)
		if !ok {
			t.Fatalf("event payload type = %T, want WatcherTriggerEvent", ev.Payload)
		}
		if payload.PinnedFolderID != "pf-watch-1" || !slices.Equal(payload.Paths, wantPaths) {
			t.Fatalf("watcher.triggered payload = %+v, want id=pf-watch-1 paths=%v", payload, wantPaths)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for watcher.triggered event")
	}
}

func TestFolderWatcherAutoAttachesNewSubdirectories(t *testing.T) {
	st := openTestStore(t)
	root := t.TempDir()
	ctx := context.Background()

	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:        "pf-subdir",
		Label:     "Projects",
		LocalPath: root,
		WatchFS:   true,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder failed: %v", err)
	}

	runner := newMockTaskRunner()
	fw, err := NewFolderWatcher(st, runner, nil)
	if err != nil {
		t.Fatalf("NewFolderWatcher failed: %v", err)
	}
	fw.Debounce = 100 * time.Millisecond
	t.Cleanup(func() {
		_ = fw.Close()
	})

	if err := fw.Reload(ctx); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	// Create a nested subdirectory after Reload, wait briefly for auto-attach, then write a file inside it.
	subDir := filepath.Join(root, "docs", "2026")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}

	waitUntil(t, 2*time.Second, func() bool {
		return runner.getPinnedCalls("pf-subdir") >= 1
	}, "new subdirectory creation trigger")

	// Now create a file inside the newly attached nested directory.
	if err := os.WriteFile(filepath.Join(subDir, "report.md"), []byte("# ok"), 0o644); err != nil {
		t.Fatalf("WriteFile in subdir failed: %v", err)
	}

	waitUntil(t, 3*time.Second, func() bool {
		runner.mu.Lock()
		defer runner.mu.Unlock()
		for _, batch := range runner.pinnedPaths["pf-subdir"] {
			if slices.Contains(batch, "docs/2026/report.md") {
				return true
			}
		}
		return false
	}, "file inside auto-attached subdirectory to trigger with POSIX path")
}

func TestFolderWatcherReloadAndCleanClose(t *testing.T) {
	st := openTestStore(t)
	root := t.TempDir()
	ctx := context.Background()

	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:        "pf-reload",
		Label:     "Reloadable",
		LocalPath: root,
		WatchFS:   true,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder failed: %v", err)
	}

	goroutinesBefore := runtime.NumGoroutine()

	runner := newMockTaskRunner()
	fw, err := NewFolderWatcher(st, runner, nil)
	if err != nil {
		t.Fatalf("NewFolderWatcher failed: %v", err)
	}
	fw.Debounce = 80 * time.Millisecond

	if err := fw.Reload(ctx); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	// Disable watch_fs and reload: subsequent file writes must not trigger.
	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:        "pf-reload",
		Label:     "Reloadable",
		LocalPath: root,
		WatchFS:   false,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder disable failed: %v", err)
	}
	if err := fw.Reload(ctx); err != nil {
		t.Fatalf("Reload after disable failed: %v", err)
	}

	if err := os.WriteFile(filepath.Join(root, "ignored-after-disable.txt"), []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if calls := runner.getPinnedCalls("pf-reload"); calls != 0 {
		t.Fatalf("got %d triggers after watch_fs disabled, want 0", calls)
	}

	// Clean Close must be idempotent and reject subsequent Reload.
	if err := fw.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("second Close() failed: %v", err)
	}
	if err := fw.Reload(ctx); err == nil {
		t.Fatal("Reload() after Close() expected error, got nil")
	}

	// Verify watcher goroutines exited cleanly.
	waitUntil(t, 2*time.Second, func() bool {
		return runtime.NumGoroutine() <= goroutinesBefore+1
	}, "folder watcher goroutines to exit after Close")
}

func TestFolderWatcherTriggerErrorPublishesErrorAndSkipsTriggered(t *testing.T) {
	st := openTestStore(t)
	bus := events.NewBus(64)
	evCh, unsub := bus.Subscribe(64, 0)
	defer unsub()

	root := t.TempDir()
	ctx := context.Background()
	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:        "pf-err",
		Label:     "Err Folder",
		LocalPath: root,
		WatchFS:   true,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder failed: %v", err)
	}

	runner := newMockTaskRunner()
	runner.onPinned = func(ctx context.Context, pinnedID string, changedPaths []string) error {
		return errors.New("sync trigger boom")
	}

	fw, err := NewFolderWatcher(st, runner, bus)
	if err != nil {
		t.Fatalf("NewFolderWatcher failed: %v", err)
	}
	fw.Debounce = 80 * time.Millisecond
	t.Cleanup(func() { _ = fw.Close() })

	if err := fw.Reload(ctx); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	if err := os.WriteFile(filepath.Join(root, "fail.txt"), []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	select {
	case ev := <-evCh:
		if ev.Type != EventWatcherError {
			t.Fatalf("expected %q event, got %q", EventWatcherError, ev.Type)
		}
		payload, ok := ev.Payload.(WatcherErrorEvent)
		if !ok || payload.PinnedFolderID != "pf-err" || payload.Operation != "trigger" {
			t.Fatalf("unexpected WatcherErrorEvent payload: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for watcher.error event")
	}

	// Ensure EventWatcherTriggered was NOT published when TriggerPinnedFolder failed.
	select {
	case ev := <-evCh:
		if ev.Type == EventWatcherTriggered {
			t.Fatalf("unexpected %q event after trigger error", EventWatcherTriggered)
		}
	case <-time.After(150 * time.Millisecond):
	}
}

func TestFolderWatcherRemovesNestedWatchesWhenDirDeletedOrRenamed(t *testing.T) {
	st := openTestStore(t)
	root := t.TempDir()
	parentDir := filepath.Join(root, "parent")
	childDir := filepath.Join(parentDir, "child")
	if err := os.MkdirAll(childDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	ctx := context.Background()
	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:        "pf-nested-del",
		Label:     "Nested",
		LocalPath: root,
		WatchFS:   true,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder: %v", err)
	}

	runner := newMockTaskRunner()
	fw, err := NewFolderWatcher(st, runner, nil)
	if err != nil {
		t.Fatalf("NewFolderWatcher: %v", err)
	}
	fw.Debounce = 80 * time.Millisecond
	t.Cleanup(func() { _ = fw.Close() })

	if err := fw.Reload(ctx); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	parentKey := normalizeWatchKey(parentDir)
	childKey := normalizeWatchKey(childDir)
	fw.mu.Lock()
	_, hasParent := fw.watchedDirs[parentKey]
	_, hasChild := fw.watchedDirs[childKey]
	fw.mu.Unlock()
	if !hasParent || !hasChild {
		t.Fatalf("expected parent and child dirs watched, got parent=%v child=%v", hasParent, hasChild)
	}

	// Move parent outside root (or delete child then parent) and verify both watches are removed.
	outside := filepath.Join(t.TempDir(), "moved-parent")
	if err := os.Rename(parentDir, outside); err != nil {
		// Fallback if cross-volume or Windows handle semantics require removing inner dir first.
		if remErr := os.RemoveAll(parentDir); remErr != nil {
			t.Fatalf("remove parentDir failed (rename=%v, remove=%v)", err, remErr)
		}
	}

	waitUntil(t, 2*time.Second, func() bool {
		fw.mu.Lock()
		defer fw.mu.Unlock()
		_, pOK := fw.watchedDirs[parentKey]
		_, cOK := fw.watchedDirs[childKey]
		return !pOK && !cOK
	}, "parent and nested child watches removed after dir rename/delete")
}

func openTestWatcher(t *testing.T, root string, runner TaskRunner) *FolderWatcher {
	t.Helper()
	st := openTestStore(t)
	if err := st.SavePinnedFolder(context.Background(), domain.PinnedFolder{
		ID:        "pf-burst",
		Label:     "Burst",
		LocalPath: root,
		WatchFS:   true,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder: %v", err)
	}
	fw, err := NewFolderWatcher(st, runner, nil)
	if err != nil {
		t.Fatalf("NewFolderWatcher: %v", err)
	}
	fw.Debounce = 80 * time.Millisecond
	if err := fw.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	return fw
}

// finishesIn fails the test instead of hanging it when fn never returns.
func finishesIn(t *testing.T, timeout time.Duration, what string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(timeout):
		t.Fatalf("%s did not return in %s", what, timeout)
	}
}

func unwatchedDirs(fw *FolderWatcher, dirs []string) []string {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	var missing []string
	for _, dir := range dirs {
		if _, ok := fw.watchedDirs[normalizeWatchKey(dir)]; !ok {
			missing = append(missing, dir)
		}
	}
	return missing
}

// Unpacking an archive into a watched folder creates files and folders faster than they are
// handled. The watcher must neither hang nor leave any of the new folders unwatched.
func TestFolderWatcherSurvivesUnpackingLargeArchive(t *testing.T) {
	root := t.TempDir()
	fw := openTestWatcher(t, root, newMockTaskRunner())

	const writers, perWriter = 8, 40
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		dirs []string
	)
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perWriter {
				dir := filepath.Join(root, fmt.Sprintf("d%d-%02d", w, i), "a", "b")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Errorf("MkdirAll: %v", err)
					return
				}
				for k := range 4 {
					name := filepath.Join(root, fmt.Sprintf("f%d-%02d-%d.txt", w, i, k))
					if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
						t.Errorf("WriteFile: %v", err)
						return
					}
				}
				mu.Lock()
				dirs = append(dirs, dir, filepath.Dir(dir), filepath.Dir(filepath.Dir(dir)))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	finishesIn(t, 10*time.Second, "Reload after a burst", func() error { return fw.Reload(context.Background()) })
	if missing := unwatchedDirs(fw, dirs); len(missing) > 0 {
		t.Errorf("%d of %d new folders are not watched, first: %s", len(missing), len(dirs), missing[0])
	}
	finishesIn(t, 10*time.Second, "Close after a burst", fw.Close)
}

// Folders keep appearing while the watcher is attaching to them. Nothing reloads it afterwards,
// so a folder missed here would stay unwatched for good.
func TestFolderWatcherAttachesFoldersCreatedInBurst(t *testing.T) {
	root := t.TempDir()
	runner := newMockTaskRunner()
	fw := openTestWatcher(t, root, runner)
	t.Cleanup(func() { _ = fw.Close() })

	want := make(map[string]struct{})
	var dirs []string
	for i := range 300 {
		// The pause between nested folders grows by a microsecond or two, so that some of them
		// appear exactly while the watcher is busy attaching to their parent.
		dir := root
		for _, name := range []string{fmt.Sprintf("d%03d", i), "a", "b"} {
			dir = filepath.Join(dir, name)
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
			for start := time.Now(); time.Since(start) < time.Duration(i)*2*time.Microsecond; {
				runtime.Gosched()
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		dirs = append(dirs, dir)
		want[fmt.Sprintf("d%03d/a/b/f.txt", i)] = struct{}{}
	}

	waitUntil(t, 10*time.Second, func() bool {
		return len(unwatchedDirs(fw, dirs)) == 0
	}, "every new folder to be watched")
	waitUntil(t, 10*time.Second, func() bool {
		runner.mu.Lock()
		defer runner.mu.Unlock()
		for _, batch := range runner.pinnedPaths["pf-burst"] {
			for _, path := range batch {
				delete(want, path)
			}
		}
		return len(want) == 0
	}, "every file in the new folders to be reported")
}

func TestFolderWatcherReloadAppliesNewIgnoreRules(t *testing.T) {
	root := t.TempDir()
	fw := openTestWatcher(t, root, newMockTaskRunner())
	t.Cleanup(func() { _ = fw.Close() })

	kept := filepath.Join(root, "docs", "2026")
	dropped := filepath.Join(root, "build", "cache", "deep")
	for _, dir := range []string{kept, dropped} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
	}
	waitUntil(t, 5*time.Second, func() bool {
		return len(unwatchedDirs(fw, []string{kept, dropped})) == 0
	}, "new folders to be watched")

	pf, err := fw.store.GetPinnedFolder(context.Background(), "pf-burst")
	if err != nil {
		t.Fatalf("GetPinnedFolder: %v", err)
	}
	pf.IgnoreRules = []string{"build/cache"}
	if err := fw.store.SavePinnedFolder(context.Background(), pf); err != nil {
		t.Fatalf("SavePinnedFolder: %v", err)
	}
	if err := fw.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if missing := unwatchedDirs(fw, []string{root, kept, filepath.Join(root, "build")}); len(missing) > 0 {
		t.Errorf("folders lost their watch: %v", missing)
	}
	ignored := []string{filepath.Dir(dropped), dropped}
	if left := unwatchedDirs(fw, ignored); len(left) != len(ignored) {
		t.Errorf("ignored folders are still watched, unwatched only %v", left)
	}
}

// Build tools delete and recreate their output folder in one go. The new folder has the same
// name, but the old watch is gone together with the old folder.
func TestFolderWatcherFollowsRecreatedFolder(t *testing.T) {
	root := t.TempDir()
	runner := newMockTaskRunner()
	fw := openTestWatcher(t, root, runner)
	t.Cleanup(func() { _ = fw.Close() })

	const folders = 40
	name := func(i int) string { return fmt.Sprintf("out%02d", i) }
	var dirs []string
	for i := range folders {
		dirs = append(dirs, filepath.Join(root, name(i)))
		if err := os.Mkdir(dirs[i], 0o755); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
	}
	waitUntil(t, 5*time.Second, func() bool { return len(unwatchedDirs(fw, dirs)) == 0 }, "folders to be watched")

	for _, dir := range dirs {
		if err := os.Remove(dir); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		// Windows may keep the name busy for a moment after deletion.
		waitUntil(t, 5*time.Second, func() bool { return os.Mkdir(dir, 0o755) == nil }, "folder to be recreated")
	}
	time.Sleep(4 * fw.Debounce)

	want := make(map[string]struct{})
	for i, dir := range dirs {
		if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("x"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		want[name(i)+"/app.js"] = struct{}{}
	}
	waitUntil(t, 5*time.Second, func() bool {
		runner.mu.Lock()
		defer runner.mu.Unlock()
		for _, batch := range runner.pinnedPaths["pf-burst"] {
			for _, path := range batch {
				delete(want, path)
			}
		}
		return len(want) == 0
	}, "files in the recreated folders to be reported")
}
