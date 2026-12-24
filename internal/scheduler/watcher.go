package scheduler

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/filter"
	"github.com/PXSYS13/clouddock/internal/store"
	"github.com/fsnotify/fsnotify"
)

const (
	// EventWatcherTriggered is published when a debounced burst triggers a pinned folder sync.
	EventWatcherTriggered = "watcher.triggered"
	// EventWatcherError is published when fsnotify reports an error, adding a watch fails,
	// or triggering a pinned folder sync fails.
	EventWatcherError = "watcher.error"

	defaultWatcherDebounce = 2 * time.Second
	watcherRelevantOps     = fsnotify.Create | fsnotify.Write | fsnotify.Remove | fsnotify.Rename
)

// WatcherTriggerEvent is the payload published on EventWatcherTriggered.
type WatcherTriggerEvent struct {
	PinnedFolderID string    `json:"pinned_folder_id"`
	Paths          []string  `json:"paths"`
	TriggeredAt    time.Time `json:"triggered_at"`
}

// WatcherErrorEvent is the payload published on EventWatcherError.
type WatcherErrorEvent struct {
	PinnedFolderID string    `json:"pinned_folder_id,omitempty"`
	Path           string    `json:"path,omitempty"`
	Operation      string    `json:"operation"`
	Error          string    `json:"error"`
	OccurredAt     time.Time `json:"occurred_at"`
}

type watchedFolder struct {
	id       string
	root     string
	rootKey  string
	matcher  *filter.Matcher
	pending  map[string]struct{}
	timer    *time.Timer
	timerGen uint64
}

// covers reports whether dir lies inside the folder and neither dir nor any directory
// above it is ignored.
func (wf *watchedFolder) covers(dir string) bool {
	rel, inside := relativeToRoot(wf.root, dir)
	if !inside {
		return false
	}
	for i := range rel {
		if rel[i] == '/' && wf.matcher.Ignored(rel[:i], true) {
			return false
		}
	}
	return !wf.matcher.Ignored(rel, true)
}

// FolderWatcher recursively watches enabled PinnedFolders with WatchFS=true using
// fsnotify, filters ignored files, auto-attaches new subdirectories, and debounces
// bursts per pinned folder before triggering syncs.
type FolderWatcher struct {
	// Debounce controls how long burst events are coalesced per pinned folder.
	// Defaults to 2s and is snapshotted on Reload.
	Debounce time.Duration

	store     *store.Store
	runner    TaskRunner
	bus       *events.Bus
	fsWatcher *fsnotify.Watcher

	ctx    context.Context
	cancel context.CancelFunc
	queue  chan fsnotify.Event // from eventLoop to handleLoop

	reloadMu sync.Mutex // one Reload at a time, so the last one applies the latest settings

	mu                sync.Mutex
	closed            bool
	effectiveDebounce time.Duration
	folders           map[string]*watchedFolder // pinnedFolderID -> state
	watchedDirs       map[string]string         // normalizedDirKey -> original os path

	wg sync.WaitGroup
}

// NewFolderWatcher initializes an fsnotify-backed FolderWatcher and starts its
// background event loop. Call Reload to attach watches and Close to stop cleanly.
func NewFolderWatcher(st *store.Store, runner TaskRunner, bus *events.Bus) (*FolderWatcher, error) {
	if st == nil {
		return nil, fmt.Errorf("new folder watcher: %w: store is nil", domain.ErrInvalidInput)
	}
	if runner == nil {
		return nil, fmt.Errorf("new folder watcher: %w: runner is nil", domain.ErrInvalidInput)
	}

	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("create fsnotify watcher: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	w := &FolderWatcher{
		Debounce:          defaultWatcherDebounce,
		store:             st,
		runner:            runner,
		bus:               bus,
		fsWatcher:         fsw,
		ctx:               ctx,
		cancel:            cancel,
		queue:             make(chan fsnotify.Event),
		effectiveDebounce: defaultWatcherDebounce,
		folders:           make(map[string]*watchedFolder),
		watchedDirs:       make(map[string]string),
	}

	w.wg.Add(2)
	go w.eventLoop()
	go w.handleLoop()
	return w, nil
}

// Reload loads all enabled PinnedFolders with WatchFS=true from the store and
// reconciles recursive fsnotify directory watches.
func (w *FolderWatcher) Reload(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.reloadMu.Lock()
	defer w.reloadMu.Unlock()

	folders, err := w.store.ListPinnedFolders(ctx)
	if err != nil {
		return fmt.Errorf("reload folder watcher: %w", err)
	}

	desiredFolders := make(map[string]*watchedFolder)
	for _, pf := range folders {
		if !pf.Enabled || !pf.WatchFS || strings.TrimSpace(pf.LocalPath) == "" {
			continue
		}
		absRoot, err := filepath.Abs(pf.LocalPath)
		if err != nil {
			continue
		}
		absRoot = filepath.Clean(absRoot)
		info, err := os.Stat(absRoot)
		if err != nil || !info.IsDir() {
			continue
		}

		desiredFolders[pf.ID] = &watchedFolder{
			id:      pf.ID,
			root:    absRoot,
			rootKey: normalizeWatchKey(absRoot),
			matcher: filter.New(pf.IgnoreRules, true),
			pending: make(map[string]struct{}),
		}
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return errors.New("folder watcher is closed")
	}
	if w.Debounce > 0 {
		w.effectiveDebounce = w.Debounce
	} else {
		w.effectiveDebounce = defaultWatcherDebounce
	}

	// Preserve pending bursts/timers for still-active folders; stop timers for removed ones.
	for id, old := range w.folders {
		next, exists := desiredFolders[id]
		if !exists {
			if old.timer != nil {
				old.timer.Stop()
			}
			continue
		}
		if old.rootKey == next.rootKey {
			filtered := make(map[string]struct{}, len(old.pending))
			for rel := range old.pending {
				if !next.matcher.Ignored(rel, false) {
					filtered[rel] = struct{}{}
				}
			}
			next.pending = filtered
			if len(filtered) > 0 {
				next.timer = old.timer
				next.timerGen = old.timerGen
			} else if old.timer != nil {
				old.timer.Stop()
			}
		} else if old.timer != nil {
			old.timer.Stop()
		}
	}

	// Switch to the new folders before attaching watches: from the first watch on, events
	// must find the folder they belong to.
	w.folders = desiredFolders
	for key, origPath := range w.watchedDirs {
		covered := false
		for _, wf := range desiredFolders {
			if wf.covers(origPath) {
				covered = true
				break
			}
		}
		if !covered {
			_ = w.fsWatcher.Remove(origPath)
			delete(w.watchedDirs, key)
		}
	}
	w.mu.Unlock()

	existing := make(map[string]struct{})
	for _, wf := range desiredFolders {
		w.attachTree(wf, wf.root, existing)
	}
	w.forgetVanishedDirs(existing)
	return nil
}

// forgetVanishedDirs drops watches of directories that are gone from disk. Directories in
// existing were just seen there; the rest may be new ones attached by events meanwhile.
func (w *FolderWatcher) forgetVanishedDirs(existing map[string]struct{}) {
	unseen := make(map[string]string)
	w.mu.Lock()
	for key, origPath := range w.watchedDirs {
		if _, ok := existing[key]; !ok {
			unseen[key] = origPath
		}
	}
	w.mu.Unlock()

	for key, origPath := range unseen {
		if _, err := os.Lstat(origPath); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		w.mu.Lock()
		if _, ok := w.watchedDirs[key]; ok && !w.closed {
			_ = w.fsWatcher.Remove(origPath)
			delete(w.watchedDirs, key)
		}
		w.mu.Unlock()
	}
}

// attachTree watches startDir and every directory below it that wf does not ignore, and
// returns the files it found there, relative to the root of wf. Visited directories are
// recorded in seen.
//
// A directory is watched before it is listed. In the opposite order anything created between
// the two steps would be neither listed nor reported, and a directory lost this way would stay
// unwatched together with everything that is put into it later.
func (w *FolderWatcher) attachTree(wf *watchedFolder, startDir string, seen map[string]struct{}) []string {
	var files []string
	dirs := []string{filepath.Clean(startDir)}
	for len(dirs) > 0 {
		dir := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		if !w.attachDir(wf, dir) {
			return files
		}
		seen[normalizeWatchKey(dir)] = struct{}{}

		// On error ReadDir still returns the entries it could read.
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			p := filepath.Join(dir, entry.Name())
			rel, inside := relativeToRoot(wf.root, p)
			if !inside || wf.matcher.Ignored(rel, entry.IsDir()) {
				continue
			}
			if entry.IsDir() {
				dirs = append(dirs, p)
			} else {
				files = append(files, rel)
			}
		}
	}
	return files
}

// attachDir adds a watch for dir unless there is one. It returns false when the caller should
// stop: the watcher is closed, or a Reload has replaced wf and attaches the tree itself.
func (w *FolderWatcher) attachDir(wf *watchedFolder, dir string) bool {
	key := normalizeWatchKey(dir)
	w.mu.Lock()
	if w.closed || w.folders[wf.id] != wf {
		w.mu.Unlock()
		return false
	}
	var err error
	if _, exists := w.watchedDirs[key]; !exists {
		if err = w.fsWatcher.Add(dir); err == nil {
			w.watchedDirs[key] = dir
		}
	}
	w.mu.Unlock()
	w.publishError(wf.id, dir, "watch_add", err)
	return true
}

// Close stops all pending timers, closes the fsnotify watcher, cancels in-flight
// callbacks, and waits for all background goroutines to exit.
func (w *FolderWatcher) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.cancel()
	for _, wf := range w.folders {
		if wf.timer != nil {
			wf.timer.Stop()
			wf.timer = nil
		}
	}
	w.folders = make(map[string]*watchedFolder)
	w.watchedDirs = make(map[string]string)
	err := w.fsWatcher.Close()
	w.mu.Unlock()

	w.wg.Wait()
	return err
}

// eventLoop only moves events from fsnotify into a queue and never waits for w.mu.
//
// On Windows fsnotify delivers events and serves Add and Remove on the same thread. If the
// goroutine that calls Add were also the one that receives events, a burst of changes would
// leave both sides waiting for each other forever.
func (w *FolderWatcher) eventLoop() {
	defer w.wg.Done()

	var backlog []fsnotify.Event
	for {
		var (
			out  chan<- fsnotify.Event
			next fsnotify.Event
		)
		if len(backlog) > 0 {
			out, next = w.queue, backlog[0]
		}
		select {
		case <-w.ctx.Done():
			return
		case ev, ok := <-w.fsWatcher.Events:
			if !ok {
				return
			}
			// Writing one large file reports the same event thousands of times.
			if n := len(backlog); n == 0 || backlog[n-1] != ev {
				backlog = append(backlog, ev)
			}
		case out <- next:
			if backlog = backlog[1:]; len(backlog) == 0 {
				backlog = nil
			}
		case err, ok := <-w.fsWatcher.Errors:
			if !ok {
				return
			}
			w.publishError("", "", "fsnotify", err)
		}
	}
}

func (w *FolderWatcher) handleLoop() {
	defer w.wg.Done()

	for {
		select {
		case <-w.ctx.Done():
			return
		case ev := <-w.queue:
			w.handleEvent(ev)
		}
	}
}

func (w *FolderWatcher) handleEvent(ev fsnotify.Event) {
	if ev.Name == "" || ev.Op&watcherRelevantOps == 0 {
		return
	}

	absPath, err := filepath.Abs(ev.Name)
	if err != nil {
		return
	}
	absPath = filepath.Clean(absPath)
	pathKey := normalizeWatchKey(absPath)

	info, statErr := os.Stat(absPath)
	isDir := statErr == nil && info.IsDir()

	// A directory that was deleted or renamed away takes its watch with it. If there is a
	// directory under the same name again, it is a new one and needs a watch of its own.
	replaced := ev.Has(fsnotify.Remove) || ev.Has(fsnotify.Rename)

	// Links to directories are reported but not followed.
	isNewDir := false
	if isDir && (replaced || ev.Has(fsnotify.Create)) {
		link, err := os.Lstat(absPath)
		isNewDir = err == nil && link.IsDir()
	}

	type folderMatch struct {
		folder  *watchedFolder
		changed []string
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}

	if !isDir || replaced {
		// Directory may have been removed, renamed away, or replaced by a file.
		// Explicitly unwatch pathKey and any nested descendant watches to avoid leaking
		// OS directory handles (notably Windows ReadDirectoryChangesW handles).
		sep := string(filepath.Separator)
		prefix := pathKey
		if !strings.HasSuffix(prefix, sep) {
			prefix += sep
		}
		wasWatchedDir := false
		for key, origPath := range w.watchedDirs {
			if key == pathKey || strings.HasPrefix(key, prefix) {
				wasWatchedDir = true
				_ = w.fsWatcher.Remove(origPath)
				delete(w.watchedDirs, key)
			}
		}
		if statErr != nil && wasWatchedDir {
			isDir = true
		}
	}

	matches := make([]folderMatch, 0, len(w.folders))
	for _, wf := range w.folders {
		relPOSIX, inside := relativeToRoot(wf.root, absPath)
		if !inside || wf.matcher.Ignored(relPOSIX, isDir) {
			continue
		}
		switch {
		case relPOSIX != "":
			matches = append(matches, folderMatch{folder: wf, changed: []string{relPOSIX}})
		case isNewDir: // the pinned folder itself was recreated
			matches = append(matches, folderMatch{folder: wf})
		}
	}
	w.mu.Unlock()

	// Read new directories outside w.mu so a slow disk never blocks Reload, Close or flush.
	if isNewDir {
		for i := range matches {
			found := w.attachTree(matches[i].folder, absPath, make(map[string]struct{}))
			matches[i].changed = append(matches[i].changed, found...)
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	for _, m := range matches {
		// Reload may have replaced the folder meanwhile: the change belongs to the new one.
		wf, ok := w.folders[m.folder.id]
		if !ok || wf.rootKey != m.folder.rootKey || len(m.changed) == 0 {
			continue
		}
		for _, rel := range m.changed {
			wf.pending[rel] = struct{}{}
		}
		w.resetDebounceLocked(wf)
	}
}

func (w *FolderWatcher) resetDebounceLocked(wf *watchedFolder) {
	wf.timerGen++
	gen := wf.timerGen
	if wf.timer != nil {
		wf.timer.Stop()
	}
	delay := w.effectiveDebounce
	if delay <= 0 {
		delay = defaultWatcherDebounce
	}
	folderID := wf.id
	wf.timer = time.AfterFunc(delay, func() {
		w.flush(folderID, gen)
	})
}

func (w *FolderWatcher) flush(folderID string, gen uint64) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	wf, ok := w.folders[folderID]
	if !ok || wf.timerGen != gen || len(wf.pending) == 0 {
		w.mu.Unlock()
		return
	}

	paths := make([]string, 0, len(wf.pending))
	for p := range wf.pending {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	wf.pending = make(map[string]struct{})
	wf.timer = nil

	// Track in-flight flush before releasing lock so Close() waits for completion.
	w.wg.Add(1)
	w.mu.Unlock()

	defer w.wg.Done()

	if w.ctx.Err() != nil {
		return
	}
	if err := w.runner.TriggerPinnedFolder(w.ctx, folderID, paths); err != nil {
		w.publishError(folderID, "", "trigger", err)
		return
	}
	if w.bus != nil {
		w.bus.Publish(EventWatcherTriggered, WatcherTriggerEvent{
			PinnedFolderID: folderID,
			Paths:          paths,
			TriggeredAt:    time.Now().UTC(),
		})
	}
}

func (w *FolderWatcher) publishError(pinnedFolderID, path, op string, err error) {
	if w.bus == nil || err == nil {
		return
	}
	w.bus.Publish(EventWatcherError, WatcherErrorEvent{
		PinnedFolderID: pinnedFolderID,
		Path:           path,
		Operation:      op,
		Error:          err.Error(),
		OccurredAt:     time.Now().UTC(),
	})
}

func relativeToRoot(root, target string) (string, bool) {
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(target)

	if runtime.GOOS == "windows" {
		rootSegs := splitWindowsPath(cleanRoot)
		targetSegs := splitWindowsPath(cleanTarget)
		if len(rootSegs) == 0 || len(targetSegs) < len(rootSegs) {
			return "", false
		}
		for i := range rootSegs {
			if !strings.EqualFold(rootSegs[i], targetSegs[i]) {
				return "", false
			}
		}
		if len(targetSegs) == len(rootSegs) {
			return "", true
		}
		return strings.Join(targetSegs[len(rootSegs):], "/"), true
	}

	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if rel == "." {
		return "", true
	}
	return strings.Trim(filepath.ToSlash(rel), "/"), true
}

func splitWindowsPath(p string) []string {
	trimmed := strings.TrimRight(p, `\`)
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, `\`)
}

func normalizeWatchKey(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}
