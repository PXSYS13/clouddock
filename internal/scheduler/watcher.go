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
		effectiveDebounce: defaultWatcherDebounce,
		folders:           make(map[string]*watchedFolder),
		watchedDirs:       make(map[string]string),
	}

	w.wg.Add(1)
	go w.eventLoop()
	return w, nil
}

// Reload loads all enabled PinnedFolders with WatchFS=true from the store and
// reconciles recursive fsnotify directory watches.
func (w *FolderWatcher) Reload(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	folders, err := w.store.ListPinnedFolders(ctx)
	if err != nil {
		return fmt.Errorf("reload folder watcher: %w", err)
	}

	desiredFolders := make(map[string]*watchedFolder)
	desiredDirs := make(map[string]string)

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

		matcher := filter.New(pf.IgnoreRules, true)
		wf := &watchedFolder{
			id:      pf.ID,
			root:    absRoot,
			rootKey: normalizeWatchKey(absRoot),
			matcher: matcher,
			pending: make(map[string]struct{}),
		}
		desiredFolders[pf.ID] = wf

		collectWatchDirs(absRoot, matcher, desiredDirs)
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

	// Remove watches that are no longer desired.
	for key, origPath := range w.watchedDirs {
		if _, keep := desiredDirs[key]; !keep {
			_ = w.fsWatcher.Remove(origPath)
			delete(w.watchedDirs, key)
		}
	}

	// Add newly required watches.
	type watchAddErr struct {
		path string
		err  error
	}
	var addErrs []watchAddErr
	for key, origPath := range desiredDirs {
		if _, exists := w.watchedDirs[key]; !exists {
			if err := w.fsWatcher.Add(origPath); err == nil {
				w.watchedDirs[key] = origPath
			} else {
				addErrs = append(addErrs, watchAddErr{path: origPath, err: err})
			}
		}
	}

	w.folders = desiredFolders
	w.mu.Unlock()

	for _, ae := range addErrs {
		w.publishError("", ae.path, "watch_add", ae.err)
	}
	return nil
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

func (w *FolderWatcher) eventLoop() {
	defer w.wg.Done()

	for {
		select {
		case <-w.ctx.Done():
			return
		case ev, ok := <-w.fsWatcher.Events:
			if !ok {
				return
			}
			w.handleEvent(ev)
		case err, ok := <-w.fsWatcher.Errors:
			if !ok {
				return
			}
			w.publishError("", "", "fsnotify", err)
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

	type folderMatch struct {
		id       string
		root     string
		relPOSIX string
		matcher  *filter.Matcher
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}

	if !isDir {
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
		if !inside || relPOSIX == "" {
			continue
		}
		if wf.matcher.Ignored(relPOSIX, isDir) {
			continue
		}
		matches = append(matches, folderMatch{
			id:       wf.id,
			root:     wf.root,
			relPOSIX: relPOSIX,
			matcher:  wf.matcher,
		})
	}
	w.mu.Unlock()

	if len(matches) == 0 {
		return
	}

	// Collect subtree outside w.mu so filesystem walks never block Reload/Close/flush.
	type collectedMatch struct {
		folderID string
		recorded []string
		subDirs  map[string]string
	}
	collected := make([]collectedMatch, 0, len(matches))
	walkSubtree := isDir && statErr == nil && (ev.Has(fsnotify.Create) || ev.Has(fsnotify.Rename))
	for _, m := range matches {
		cm := collectedMatch{
			folderID: m.id,
			recorded: []string{m.relPOSIX},
		}
		if walkSubtree {
			subDirs := make(map[string]string)
			subFiles := collectSubtree(m.root, absPath, m.matcher, subDirs)
			cm.subDirs = subDirs
			cm.recorded = append(cm.recorded, subFiles...)
		}
		collected = append(collected, cm)
	}

	type watchAddErr struct {
		folderID string
		path     string
		err      error
	}
	var addErrs []watchAddErr

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	for _, cm := range collected {
		wf, ok := w.folders[cm.folderID]
		if !ok {
			continue
		}
		for key, dirPath := range cm.subDirs {
			if _, exists := w.watchedDirs[key]; !exists {
				if addErr := w.fsWatcher.Add(dirPath); addErr == nil {
					w.watchedDirs[key] = dirPath
				} else {
					addErrs = append(addErrs, watchAddErr{
						folderID: cm.folderID,
						path:     dirPath,
						err:      addErr,
					})
				}
			}
		}
		for _, rp := range cm.recorded {
			wf.pending[rp] = struct{}{}
		}
		w.resetDebounceLocked(wf)
	}
	w.mu.Unlock()

	for _, ae := range addErrs {
		w.publishError(ae.folderID, ae.path, "watch_add", ae.err)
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

func collectWatchDirs(root string, matcher *filter.Matcher, dst map[string]string) {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if p != root {
			rel, inside := relativeToRoot(root, p)
			if !inside {
				return filepath.SkipDir
			}
			if matcher.Ignored(rel, true) {
				return filepath.SkipDir
			}
		}
		clean := filepath.Clean(p)
		dst[normalizeWatchKey(clean)] = clean
		return nil
	})
}

func collectSubtree(root, startDir string, matcher *filter.Matcher, dirs map[string]string) []string {
	var files []string
	_ = filepath.WalkDir(startDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, inside := relativeToRoot(root, p)
		if !inside {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if rel != "" && matcher.Ignored(rel, true) {
				return filepath.SkipDir
			}
			clean := filepath.Clean(p)
			dirs[normalizeWatchKey(clean)] = clean
			return nil
		}
		if rel != "" && !matcher.Ignored(rel, false) {
			files = append(files, rel)
		}
		return nil
	})
	return files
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
