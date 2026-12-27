package cli

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/xihale/snirect/internal/logger"
)

const defaultRuleWatchDebounce = 250 * time.Millisecond

// ruleFileWatcher watches the parent directories of config and rule files so
// atomic rename writes (such as `snirect rules update` and text editors) and
// removals trigger a debounced reload signal.
type ruleFileWatcher struct {
	watcher   *fsnotify.Watcher
	rawEvents <-chan fsnotify.Event
	rawErrors <-chan error
	closeFn   func() error
	debounce  time.Duration
	events    chan struct{}

	mu          sync.Mutex
	targetFiles map[string]struct{}
	watchedDirs map[string]struct{}

	cancel context.CancelFunc
	done   chan struct{}
}

func newRuleFileWatcher(paths []string, debounce time.Duration) (*ruleFileWatcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	return newRuleFileWatcherWithSource(w, w.Events, w.Errors, w.Close, paths, debounce), nil
}

func newRuleFileWatcherWithChannels(
	paths []string,
	debounce time.Duration,
	rawEvents <-chan fsnotify.Event,
	rawErrors <-chan error,
	closeFn func() error,
) *ruleFileWatcher {
	return newRuleFileWatcherWithSource(nil, rawEvents, rawErrors, closeFn, paths, debounce)
}

func newRuleFileWatcherWithSource(
	w *fsnotify.Watcher,
	rawEvents <-chan fsnotify.Event,
	rawErrors <-chan error,
	closeFn func() error,
	paths []string,
	debounce time.Duration,
) *ruleFileWatcher {
	if debounce <= 0 {
		debounce = defaultRuleWatchDebounce
	}

	ctx, cancel := context.WithCancel(context.Background())
	rw := &ruleFileWatcher{
		watcher:     w,
		rawEvents:   rawEvents,
		rawErrors:   rawErrors,
		closeFn:     closeFn,
		debounce:    debounce,
		events:      make(chan struct{}, 1),
		targetFiles: make(map[string]struct{}),
		watchedDirs: make(map[string]struct{}),
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	rw.UpdatePaths(paths)
	go rw.run(ctx)
	return rw
}

// Events returns a channel that receives a coalesced signal after watched files
// settle for the debounce window.
func (w *ruleFileWatcher) Events() <-chan struct{} {
	if w == nil {
		return nil
	}
	return w.events
}

// UpdatePaths updates the set of watched target files and their parent
// directories. Non-existent directories are skipped with a warning.
func (w *ruleFileWatcher) UpdatePaths(paths []string) {
	if w == nil {
		return
	}
	newTargets := make(map[string]struct{}, len(paths))
	desiredDirs := make(map[string]struct{}, len(paths))

	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		dir, target := canonicalWatchTarget(p)
		if dir == "" || target == "" {
			continue
		}
		newTargets[normalizeWatchKey(target)] = struct{}{}
		desiredDirs[dir] = struct{}{}
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.watcher != nil {
		for dir := range desiredDirs {
			if _, exists := w.watchedDirs[dir]; exists {
				continue
			}
			if err := w.watcher.Add(dir); err != nil {
				logger.Control().Warn("failed to watch rule directory", "dir", dir, "error", err)
				continue
			}
			w.watchedDirs[dir] = struct{}{}
		}

		for dir := range w.watchedDirs {
			if _, keep := desiredDirs[dir]; keep {
				continue
			}
			_ = w.watcher.Remove(dir)
			delete(w.watchedDirs, dir)
		}
	}

	w.targetFiles = newTargets
}

// Close stops the watcher goroutine and releases underlying OS watch handles.
func (w *ruleFileWatcher) Close() error {
	if w == nil {
		return nil
	}
	w.cancel()
	<-w.done
	return nil
}

func (w *ruleFileWatcher) run(ctx context.Context) {
	defer close(w.done)
	defer func() {
		if w.closeFn != nil {
			_ = w.closeFn()
		}
	}()

	var (
		timer  *time.Timer
		timerC <-chan time.Time
	)
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer = nil
		timerC = nil
	}

	for {
		select {
		case <-ctx.Done():
			stopTimer()
			return
		case event, ok := <-w.rawEvents:
			if !ok {
				stopTimer()
				return
			}
			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove) == 0 {
				continue
			}
			if !w.matches(event.Name) {
				continue
			}
			if timer == nil {
				timer = time.NewTimer(w.debounce)
				timerC = timer.C
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(w.debounce)
			}
		case <-timerC:
			timer = nil
			timerC = nil
			select {
			case w.events <- struct{}{}:
			default:
			}
		case err, ok := <-w.rawErrors:
			if !ok {
				stopTimer()
				return
			}
			logger.Control().Warn("rule file watcher error", "error", err)
		}
	}
}

func (w *ruleFileWatcher) matches(eventName string) bool {
	if eventName == "" {
		return false
	}
	_, target := canonicalWatchTarget(eventName)
	key := normalizeWatchKey(target)

	w.mu.Lock()
	_, ok := w.targetFiles[key]
	w.mu.Unlock()
	return ok
}

func canonicalWatchTarget(path string) (string, string) {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	}
	dir := filepath.Dir(abs)
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	base := filepath.Base(abs)
	return dir, filepath.Join(dir, base)
}

func normalizeWatchKey(p string) string {
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(p)
	}
	return p
}
