package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
)

type fileWatcher interface {
	Add(string) error
	Close() error
	Events() <-chan fsnotify.Event
	Errors() <-chan error
}

type fswatcher struct{ *fsnotify.Watcher }

func (f fswatcher) Events() <-chan fsnotify.Event { return f.Watcher.Events }
func (f fswatcher) Errors() <-chan error          { return f.Watcher.Errors }

var newFSNotifyWatcher = fsnotify.NewWatcher

var newWatcher = func() (fileWatcher, error) {
	w, err := newFSNotifyWatcher()
	if err != nil {
		return nil, err
	}
	return fswatcher{w}, nil
}

var watchAbsPath = filepath.Abs

const watchDebounceDelay = 100 * time.Millisecond

type watchDebouncer struct {
	delay  time.Duration
	timer  *time.Timer
	timerC <-chan time.Time
}

func newWatchDebouncer(delay time.Duration) *watchDebouncer {
	return &watchDebouncer{delay: delay}
}

func (d *watchDebouncer) trigger() <-chan time.Time {
	if d.timer == nil {
		d.timer = time.NewTimer(d.delay)
		d.timerC = d.timer.C
		return d.timerC
	}
	d.timer.Stop()
	d.timer.Reset(d.delay)
	d.timerC = d.timer.C
	return d.timerC
}

func (d *watchDebouncer) fired() {
	d.timerC = nil
}

func (d *watchDebouncer) stop() {
	if d.timer == nil {
		return
	}
	d.timer.Stop()
}

// Register every directory synchronously, before reading the initial policy
// or publishing readiness. Changes during the first load queue a second load.
func watchFiles(ctx context.Context, files []string, out chan<- struct{}) (<-chan struct{}, error) {
	w, err := newWatcher()
	if err != nil {
		return nil, fmt.Errorf("create file watcher: %w", err)
	}

	watchedDirs := make(map[string]struct{})
	watchedFiles := make(map[string]struct{})
	for _, f := range files {
		abs, err := watchAbsPath(f)
		if err != nil {
			w.Close()
			return nil, fmt.Errorf("resolve watch path: %w", err)
		}
		abs = filepath.Clean(abs)
		dir := filepath.Dir(abs)
		watchedDirs[dir] = struct{}{}
		watchedFiles[abs] = struct{}{}
		// Kubernetes swaps this symlink when projecting a new ConfigMap or Secret.
		watchedFiles[filepath.Join(dir, "..data")] = struct{}{}
		if target, err := filepath.EvalSymlinks(abs); err == nil && target != abs {
			watchedFiles[target] = struct{}{}
			watchedDirs[filepath.Dir(target)] = struct{}{}
		}
	}

	for dir := range watchedDirs {
		if err := w.Add(dir); err != nil {
			w.Close()
			return nil, fmt.Errorf("watch configuration directory %q: %w", dir, err)
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer w.Close()
		watchEvents(ctx, w, watchedFiles, out)
	}()
	return done, nil
}

func watchEvents(ctx context.Context, w fileWatcher, watchedFiles map[string]struct{}, out chan<- struct{}) {
	debouncer := newWatchDebouncer(watchDebounceDelay)
	defer debouncer.stop()
	notify := func() {
		select {
		case out <- struct{}{}:
		default:
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-debouncer.timerC:
			debouncer.fired()
			notify()
		case ev, ok := <-w.Events():
			if !ok {
				return
			}
			if watchEventMatches(ev, watchedFiles) && ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove|fsnotify.Chmod) != 0 {
				debouncer.trigger()
			}
		case err, ok := <-w.Errors():
			if !ok {
				return
			}
			logger.Error("watch error", "error", err)
			// An overflow can hide a policy or configuration change.
			if errors.Is(err, fsnotify.ErrEventOverflow) {
				debouncer.trigger()
			}
		}
	}
}

func watchEventMatches(ev fsnotify.Event, watchedFiles map[string]struct{}) bool {
	if ev.Name == "" {
		return false
	}
	name := filepath.Clean(ev.Name)
	if !filepath.IsAbs(name) {
		abs, err := filepath.Abs(name)
		if err == nil {
			name = abs
		}
	}
	if _, ok := watchedFiles[name]; ok {
		return true
	}
	// Some backends report only the new timestamped directory or ..data_tmp.
	if strings.HasPrefix(filepath.Base(name), "..") {
		_, projected := watchedFiles[filepath.Join(filepath.Dir(name), "..data")]
		return projected
	}
	return false
}
