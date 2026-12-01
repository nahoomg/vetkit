//go:build linux

package sandbox

import (
	"encoding/binary"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// watcher reports the first open or read of each canary file with inotify.
type watcher struct {
	f    *os.File
	wds  map[int32]string // watch descriptor -> path relative to the fake home
	done chan struct{}
}

func startWatcher(canaries map[string]string) (*watcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("starting inotify: %w", err)
	}
	w := &watcher{f: os.NewFile(uintptr(fd), "inotify"), wds: map[int32]string{}, done: make(chan struct{})}
	for abs, rel := range canaries {
		wd, err := unix.InotifyAddWatch(fd, abs, unix.IN_OPEN|unix.IN_ACCESS)
		if err != nil {
			continue
		}
		w.wds[int32(wd)] = rel //nolint:gosec // watch descriptors are small
	}
	return w, nil
}

func (w *watcher) run(o *observer) {
	buf := make([]byte, 64*(unix.SizeofInotifyEvent+unix.NAME_MAX+1))
	for {
		n, err := w.f.Read(buf)
		if err != nil {
			return
		}
		for off := 0; off+unix.SizeofInotifyEvent <= n; {
			wd := int32(binary.NativeEndian.Uint32(buf[off:])) //nolint:gosec // inotify_event.wd is an int32
			nameLen := binary.NativeEndian.Uint32(buf[off+12:])
			if rel, ok := w.wds[wd]; ok {
				o.read(rel)
			}
			off += unix.SizeofInotifyEvent + int(nameLen)
		}
	}
}

func (w *watcher) close() { _ = w.f.Close() }
