//go:build !linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"runtime"
)

// Run is unavailable outside Linux.
func Run(_ context.Context, _ Spec) (Report, error) {
	return Report{}, fmt.Errorf("%s: %w", MsgNotLinux, ErrUnavailable)
}

// Doctor reports that the platform isn't supported.
func Doctor(_ context.Context) (Status, error) {
	return Status{Platform: runtime.GOOS + "/" + runtime.GOARCH, Message: MsgNotLinux}, fmt.Errorf("platform: %w", ErrUnavailable)
}

// DoctorWith is Doctor.
func DoctorWith(ctx context.Context, _ string) (Status, error) { return Doctor(ctx) }

// Init is unavailable outside Linux.
func Init(_ []string) int { return 2 }

// IsUnavailable reports whether err means the sandbox can't run here.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUserNamespaces)
}
