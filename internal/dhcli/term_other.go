//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package dhcli

import "errors"

func isTerminalFD(uintptr) bool {
	return false
}

func terminalSizeFD(uintptr) (int, int) {
	return 80, 24
}

func makeRawTerminal(_, _ uintptr) (func(), error) {
	return nil, errors.New("raw terminal mode unsupported on this platform")
}
