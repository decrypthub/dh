//go:build windows

package dhcli

import "golang.org/x/sys/windows"

func isTerminalFD(fd uintptr) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(fd), &mode) == nil
}

func terminalSizeFD(fd uintptr) (width, height int) {
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(fd), &info); err != nil {
		return 80, 24
	}
	w := int(info.Window.Right-info.Window.Left) + 1
	h := int(info.Window.Bottom-info.Window.Top) + 1
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	return w, h
}

func makeRawTerminal(inFD, outFD uintptr) (func(), error) {
	inH := windows.Handle(inFD)
	outH := windows.Handle(outFD)

	var origIn, origOut uint32
	if err := windows.GetConsoleMode(inH, &origIn); err != nil {
		return nil, err
	}
	if err := windows.GetConsoleMode(outH, &origOut); err != nil {
		return nil, err
	}

	rawIn := origIn
	rawIn &^= windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	rawIn |= windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	if err := windows.SetConsoleMode(inH, rawIn); err != nil {
		return nil, err
	}

	vtOut := origOut | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if err := windows.SetConsoleMode(outH, vtOut); err != nil {
		_ = windows.SetConsoleMode(inH, origIn)
		return nil, err
	}

	restore := func() {
		_ = windows.SetConsoleMode(inH, origIn)
		_ = windows.SetConsoleMode(outH, origOut)
	}
	return restore, nil
}
