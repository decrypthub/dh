//go:build darwin || freebsd || openbsd || netbsd

package dhcli

import "golang.org/x/sys/unix"

func isTerminalFD(fd uintptr) bool {
	_, err := unix.IoctlGetTermios(int(fd), unix.TIOCGETA)
	return err == nil
}

func terminalSizeFD(fd uintptr) (width, height int) {
	ws, err := unix.IoctlGetWinsize(int(fd), unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 || ws.Row == 0 {
		return 80, 24
	}
	return int(ws.Col), int(ws.Row)
}

func makeRawTerminal(inFD, _ uintptr) (func(), error) {
	oldState, err := unix.IoctlGetTermios(int(inFD), unix.TIOCGETA)
	if err != nil {
		return nil, err
	}
	raw := *oldState
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(int(inFD), unix.TIOCSETA, &raw); err != nil {
		return nil, err
	}
	restore := func() {
		_ = unix.IoctlSetTermios(int(inFD), unix.TIOCSETA, oldState)
	}
	return restore, nil
}
