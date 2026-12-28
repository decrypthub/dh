package dhcli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

var errInstallCancelled = errors.New("installation cancelled")

type pickerKey int

const (
	keyNone pickerKey = iota
	keyUp
	keyDown
	keyHome
	keyEnd
	keyToggle
	keyToggleAll
	keySelectDetected
	keyConfirm
	keyCancel
)

// isInteractiveTerminal reports whether both stdin and stdout are attached to an interactive terminal.
func (a *App) isInteractiveTerminal() bool {
	if a.InteractiveCheck != nil {
		return a.InteractiveCheck()
	}
	inFile, okIn := a.In.(*os.File)
	outFile, okOut := a.Out.(*os.File)
	if !okIn || !okOut {
		return false
	}
	return isTerminalFD(inFile.Fd()) && isTerminalFD(outFile.Fd())
}

func useDumbPrompt() bool {
	term := strings.TrimSpace(strings.ToLower(os.Getenv("TERM")))
	return term == "dumb"
}

func colorEnabled() bool {
	if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" {
		return false
	}
	return !useDumbPrompt()
}

// orderHarnessesForPrompt puts detected harnesses first and undetected harnesses below,
// preserving supportedAgents priority order within each group.
func orderHarnessesForPrompt(all []agentTarget) ([]agentTarget, int) {
	detected := make([]agentTarget, 0, len(all))
	other := make([]agentTarget, 0, len(all))
	for _, t := range all {
		if t.Detected {
			detected = append(detected, t)
		} else {
			other = append(other, t)
		}
	}
	ordered := make([]agentTarget, 0, len(all))
	ordered = append(ordered, detected...)
	ordered = append(ordered, other...)
	return ordered, len(detected)
}

func (a *App) selectSkillTargetsInteractive(homeDir, workDir string, project bool, skillLabel string) ([]agentTarget, error) {
	all := DiscoverAgents(homeDir, workDir, project)
	if a.PromptTargets != nil {
		return a.PromptTargets(all, project, skillLabel)
	}
	if useDumbPrompt() {
		return promptHarnessesLineMode(a.In, a.Out, all, project, skillLabel)
	}
	inFile, okIn := a.In.(*os.File)
	outFile, okOut := a.Out.(*os.File)
	if !okIn || !okOut {
		return promptHarnessesLineMode(a.In, a.Out, all, project, skillLabel)
	}
	restore, err := makeRawTerminal(inFile.Fd(), outFile.Fd())
	if err != nil {
		return promptHarnessesLineMode(a.In, a.Out, all, project, skillLabel)
	}
	defer restore()

	width, height := terminalSizeFD(outFile.Fd())
	return runHarnessPickerTUI(a.In, a.Out, all, project, skillLabel, width, height, colorEnabled())
}

type harnessPickerModel struct {
	items         []agentTarget
	selected      []bool
	detectedCount int
	cursor        int
	scrollTop     int
	project       bool
	skillLabel    string
	useColor      bool
	warning       string
}

func newHarnessPickerModel(all []agentTarget, project bool, skillLabel string, useColor bool) *harnessPickerModel {
	ordered, detCount := orderHarnessesForPrompt(all)
	selected := make([]bool, len(ordered))
	for i, item := range ordered {
		if item.Detected {
			selected[i] = true
		}
	}
	return &harnessPickerModel{
		items:         ordered,
		selected:      selected,
		detectedCount: detCount,
		cursor:        0,
		project:       project,
		skillLabel:    skillLabel,
		useColor:      useColor,
	}
}

func (m *harnessPickerModel) selectedTargets() []agentTarget {
	out := make([]agentTarget, 0, len(m.items))
	for i, item := range m.items {
		if m.selected[i] {
			out = append(out, item)
		}
	}
	return out
}

func (m *harnessPickerModel) selectedNames() []string {
	out := make([]string, 0, len(m.items))
	for i, item := range m.items {
		if m.selected[i] {
			out = append(out, item.Name)
		}
	}
	return out
}

func (m *harnessPickerModel) selectedCount() int {
	n := 0
	for _, s := range m.selected {
		if s {
			n++
		}
	}
	return n
}

type pickerAction int

const (
	pickerContinue pickerAction = iota
	pickerConfirm
	pickerCancel
)

func (m *harnessPickerModel) handleKey(k pickerKey) pickerAction {
	if len(m.items) == 0 {
		return pickerCancel
	}
	switch k {
	case keyUp:
		m.warning = ""
		m.cursor--
		if m.cursor < 0 {
			m.cursor = len(m.items) - 1
		}
	case keyDown:
		m.warning = ""
		m.cursor++
		if m.cursor >= len(m.items) {
			m.cursor = 0
		}
	case keyHome:
		m.warning = ""
		m.cursor = 0
	case keyEnd:
		m.warning = ""
		m.cursor = len(m.items) - 1
	case keyToggle:
		m.warning = ""
		m.selected[m.cursor] = !m.selected[m.cursor]
	case keyToggleAll:
		m.warning = ""
		allSelected := m.selectedCount() == len(m.items)
		for i := range m.selected {
			m.selected[i] = !allSelected
		}
	case keySelectDetected:
		m.warning = ""
		for i, item := range m.items {
			m.selected[i] = item.Detected
		}
	case keyConfirm:
		if m.selectedCount() == 0 {
			m.warning = "Select at least one harness (Space to toggle, Esc to cancel)"
			return pickerContinue
		}
		return pickerConfirm
	case keyCancel:
		return pickerCancel
	}
	return pickerContinue
}

type displayRow struct {
	itemIdx int // -1 for non-selectable headers/spacers
	plain   string
	styled  string
}

func (m *harnessPickerModel) style(code, text string) string {
	if !m.useColor || code == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func runeDisplayWidth(r rune) int {
	switch {
	case r >= 0x1100 && r <= 0x115F,
		r >= 0x2E80 && r <= 0xA4CF,
		r >= 0xAC00 && r <= 0xD7A3,
		r >= 0xF900 && r <= 0xFAFF,
		r >= 0xFE10 && r <= 0xFE19,
		r >= 0xFE30 && r <= 0xFE6F,
		r >= 0xFF00 && r <= 0xFF60,
		r >= 0xFFE0 && r <= 0xFFE6,
		r >= 0x20000 && r <= 0x3FFFD:
		return 2
	default:
		return 1
	}
}

func stringDisplayWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeDisplayWidth(r)
	}
	return w
}

func truncatePlain(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	if stringDisplayWidth(s) <= maxCols {
		return s
	}
	if maxCols == 1 {
		return "…"
	}
	var b strings.Builder
	cols := 0
	for _, r := range s {
		rw := runeDisplayWidth(r)
		if cols+rw > maxCols-1 {
			break
		}
		b.WriteRune(r)
		cols += rw
	}
	b.WriteRune('…')
	return b.String()
}

func (m *harnessPickerModel) buildRows(maxCols int) (rows []displayRow, cursorRow int) {
	rows = make([]displayRow, 0, len(m.items)+4)
	cursorRow = 0

	appendItem := func(idx int) {
		item := m.items[idx]
		active := idx == m.cursor
		checked := m.selected[idx]

		pointerPlain := "  "
		pointerStyled := "  "
		if active {
			pointerPlain = "❯ "
			pointerStyled = m.style("1;36", "❯ ")
		}

		boxPlain := "[ ]"
		boxStyled := m.style("2", "[ ]")
		if checked {
			boxPlain = "[x]"
			boxStyled = m.style("1;32", "[x]")
		}

		namePad := fmt.Sprintf("%-10s", item.Name)
		prefixPlain := "  " + pointerPlain + boxPlain + " " + namePad + " "
		remCols := maxCols - stringDisplayWidth(prefixPlain)

		labelPlain := ""
		if remCols > 3 && item.Label != "" {
			labelPlain = truncatePlain(item.Label, remCols)
		}

		plain := truncatePlain(prefixPlain+labelPlain, maxCols)
		var styled string
		if stringDisplayWidth(prefixPlain) >= maxCols {
			styled = plain
		} else {
			nameStyled := namePad
			if active {
				nameStyled = m.style("1;36", namePad)
			} else if checked {
				nameStyled = m.style("1", namePad)
			}
			labelStyled := m.style("2", labelPlain)
			if active {
				labelStyled = labelPlain
			}
			styled = "  " + pointerStyled + boxStyled + " " + nameStyled
			if labelPlain != "" {
				styled += " " + labelStyled
			}
		}

		if active {
			cursorRow = len(rows)
		}
		rows = append(rows, displayRow{itemIdx: idx, plain: plain, styled: styled})
	}

	if m.detectedCount > 0 {
		hdr := fmt.Sprintf("  Detected on this machine (%d)", m.detectedCount)
		if m.project {
			hdr = fmt.Sprintf("  Detected in this project (%d)", m.detectedCount)
		}
		hdr = truncatePlain(hdr, maxCols)
		rows = append(rows, displayRow{itemIdx: -1, plain: hdr, styled: m.style("1;32", hdr)})
		for i := 0; i < m.detectedCount; i++ {
			appendItem(i)
		}
	}

	otherCount := len(m.items) - m.detectedCount
	if otherCount > 0 {
		if m.detectedCount > 0 {
			rows = append(rows, displayRow{itemIdx: -1, plain: "", styled: ""})
		}
		hdr := truncatePlain(fmt.Sprintf("  Other supported harnesses (%d)", otherCount), maxCols)
		rows = append(rows, displayRow{itemIdx: -1, plain: hdr, styled: m.style("2", hdr)})
		for i := m.detectedCount; i < len(m.items); i++ {
			appendItem(i)
		}
	}

	return rows, cursorRow
}

func (m *harnessPickerModel) renderLines(width, height int) []string {
	if width < 30 {
		width = 80
	}
	if height < 10 {
		height = 24
	}
	maxCols := width - 1

	scope := "global"
	if m.project {
		scope = "project"
	}
	titlePlain := fmt.Sprintf("Select target harnesses for %q (%s):", m.skillLabel, scope)
	if m.skillLabel == "" {
		titlePlain = fmt.Sprintf("Select target harnesses (%s):", scope)
	}
	titlePlain = truncatePlain(titlePlain, maxCols)
	hintPlain := truncatePlain("  ↑/↓ move · Space toggle · a all · d detected · Enter confirm · Esc cancel", maxCols)

	rows, cursorRow := m.buildRows(maxCols)

	// Reserve lines for: title, hint, blank, blank, summary, 1-row safety margin, optional warning.
	reserved := 6
	if m.warning != "" {
		reserved++
	}
	maxListRows := height - reserved
	if maxListRows < 5 {
		maxListRows = 5
	}

	needScroll := len(rows) > maxListRows
	viewRows := maxListRows
	if needScroll {
		// Leave up to 2 lines for scroll indicators.
		viewRows = maxListRows - 2
		if viewRows < 3 {
			viewRows = 3
		}
		if m.cursor == 0 {
			m.scrollTop = 0
		} else {
			if cursorRow < m.scrollTop {
				m.scrollTop = cursorRow
				// Include section header directly above if cursor landed on first item of a section.
				if m.scrollTop > 0 && rows[m.scrollTop-1].itemIdx == -1 && rows[m.scrollTop-1].plain != "" {
					m.scrollTop--
				}
			}
			if cursorRow >= m.scrollTop+viewRows {
				m.scrollTop = cursorRow - viewRows + 1
			}
		}
		if m.scrollTop < 0 {
			m.scrollTop = 0
		}
		if m.scrollTop > len(rows)-viewRows {
			m.scrollTop = len(rows) - viewRows
		}
	} else {
		m.scrollTop = 0
		viewRows = len(rows)
	}

	lines := make([]string, 0, viewRows+8)
	lines = append(lines, m.style("1", titlePlain))
	lines = append(lines, m.style("2", hintPlain))
	lines = append(lines, "")

	if needScroll && m.scrollTop > 0 {
		ind := truncatePlain("  ▲ more above", maxCols)
		lines = append(lines, m.style("2", ind))
	}
	end := m.scrollTop + viewRows
	if end > len(rows) {
		end = len(rows)
	}
	for i := m.scrollTop; i < end; i++ {
		lines = append(lines, rows[i].styled)
	}
	if needScroll && end < len(rows) {
		ind := truncatePlain("  ▼ more below", maxCols)
		lines = append(lines, m.style("2", ind))
	}

	lines = append(lines, "")
	names := m.selectedNames()
	summaryPlain := fmt.Sprintf("  Selected (%d): %s", len(names), strings.Join(names, ", "))
	if len(names) == 0 {
		summaryPlain = "  Selected (0): none"
	}
	summaryPlain = truncatePlain(summaryPlain, maxCols)
	if len(names) == 0 {
		lines = append(lines, m.style("33", summaryPlain))
	} else {
		lines = append(lines, m.style("36", summaryPlain))
	}

	if m.warning != "" {
		warnPlain := truncatePlain("  ! "+m.warning, maxCols)
		lines = append(lines, m.style("1;33", warnPlain))
	}
	return lines
}

// decodeKeyEvents parses raw terminal input bytes into discrete picker key events.
func decodeKeyEvents(buf []byte) []pickerKey {
	events := make([]pickerKey, 0, len(buf))
	for i := 0; i < len(buf); i++ {
		b := buf[i]
		switch b {
		case 0x03, 0x04: // Ctrl+C, Ctrl+D
			events = append(events, keyCancel)
		case '\r', '\n':
			events = append(events, keyConfirm)
			if b == '\r' && i+1 < len(buf) && buf[i+1] == '\n' {
				i++
			}
		case ' ':
			events = append(events, keyToggle)
		case 'k', 'K':
			events = append(events, keyUp)
		case 'j', 'J':
			events = append(events, keyDown)
		case 'a', 'A':
			events = append(events, keyToggleAll)
		case 'd', 'D':
			events = append(events, keySelectDetected)
		case 'q', 'Q':
			events = append(events, keyCancel)
		case 0x1b: // ESC or CSI/SS3 escape sequence
			if i+1 >= len(buf) {
				events = append(events, keyCancel)
				continue
			}
			next := buf[i+1]
			if (next == '[' || next == 'O') && i+2 < len(buf) {
				code := buf[i+2]
				switch code {
				case 'A':
					events = append(events, keyUp)
					i += 2
				case 'B':
					events = append(events, keyDown)
					i += 2
				case 'H':
					events = append(events, keyHome)
					i += 2
				case 'F':
					events = append(events, keyEnd)
					i += 2
				case '1', '4', '5', '6', '7', '8':
					// Consume tilde-terminated sequences like Home (\x1b[1~), End (\x1b[4~), PgUp/PgDn.
					if i+3 < len(buf) && buf[i+3] == '~' {
						switch code {
						case '1', '7', '5':
							events = append(events, keyHome)
						case '4', '8', '6':
							events = append(events, keyEnd)
						}
						i += 3
					} else {
						i += 2
					}
				default:
					// Unknown CSI sequence: consume up to final byte (0x40..0x7e) so we don't misinterpret it as letters.
					j := i + 2
					for j < len(buf) && (buf[j] < 0x40 || buf[j] > 0x7e) {
						j++
					}
					if j < len(buf) {
						i = j
					} else {
						i = len(buf) - 1
					}
				}
				continue
			}
			events = append(events, keyCancel)
		}
	}
	return events
}

func clearRenderedFrame(w io.Writer, prevNewlines int) {
	if prevNewlines > 0 {
		fmt.Fprintf(w, "\x1b[%dA", prevNewlines)
	}
	fmt.Fprint(w, "\r\x1b[J")
}

func runHarnessPickerTUI(in io.Reader, out io.Writer, all []agentTarget, project bool, skillLabel string, width, height int, useColor bool) ([]agentTarget, error) {
	model := newHarnessPickerModel(all, project, skillLabel, useColor)
	if len(model.items) == 0 {
		return nil, errors.New("no supported harnesses available")
	}

	// Hide cursor during interactive rendering and always restore on exit.
	fmt.Fprint(out, "\x1b[?25l")
	defer fmt.Fprint(out, "\x1b[?25h")

	prevNewlines := 0
	draw := func(first bool) {
		if !first {
			clearRenderedFrame(out, prevNewlines)
		}
		lines := model.renderLines(width, height)
		fmt.Fprint(out, strings.Join(lines, "\r\n"))
		prevNewlines = len(lines) - 1
	}

	draw(true)
	buf := make([]byte, 32)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			for _, ev := range decodeKeyEvents(buf[:n]) {
				switch model.handleKey(ev) {
				case pickerConfirm:
					clearRenderedFrame(out, prevNewlines)
					chosen := model.selectedTargets()
					names := model.selectedNames()
					fmt.Fprintf(out, "✓ Target harnesses (%d): %s\n", len(chosen), strings.Join(names, ", "))
					return chosen, nil
				case pickerCancel:
					clearRenderedFrame(out, prevNewlines)
					return nil, errInstallCancelled
				}
			}
			draw(false)
		}
		if err != nil {
			clearRenderedFrame(out, prevNewlines)
			if errors.Is(err, io.EOF) {
				return nil, errInstallCancelled
			}
			return nil, err
		}
	}
}

// promptHarnessesLineMode is a clean numbered-input fallback for dumb terminals or consoles without raw VT support.
func promptHarnessesLineMode(in io.Reader, out io.Writer, all []agentTarget, project bool, skillLabel string) ([]agentTarget, error) {
	ordered, detCount := orderHarnessesForPrompt(all)
	if len(ordered) == 0 {
		return nil, errors.New("no supported harnesses available")
	}

	scope := "global"
	if project {
		scope = "project"
	}
	if skillLabel != "" {
		fmt.Fprintf(out, "Select target harnesses for %q (%s):\n", skillLabel, scope)
	} else {
		fmt.Fprintf(out, "Select target harnesses (%s):\n", scope)
	}

	defaultNames := make([]string, 0, detCount)
	if detCount > 0 {
		fmt.Fprintf(out, "  Detected (%d):\n", detCount)
	}
	for i, item := range ordered {
		if i == detCount && detCount < len(ordered) {
			fmt.Fprintf(out, "  Other supported (%d):\n", len(ordered)-detCount)
		}
		mark := "[ ]"
		if item.Detected {
			mark = "[x]"
			defaultNames = append(defaultNames, item.Name)
		}
		fmt.Fprintf(out, "   %2d. %s %-10s  %s\n", i+1, mark, item.Name, item.Label)
	}

	byName := make(map[string]agentTarget, len(ordered))
	for _, item := range ordered {
		byName[item.Name] = item
	}

	reader := bufio.NewReader(in)
	for {
		fmt.Fprintf(out, "Enter numbers or names (e.g. 1,2 or claude,cursor), 'all', 'q' to cancel, or press Enter for detected [%s]: ", strings.Join(defaultNames, ","))
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if errors.Is(err, io.EOF) && strings.TrimSpace(line) == "" {
			return nil, errInstallCancelled
		}

		input := strings.TrimSpace(strings.ToLower(line))
		if input == "" {
			if detCount == 0 {
				fmt.Fprintln(out, "No harnesses detected by default; please choose at least one.")
				continue
			}
			chosen := append([]agentTarget(nil), ordered[:detCount]...)
			fmt.Fprintf(out, "✓ Target harnesses (%d): %s\n", len(chosen), strings.Join(defaultNames, ", "))
			return chosen, nil
		}
		if input == "q" || input == "quit" || input == "cancel" {
			return nil, errInstallCancelled
		}
		if input == "all" {
			names := make([]string, 0, len(ordered))
			for _, it := range ordered {
				names = append(names, it.Name)
			}
			fmt.Fprintf(out, "✓ Target harnesses (%d): %s\n", len(ordered), strings.Join(names, ", "))
			return ordered, nil
		}

		tokens := strings.FieldsFunc(input, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		})
		chosen := make([]agentTarget, 0, len(tokens))
		seen := make(map[string]bool, len(tokens))
		invalid := ""
		for _, tok := range tokens {
			if num, perr := strconv.Atoi(tok); perr == nil {
				if num < 1 || num > len(ordered) {
					invalid = tok
					break
				}
				t := ordered[num-1]
				if !seen[t.Name] {
					seen[t.Name] = true
					chosen = append(chosen, t)
				}
				continue
			}
			t, ok := byName[tok]
			if !ok {
				invalid = tok
				break
			}
			if !seen[t.Name] {
				seen[t.Name] = true
				chosen = append(chosen, t)
			}
		}
		if invalid != "" {
			fmt.Fprintf(out, "Unknown selection %q. Enter 1-%d, harness names, 'all', or press Enter.\n", invalid, len(ordered))
			continue
		}
		if len(chosen) == 0 {
			fmt.Fprintln(out, "Please select at least one harness.")
			continue
		}
		names := make([]string, 0, len(chosen))
		for _, it := range chosen {
			names = append(names, it.Name)
		}
		fmt.Fprintf(out, "✓ Target harnesses (%d): %s\n", len(chosen), strings.Join(names, ", "))
		return chosen, nil
	}
}
