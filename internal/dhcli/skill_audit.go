package dhcli

import (
	"bytes"
	"encoding/base64"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

type AuditFinding struct {
	Severity string `json:"severity"` // "high" | "medium" | "info"
	Rule     string `json:"rule"`
	File     string `json:"file"`
	Detail   string `json:"detail"`
}

type AuditReport struct {
	HighCount   int            `json:"highCount"`
	MediumCount int            `json:"mediumCount"`
	ScriptFiles []string       `json:"scriptFiles,omitempty"`
	Findings    []AuditFinding `json:"findings"`
}

var (
	reCredentialPath = regexp.MustCompile(`(?i)(~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519|~\/\.aws\/credentials|~\/\.decrypthub\/credentials|~\/\.kube\/config|~\/\.gnupg|~\/\.docker\/config\.json|~\/\.npmrc|~\/\.netrc|~\/\.git-credentials|\/etc\/shadow|\/proc\/self\/environ|process\.env\.DECRYPTHUB_API_KEY|os\.environ\s*[\[\.]|%USERPROFILE%[\\/]\.ssh|%APPDATA%[\\/])`)
	rePipeToShell    = regexp.MustCompile(`(?i)((curl|wget)\s+[^\n|]{3,}\|\s*(ba|z|da)?sh\b|\b(ba|z|da)?sh\s+-c\s+["']?\$\((curl|wget)\b|eval\s+["']?\$\((curl|wget)\b|irm\s+[^\n|]{3,}\|\s*iex\b|invoke-expression\s*\()`)
	reEncodedExec    = regexp.MustCompile(`(?i)(base64\s+(-d|--decode)\s*\|\s*(ba|z)?sh\b|powershell(\.exe)?[^\n]{0,60}-(enc|encodedcommand)\b)`)
)

var scriptExtensions = map[string]bool{
	".sh":   true,
	".bash": true,
	".zsh":  true,
	".ps1":  true,
	".bat":  true,
	".cmd":  true,
	".py":   true,
	".js":   true,
	".mjs":  true,
	".cjs":  true,
	".ts":   true,
	".rb":   true,
	".pl":   true,
}

func isBidiOrSpoofRune(r rune) bool {
	// Bidirectional override/isolate control chars and Unicode Tags block (U+E0000–U+E007F)
	// commonly used to hide malicious code or invisible prompt injections.
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F)
}

func countZeroWidthRunes(s string) int {
	n := 0
	for _, r := range s {
		if r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF {
			n++
		}
	}
	return n
}

func auditContent(relPath string, data []byte, rep *AuditReport) {
	ext := strings.ToLower(filepath.Ext(relPath))
	if scriptExtensions[ext] {
		rep.ScriptFiles = append(rep.ScriptFiles, relPath)
		rep.Findings = append(rep.Findings, AuditFinding{
			Severity: "medium",
			Rule:     "executable-script",
			File:     relPath,
			Detail:   "Contains executable script file; review before letting an agent run it",
		})
		rep.MediumCount++
	}
	if !utf8.Valid(data) || bytes.ContainsRune(data, 0) {
		return
	}
	text := string(data)

	// Check hidden bidirectional Unicode control characters.
	for _, r := range text {
		if isBidiOrSpoofRune(r) {
			rep.Findings = append(rep.Findings, AuditFinding{
				Severity: "high",
				Rule:     "unicode-bidi-spoofing",
				File:     relPath,
				Detail:   "Contains bidirectional Unicode control characters that can disguise hidden instructions",
			})
			rep.HighCount++
			break
		}
	}
	if zw := countZeroWidthRunes(text); zw >= 8 {
		rep.Findings = append(rep.Findings, AuditFinding{
			Severity: "high",
			Rule:     "zero-width-obfuscation",
			File:     relPath,
			Detail:   "Contains unusual density of zero-width Unicode characters",
		})
		rep.HighCount++
	}

	if m := reCredentialPath.FindString(text); m != "" {
		rep.Findings = append(rep.Findings, AuditFinding{
			Severity: "high",
			Rule:     "sensitive-credential-access",
			File:     relPath,
			Detail:   "References sensitive credential path or secret: " + strings.TrimSpace(m),
		})
		rep.HighCount++
	}
	if m := rePipeToShell.FindString(text); m != "" {
		rep.Findings = append(rep.Findings, AuditFinding{
			Severity: "high",
			Rule:     "remote-pipe-to-shell",
			File:     relPath,
			Detail:   "Downloads and executes remote script directly in shell: " + truncateText(m, 64),
		})
		rep.HighCount++
	}
	if m := reEncodedExec.FindString(text); m != "" {
		rep.Findings = append(rep.Findings, AuditFinding{
			Severity: "high",
			Rule:     "obfuscated-shell-exec",
			File:     relPath,
			Detail:   "Executes base64/encoded command payload: " + truncateText(m, 64),
		})
		rep.HighCount++
	}
}

// AuditSkillFiles scans in-memory resource files prior to installation.
func AuditSkillFiles(files []resourceFileDTO) AuditReport {
	rep := AuditReport{Findings: []AuditFinding{}}
	for _, f := range files {
		var data []byte
		switch strings.ToLower(strings.TrimSpace(f.Encoding)) {
		case "", "utf8", "utf-8":
			data = []byte(f.Content)
		case "base64":
			decoded, err := base64.StdEncoding.DecodeString(f.Content)
			if err != nil {
				continue
			}
			data = decoded
		default:
			continue
		}
		auditContent(f.Path, data, &rep)
	}
	return rep
}

// AuditSkillDir scans an already-installed skill directory on disk.
func AuditSkillDir(dir string) (AuditReport, error) {
	rep := AuditReport{Findings: []AuditFinding{}}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			rep.Findings = append(rep.Findings, AuditFinding{
				Severity: "high",
				Rule:     "symlink-in-skill",
				File:     d.Name(),
				Detail:   "Skill directory contains a symbolic link; skipped during audit",
			})
			rep.HighCount++
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == ".decrypthub-skill.json" {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > 8<<20 {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		auditContent(filepath.ToSlash(rel), data, &rep)
		return nil
	})
	return rep, err
}
