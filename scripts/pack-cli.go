//go:build ignore

package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type target struct {
	goos   string
	goarch string
	ext    string
	bin    string
}

var targets = []target{
	{"linux", "amd64", ".tar.gz", "dh"},
	{"linux", "arm64", ".tar.gz", "dh"},
	{"darwin", "amd64", ".tar.gz", "dh"},
	{"darwin", "arm64", ".tar.gz", "dh"},
	{"windows", "amd64", ".zip", "dh.exe"},
	{"windows", "arm64", ".zip", "dh.exe"},
}

type assetMeta struct {
	Filename string `json:"filename"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

type latestManifest struct {
	Version      string               `json:"version"`
	ChecksumsURL string               `json:"checksumsUrl"`
	Assets       map[string]assetMeta `json:"assets"`
}

func main() {
	outDir := flag.String("out", "dist", "Output directory for packaged CLI releases")
	version := flag.String("version", "0.3.5", "CLI release version")
	origin := flag.String("origin", "https://decrypthub.cn/cli/releases", "Base URL for release assets and checksums.txt")
	flag.Parse()

	baseURL := strings.TrimRight(*origin, "/")

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("mkdir %s: %v", *outDir, err)
	}
	tmpDir, err := os.MkdirTemp("", "dh-pack-*")
	if err != nil {
		fatalf("mktemp: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	manifest := latestManifest{
		Version:      *version,
		ChecksumsURL: baseURL + "/checksums.txt",
		Assets:       make(map[string]assetMeta, len(targets)),
	}
	var checksumLines []string

	for _, tg := range targets {
		binPath := filepath.Join(tmpDir, fmt.Sprintf("%s_%s_%s", tg.goos, tg.goarch, tg.bin))
		cmd := exec.Command("go", "build",
			"-trimpath",
			"-ldflags=-s -w -X github.com/decrypthub/dh/internal/dhcli.Version="+*version,
			"-o", binPath,
			"./cmd/dh",
		)
		cmd.Env = append(os.Environ(),
			"CGO_ENABLED=0",
			"GOOS="+tg.goos,
			"GOARCH="+tg.goarch,
		)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fatalf("build %s/%s: %v", tg.goos, tg.goarch, err)
		}

		filename := fmt.Sprintf("dh_%s_%s_%s%s", *version, tg.goos, tg.goarch, tg.ext)
		archivePath := filepath.Join(*outDir, filename)
		if tg.ext == ".zip" {
			if err := writeZip(archivePath, binPath, tg.bin); err != nil {
				fatalf("zip %s: %v", filename, err)
			}
		} else {
			if err := writeTarGz(archivePath, binPath, tg.bin); err != nil {
				fatalf("tar.gz %s: %v", filename, err)
			}
		}

		sum, size, err := fileDigest(archivePath)
		if err != nil {
			fatalf("digest %s: %v", filename, err)
		}
		checksumLines = append(checksumLines, fmt.Sprintf("%s  %s", sum, filename))
		manifest.Assets[tg.goos+"/"+tg.goarch] = assetMeta{
			Filename: filename,
			URL:      baseURL + "/" + filename,
			SHA256:   sum,
			Size:     size,
		}
		fmt.Printf("packaged %s (%d bytes, sha256=%s)\n", filename, size, sum[:12])
	}

	if err := os.WriteFile(filepath.Join(*outDir, "checksums.txt"), []byte(strings.Join(checksumLines, "\n")+"\n"), 0o644); err != nil {
		fatalf("write checksums.txt: %v", err)
	}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fatalf("marshal latest.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "latest.json"), append(rawManifest, '\n'), 0o644); err != nil {
		fatalf("write latest.json: %v", err)
	}
}

func writeTarGz(dst, src, entryName string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{
		Name: entryName,
		Mode: 0o755,
		Size: int64(len(data)),
	}); err != nil {
		return err
	}
	if _, err := tw.Write(data); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gw.Close()
}

func writeZip(dst, src, entryName string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	hdr := &zip.FileHeader{
		Name:   entryName,
		Method: zip.Deflate,
	}
	hdr.SetMode(0o755)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	return zw.Close()
}

func fileDigest(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
