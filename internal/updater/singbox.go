package updater

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type gitHubRelease struct {
	TagName string `json:"tag_name"`
}

const DefaultReleasesURL = "https://api.github.com/repos/shtorm-7/sing-box-extended/releases?per_page=15"

func GetAvailableVersions(ctx context.Context, client *http.Client) ([]string, error) {
	return GetAvailableVersionsFromURL(ctx, client, DefaultReleasesURL)
}

func GetAvailableVersionsFromURL(ctx context.Context, client *http.Client, releasesURL string) ([]string, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releasesURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "uncut-core-updater")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github api returned status %d", resp.StatusCode)
	}

	var releases []gitHubRelease
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, err
	}

	versions := make([]string, 0, len(releases))
	for _, r := range releases {
		v := strings.TrimPrefix(r.TagName, "v")
		if v != "" {
			versions = append(versions, v)
		}
	}
	return versions, nil
}

// SingBoxBin resolves the artifact: a Maintenance-installed copy on the install volume survives redeploys; the image pin is the fallback.
func SingBoxBin(installDir string) string {
	volume := filepath.Join(installDir, "bin", "sing-box")
	if fi, err := os.Stat(volume); err == nil && !fi.IsDir() {
		return volume
	}
	return "sing-box"
}

// ResetToImage removes the volume-installed sing-box override so SingBoxBin falls back to the image binary.
// It reports true when an existing volume binary was removed.
func ResetToImage(installDir string) (bool, error) {
	volume := filepath.Join(installDir, "bin", "sing-box")
	if _, err := os.Lstat(volume); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	_ = os.Remove(volume + ".bak")
	if err := os.Link(volume, volume+".bak"); err != nil {
		return false, err
	}
	if err := os.Remove(volume); err != nil {
		_ = os.Remove(volume + ".bak")
		return false, err
	}
	return true, nil
}

// FinishSwitch keeps the previous executable until the daemon confirms activation.
func FinishSwitch(installDir string, commit bool) error {
	target := filepath.Join(installDir, "bin", "sing-box")
	bak := target + ".bak"
	if _, err := os.Stat(target + ".new"); err == nil {
		if !commit {
			if err = os.Remove(target); err != nil {
				return err
			}
		}
		return os.Remove(target + ".new")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if commit {
		return os.Remove(bak)
	}
	return os.Rename(bak, target)
}

// CurrentVersion reports the installed sing-box artifact version ("1.13.18-…") by asking the resolved binary itself; empty when absent or unreadable.
func CurrentVersion(installDir string) string {
	return versionOf(SingBoxBin(installDir))
}

// ImageVersion reports the sing-box shipped with the container image (the PATH pin); empty when it cannot run.
func ImageVersion() string {
	return versionOf("sing-box")
}

func versionOf(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	return strings.TrimSpace(strings.TrimPrefix(line, "sing-box version"))
}

const maxBinary = 256 << 20

var releaseVersion = regexp.MustCompile(`^[0-9]+[.][0-9]+[.][0-9]+([-+][A-Za-z0-9]+([.-][A-Za-z0-9]+)*)?$`)

func releaseDigest(ctx context.Context, client *http.Client, tag, asset string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/shtorm-7/sing-box-extended/releases/tags/"+tag, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("release metadata: %s", resp.Status)
	}
	var release struct {
		Assets []struct{ Name, Digest string }
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&release); err != nil {
		return "", err
	}
	for _, a := range release.Assets {
		if a.Name == asset && strings.HasPrefix(a.Digest, "sha256:") {
			return a.Digest, nil
		}
	}
	return "", errors.New("release has no SHA-256 digest for this asset")
}

func extractBinary(archive io.Reader, dst io.Writer) error {
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(io.LimitReader(gz, 2*maxBinary))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return errors.New("sing-box not found in archive")
		}
		if err != nil {
			return err
		}
		if path.Base(h.Name) != "sing-box" {
			continue
		}
		if !filepath.IsLocal(h.Name) || strings.Contains(h.Name, "..") || h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > maxBinary {
			return errors.New("invalid sing-box archive member")
		}
		n, err := io.Copy(dst, io.LimitReader(tr, maxBinary+1))
		if err != nil {
			return err
		}
		if n != h.Size || n > maxBinary {
			return errors.New("invalid sing-box binary length")
		}
		return nil
	}
}

func verifyVersion(output, version string) error {
	line, _, _ := strings.Cut(output, "\n")
	if strings.TrimSpace(line) != "sing-box version "+version {
		return errors.New("downloaded sing-box version does not match release")
	}
	return nil
}

func InstallSingboxVersion(ctx context.Context, version, targetPath string) error {
	version = strings.TrimPrefix(version, "v")
	if !releaseVersion.MatchString(version) || len(version) > 128 {
		return errors.New("invalid sing-box version")
	}
	tag := "v" + version
	asset := "sing-box-" + version + "-linux-" + runtime.GOARCH + ".tar.gz"
	client := &http.Client{Timeout: 60 * time.Second}
	digest, err := releaseDigest(ctx, client, tag, asset)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/shtorm-7/sing-box-extended/releases/download/"+tag+"/"+asset, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: %s", resp.Status)
	}
	dir := filepath.Dir(targetPath)
	if err = os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".sing-box-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	hash := sha256.New()
	body := io.TeeReader(io.LimitReader(resp.Body, maxBinary+1), hash)
	err = extractBinary(body, f)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if _, err = io.Copy(io.Discard, body); err != nil {
		return err
	}
	if fmt.Sprintf("sha256:%x", hash.Sum(nil)) != digest {
		return errors.New("sing-box archive digest mismatch")
	}
	if err = os.Chmod(tmp, 0755); err != nil {
		return err
	}
	verifyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(verifyCtx, tmp, "version").Output()
	if err != nil {
		return err
	}
	if err = verifyVersion(string(out), version); err != nil {
		return err
	}
	backup := targetPath + ".bak"
	_ = os.Remove(backup)
	_ = os.Remove(targetPath + ".new")
	if err = os.Link(targetPath, backup); errors.Is(err, os.ErrNotExist) {
		backup = targetPath + ".new"
		if err = os.Link(tmp, backup); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err = os.Rename(tmp, targetPath); err != nil {
		_ = os.Remove(backup)
		return err
	}
	slog.Info("Installed sing-box", "version", version)
	return nil
}
