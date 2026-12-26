package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

func makeTarGz(t *testing.T, name string, typeflag byte, body []byte) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name:     name,
		Typeflag: typeflag,
		Mode:     0o755,
		Size:     int64(len(body)),
	}
	if typeflag == tar.TypeSymlink {
		hdr.Linkname = "/etc/passwd"
		hdr.Size = 0
		body = nil
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestExtractBinary(t *testing.T) {
	t.Run("valid regular binary", func(t *testing.T) {
		src := makeTarGz(t, "sing-box-1.0.0/sing-box", tar.TypeReg, []byte("binary"))
		var dst bytes.Buffer
		if err := extractBinary(src, &dst); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dst.String() != "binary" {
			t.Fatalf("got %q, want %q", dst.String(), "binary")
		}
	})

	t.Run("rejects path traversal", func(t *testing.T) {
		src := makeTarGz(t, "../sing-box", tar.TypeReg, []byte("evil"))
		var dst bytes.Buffer
		if err := extractBinary(src, &dst); err == nil {
			t.Fatal("expected error for traversal path")
		}
	})

	t.Run("rejects symlink member", func(t *testing.T) {
		src := makeTarGz(t, "dir/sing-box", tar.TypeSymlink, nil)
		var dst bytes.Buffer
		if err := extractBinary(src, &dst); err == nil {
			t.Fatal("expected error for symlink member")
		}
	})

	t.Run("rejects missing binary", func(t *testing.T) {
		src := makeTarGz(t, "dir/README.md", tar.TypeReg, []byte("hi"))
		var dst bytes.Buffer
		if err := extractBinary(src, &dst); err == nil {
			t.Fatal("expected error when sing-box is absent")
		}
	})
}

func TestVerifyVersion(t *testing.T) {
	if err := verifyVersion("sing-box version 1.14.10-extended-2.7.6\nEnvironment: go1.25", "1.14.10-extended-2.7.6"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := verifyVersion("sing-box version 1.13.0\n", "1.14.10"); err == nil {
		t.Fatal("expected version mismatch error")
	}
}
