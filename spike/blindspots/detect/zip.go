package detect

import (
	"archive/zip"
	"bytes"
	"io"
)

// zipEntries reads a nested jar fully. The corpus is built by us, so no
// limits are applied here; the production code goes through internal/archive.
func zipEntries(b []byte) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		out[f.Name] = data
	}
	return out, nil
}

// ReadZip loads a corpus artifact.
func ReadZip(b []byte) (Files, error) {
	m, err := zipEntries(b)
	return Files(m), err
}
