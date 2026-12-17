package extraction

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"path"
	"strings"
)

// Zip archive limits, applied when extracting entries for analysis.
const (
	maxZipEntries = 100 // maximum number of entries in a zip
	maxZipDepth   = 3   // maximum zip-inside-zip nesting depth
)

// zipExtractor extracts text from supported entries inside a ZIP archive.
type zipExtractor struct {
	registry *MimeExtractor
}

// Extract opens a zip archive and concatenates the text extracted from each
// supported entry. Unsupported entries (images, binaries) are ignored. Macros
// and embedded objects are never executed.
func (z *zipExtractor) Extract(data []byte) (string, error) {
	return z.extractZipDepth(data, 0)
}

func (z *zipExtractor) extractZipDepth(data []byte, depth int) (string, error) {
	if depth >= maxZipDepth {
		return "", ErrZipTooDeep
	}

	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("opening zip: %w", err)
	}

	if len(zr.File) > maxZipEntries {
		return "", ErrZipTooManyEntries
	}

	var sb strings.Builder
	var totalExpanded int64

	for _, f := range zr.File {
		if isUnsafeZipPath(f.Name) {
			continue
		}
		if f.FileInfo().IsDir() {
			continue
		}

		totalExpanded += int64(f.UncompressedSize64)
		if totalExpanded > z.registry.maxBytes {
			return "", ErrZipExpandedTooLarge
		}

		mime := mimeFromFilename(f.Name)
		if mime == "" {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			return "", fmt.Errorf("opening %s: %w", f.Name, err)
		}

		var text string
		if normalizeMIME(mime) == MimeZip {
			inner, readErr := io.ReadAll(io.LimitReader(rc, z.registry.maxBytes))
			rc.Close()
			if readErr != nil {
				return "", fmt.Errorf("reading %s: %w", f.Name, readErr)
			}
			text, err = z.extractZipDepth(inner, depth+1)
		} else {
			text, err = z.registry.Extract(rc, mime)
			rc.Close()
		}
		if err != nil {
			return "", fmt.Errorf("extracting %s: %w", f.Name, err)
		}

		if sb.Len() > 0 {
			sb.WriteRune('\n')
		}
		sb.WriteString(text)
	}

	return sb.String(), nil
}

// mimeFromFilename maps a file extension to the MIME type handled by Extract.
// It returns "" for extensions that are not in the allowlist.
func mimeFromFilename(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".pdf":
		return "application/pdf"
	case ".docx":
		return MimeDocx
	case ".pptx":
		return MimePptx
	case ".csv":
		return "text/csv"
	case ".txt", ".text", ".log", ".md":
		return "text/plain"
	case ".zip":
		return MimeZip
	default:
		return ""
	}
}

// isUnsafeZipPath reports whether an entry path escapes the extraction root via
// absolute paths or ".." traversal.
func isUnsafeZipPath(name string) bool {
	if path.IsAbs(name) {
		return true
	}
	clean := path.Clean(name)
	return clean == ".." || strings.HasPrefix(clean, "../")
}
