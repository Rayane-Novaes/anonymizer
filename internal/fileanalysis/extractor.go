package fileanalysis

import (
	"io"

	"github.com/Prosus-Cyber-Xchange/anonymizer/internal/fileanalysis/extraction"
)

// Extract converts supported document formats into plain text using the
// default MIME extractor registry.
// Only formats in the explicit allowlist are accepted.
func Extract(r io.Reader, mimeType string) (string, error) {
	return extraction.Default.Extract(r, mimeType)
}
