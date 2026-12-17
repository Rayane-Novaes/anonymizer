package fileanalysis

import (
	"strings"

	"github.com/Prosus-Cyber-Xchange/anonymizer/internal/fileanalysis/extraction"
)

// DefaultMaxFileBytes is the fallback maximum content size accepted for analysis
// when the server does not configure a limit — 50 MiB.
const DefaultMaxFileBytes = extraction.DefaultMaxBytes

// maxRequestOverhead accounts for base64 inflation (4/3) plus a JSON margin, so
// a payload of maxFileBytes decoded bytes still fits in the request body budget.
const maxRequestOverhead int64 = 1 << 20 // 1 MiB for JSON structure and entities

// maxFileBytes is the current maximum content size accepted for analysis. It is
// set once at startup via SetMaxFileBytes and defaults to DefaultMaxFileBytes.
var maxFileBytes int64 = DefaultMaxFileBytes

// SetMaxFileBytes overrides the content limit. Only startup code should call it.
func SetMaxFileBytes(n int64) {
	if n > 0 {
		maxFileBytes = n
		extraction.Default.SetMaxBytes(n)
	}
}

// maxRequestBodyBytes returns the HTTP body budget that accommodates a
// base64-encoded payload up to maxFileBytes plus JSON overhead.
func maxRequestBodyBytes() int64 {
	return maxFileBytes*4/3 + maxRequestOverhead
}

// allowedMIMETypes is the explicit allowlist of accepted MIME types.
var allowedMIMETypes = map[string]struct{}{
	"text/plain":                   {},
	"text/csv":                     {},
	"application/pdf":              {},
	extraction.MimeDocx:            {},
	extraction.MimePptx:            {},
	extraction.MimeZip:             {},
	"application/x-zip-compressed": {},
}

// NormalizeMIME strips parameters such as "; charset=utf-8".
func NormalizeMIME(mimeType string) string {
	base, _, _ := strings.Cut(mimeType, ";")
	return strings.TrimSpace(base)
}

// IsSupportedMIME reports whether mimeType is in the allowlist.
func IsSupportedMIME(mimeType string) bool {
	_, ok := allowedMIMETypes[NormalizeMIME(mimeType)]
	return ok
}

// MaxRequestBodyBytes returns the HTTP body budget that accommodates a
// base64-encoded payload up to the configured content limit plus JSON overhead.
func MaxRequestBodyBytes() int64 {
	return maxRequestBodyBytes()
}

// MaxFileBytes returns the current maximum content size accepted for analysis.
func MaxFileBytes() int64 {
	return maxFileBytes
}
