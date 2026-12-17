package fileanalysis

import "strings"

// DefaultMaxFileBytes is the fallback maximum content size accepted for analysis
// when the server does not configure a limit — 50 MiB.
const DefaultMaxFileBytes int64 = 50 * 1024 * 1024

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
	}
}

// maxRequestBodyBytes returns the HTTP body budget that accommodates a
// base64-encoded payload up to maxFileBytes plus JSON overhead.
func maxRequestBodyBytes() int64 {
	return maxFileBytes*4/3 + maxRequestOverhead
}

// MIME types for Office Open XML formats.
const (
	mimeDocx = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	mimePptx = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
	mimeZip  = "application/zip"
)

// Zip archive limits, applied when extracting entries for analysis.
const (
	maxZipEntries = 100 // maximum number of entries in a zip
	maxZipDepth   = 3   // maximum zip-inside-zip nesting depth
)

// allowedMIMETypes is the explicit allowlist of accepted MIME types.
var allowedMIMETypes = map[string]struct{}{
	"text/plain":                   {},
	"text/csv":                     {},
	"application/pdf":              {},
	mimeDocx:                       {},
	mimePptx:                       {},
	mimeZip:                        {},
	"application/x-zip-compressed": {},
}

// normalizeMIME strips parameters such as "; charset=utf-8".
func normalizeMIME(mimeType string) string {
	base, _, _ := strings.Cut(mimeType, ";")
	return strings.TrimSpace(base)
}
