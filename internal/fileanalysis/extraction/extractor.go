package extraction

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// MIME types for Office Open XML formats and archives.
const (
	MimeDocx = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	MimePptx = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
	MimeZip  = "application/zip"
)

// DefaultMaxBytes is the fallback maximum content size accepted for analysis
// when no explicit limit is configured — 50 MiB.
const DefaultMaxBytes int64 = 50 * 1024 * 1024

// Sentinel errors returned by the file extractors.
var (
	// ErrUnsupportedFormat is returned when no extractor is registered for a MIME type.
	ErrUnsupportedFormat = errors.New("unsupported file format")

	// ErrZipTooManyEntries is returned when a zip has more entries than allowed.
	ErrZipTooManyEntries = errors.New("zip has too many entries")
	// ErrZipExpandedTooLarge is returned when the zip expands beyond the size limit.
	ErrZipExpandedTooLarge = errors.New("zip expanded content exceeds the size limit")
	// ErrZipTooDeep is returned when zip nesting exceeds the maximum depth.
	ErrZipTooDeep = errors.New("zip nesting exceeds the maximum depth")
)

// FileExtractor extracts plain text from a single document format.
type FileExtractor interface {
	Extract(data []byte) (string, error)
}

// MimeExtractor routes extraction to the extractor registered for a MIME type.
type MimeExtractor struct {
	maxBytes   int64
	extractors map[string]FileExtractor
}

// NewMimeExtractor returns an empty registry bounded by maxBytes.
func NewMimeExtractor(maxBytes int64) *MimeExtractor {
	return &MimeExtractor{maxBytes: maxBytes, extractors: make(map[string]FileExtractor)}
}

// Register associates an extractor with a MIME type. Registering a MIME type
// that is already mapped replaces the previous extractor.
func (m *MimeExtractor) Register(mimeType string, e FileExtractor) {
	m.extractors[normalizeMIME(mimeType)] = e
}

// SetMaxBytes overrides the size limit used when reading documents.
func (m *MimeExtractor) SetMaxBytes(n int64) {
	if n > 0 {
		m.maxBytes = n
	}
}

// Extract reads the document, normalizes the MIME type, and routes to the
// registered extractor. It returns ErrUnsupportedFormat when no extractor is
// registered for the MIME type.
func (m *MimeExtractor) Extract(r io.Reader, mimeType string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, m.maxBytes))
	if err != nil {
		return "", fmt.Errorf("reading file: %w", err)
	}

	extractor, ok := m.extractors[normalizeMIME(mimeType)]
	if !ok {
		return "", ErrUnsupportedFormat
	}
	return extractor.Extract(data)
}

// Default is the registry preloaded with the built-in extractors.
var Default = buildDefault()

func buildDefault() *MimeExtractor {
	m := NewMimeExtractor(DefaultMaxBytes)
	z := &zipExtractor{registry: m}
	m.Register("text/plain", textExtractor{})
	m.Register("text/csv", csvExtractor{})
	m.Register("application/pdf", pdfExtractor{})
	m.Register(MimeDocx, docxExtractor{})
	m.Register(MimePptx, pptxExtractor{})
	m.Register(MimeZip, z)
	m.Register("application/x-zip-compressed", z)
	return m
}

func normalizeMIME(mimeType string) string {
	base, _, _ := strings.Cut(mimeType, ";")
	return strings.TrimSpace(base)
}
