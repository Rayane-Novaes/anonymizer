package fileanalysis

import (
	"errors"

	"github.com/Prosus-Cyber-Xchange/anonymizer/internal/fileanalysis/extraction"
)

// Sentinel errors returned by the file analysis pipeline.
var (
	// ErrUnsupportedFormat is returned when the MIME type is not in the allowlist.
	ErrUnsupportedFormat = extraction.ErrUnsupportedFormat
	// ErrHashMismatch is returned when the declared sha256 does not match the content.
	ErrHashMismatch = errors.New("file hash does not match declared sha256")

	// ErrZipTooManyEntries is returned when a zip has more entries than allowed.
	ErrZipTooManyEntries = extraction.ErrZipTooManyEntries
	// ErrZipExpandedTooLarge is returned when the zip expands beyond the size limit.
	ErrZipExpandedTooLarge = extraction.ErrZipExpandedTooLarge
	// ErrZipTooDeep is returned when zip nesting exceeds the maximum depth.
	ErrZipTooDeep = extraction.ErrZipTooDeep
)
