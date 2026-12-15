package fileanalysis

import "errors"

// Sentinel errors returned by the file extractors.
var (
	// ErrUnsupportedFormat is returned when the MIME type is not in the allowlist.
	ErrUnsupportedFormat = errors.New("unsupported file format")
	// ErrHashMismatch is returned when the declared sha256 does not match the content.
	ErrHashMismatch = errors.New("file hash does not match declared sha256")

	// ErrZipTooManyEntries is returned when a zip has more entries than allowed.
	ErrZipTooManyEntries = errors.New("zip has too many entries")
	// ErrZipExpandedTooLarge is returned when the zip expands beyond the size limit.
	ErrZipExpandedTooLarge = errors.New("zip expanded content exceeds the size limit")
	// ErrZipTooDeep is returned when zip nesting exceeds the maximum depth.
	ErrZipTooDeep = errors.New("zip nesting exceeds the maximum depth")
)
