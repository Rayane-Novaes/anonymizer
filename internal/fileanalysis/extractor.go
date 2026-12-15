package fileanalysis

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/ledongthuc/pdf"
)

// Extract converts supported document formats into plain text.
// Only formats in the explicit allowlist are accepted.
func Extract(r io.Reader, mimeType string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFileBytes))
	if err != nil {
		return "", fmt.Errorf("reading file: %w", err)
	}

	switch normalizeMIME(mimeType) {
	case "text/plain":
		return string(data), nil
	case "text/csv":
		return extractCSV(data)
	case "application/pdf":
		return extractPDF(data)
	case mimeDocx:
		return extractDocx(data)
	case mimePptx:
		return extractPptx(data)
	case mimeZip, "application/x-zip-compressed":
		return extractZip(data)
	default:
		return "", ErrUnsupportedFormat
	}
}

func extractCSV(data []byte) (string, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		return "", fmt.Errorf("parsing CSV: %w", err)
	}
	var sb strings.Builder
	for _, row := range records {
		sb.WriteString(strings.Join(row, " "))
		sb.WriteRune('\n')
	}
	return sb.String(), nil
}

// extractDocx reads text from word/document.xml inside a DOCX archive.
// Macros and embedded objects are ignored — only text runs are extracted.
func extractDocx(data []byte) (string, error) {
	return xmlTextFromZipEntry(data, func(name string) bool {
		return name == "word/document.xml"
	})
}

// extractPptx reads text from every slide XML inside a PPTX archive.
func extractPptx(data []byte) (string, error) {
	return xmlTextFromZipEntry(data, func(name string) bool {
		return strings.HasPrefix(name, "ppt/slides/slide") &&
			strings.HasSuffix(name, ".xml")
	})
}

// xmlTextFromZipEntry opens the ZIP archive in data, selects entries matched
// by keep, and returns the concatenated text content of their XML <a:t> and
// <w:t> nodes. Macros, images, and binary streams are never touched.
func xmlTextFromZipEntry(data []byte, keep func(name string) bool) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("opening archive: %w", err)
	}

	var sb strings.Builder
	for _, f := range zr.File {
		if !keep(f.Name) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", fmt.Errorf("opening %s: %w", f.Name, err)
		}
		if err := extractXMLText(rc, &sb); err != nil {
			rc.Close()
			return "", fmt.Errorf("reading %s: %w", f.Name, err)
		}
		rc.Close()
	}
	return sb.String(), nil
}

// extractXMLText streams an XML document and appends the character data of
// every <w:t> and <a:t> element to sb, separated by spaces.
func extractXMLText(r io.Reader, sb *strings.Builder) error {
	dec := xml.NewDecoder(r)
	var inText bool
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			inText = t.Name.Local == "t" // matches w:t and a:t
		case xml.CharData:
			if inText && len(bytes.TrimSpace(t)) > 0 {
				if sb.Len() > 0 {
					sb.WriteByte(' ')
				}
				sb.Write(t)
			}
		case xml.EndElement:
			if inText && t.Name.Local == "t" {
				inText = false
			}
		}
	}
	return nil
}

// extractZip opens a zip archive and concatenates the text extracted from each
// supported entry. Unsupported entries (images, binaries) are ignored. Macros
// and embedded objects are never executed.
func extractZip(data []byte) (string, error) {
	return extractZipDepth(data, 0)
}

func extractZipDepth(data []byte, depth int) (string, error) {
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
		if totalExpanded > maxFileBytes {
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
		if normalizeMIME(mime) == mimeZip {
			inner, readErr := io.ReadAll(io.LimitReader(rc, maxFileBytes))
			rc.Close()
			if readErr != nil {
				return "", fmt.Errorf("reading %s: %w", f.Name, readErr)
			}
			text, err = extractZipDepth(inner, depth+1)
		} else {
			text, err = Extract(rc, mime)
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
		return mimeDocx
	case ".pptx":
		return mimePptx
	case ".csv":
		return "text/csv"
	case ".txt", ".text", ".log", ".md":
		return "text/plain"
	case ".zip":
		return mimeZip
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

// extractPDF reads all text content from a textual PDF.
// Scanned PDFs (image-only) will return an empty string without error.
func extractPDF(data []byte) (string, error) {
	reader, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("opening PDF: %w", err)
	}

	var sb strings.Builder
	for i := 1; i <= reader.NumPage(); i++ {
		page := reader.Page(i)
		if page.V.IsNull() {
			continue
		}
		text, err := page.GetPlainText(nil)
		if err != nil {
			return "", fmt.Errorf("extracting text from page %d: %w", i, err)
		}
		sb.WriteString(text)
	}
	return sb.String(), nil
}
