package extraction

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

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
