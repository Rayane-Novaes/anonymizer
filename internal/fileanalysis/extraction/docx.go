package extraction

// docxExtractor reads text from word/document.xml inside a DOCX archive.
type docxExtractor struct{}

// Extract reads text from a DOCX archive.
// Macros and embedded objects are ignored — only text runs are extracted.
func (docxExtractor) Extract(data []byte) (string, error) {
	return xmlTextFromZipEntry(data, func(name string) bool {
		return name == "word/document.xml"
	})
}
