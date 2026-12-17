package extraction

import "strings"

// pptxExtractor reads text from every slide XML inside a PPTX archive.
type pptxExtractor struct{}

func (pptxExtractor) Extract(data []byte) (string, error) {
	return xmlTextFromZipEntry(data, func(name string) bool {
		return strings.HasPrefix(name, "ppt/slides/slide") &&
			strings.HasSuffix(name, ".xml")
	})
}
