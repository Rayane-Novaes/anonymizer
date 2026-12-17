package extraction

// textExtractor handles raw text documents.
type textExtractor struct{}

func (textExtractor) Extract(data []byte) (string, error) {
	return string(data), nil
}
