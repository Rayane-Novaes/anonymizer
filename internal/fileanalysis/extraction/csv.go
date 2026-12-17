package extraction

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
)

// csvExtractor flattens CSV records into space-separated lines.
type csvExtractor struct{}

func (csvExtractor) Extract(data []byte) (string, error) {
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
