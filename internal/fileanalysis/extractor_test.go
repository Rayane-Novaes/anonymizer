package fileanalysis_test

import (
	"archive/zip"
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/Prosus-Cyber-Xchange/anonymizer/internal/fileanalysis"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtract_PlainText(t *testing.T) {
	t.Parallel()

	text, err := fileanalysis.Extract(strings.NewReader("hello world"), "text/plain")
	require.NoError(t, err)
	assert.Equal(t, "hello world", text)
}

func TestExtract_TextWithCharsetParam(t *testing.T) {
	t.Parallel()

	text, err := fileanalysis.Extract(strings.NewReader("hello"), "text/plain; charset=utf-8")
	require.NoError(t, err)
	assert.Equal(t, "hello", text)
}

func TestExtract_CSV(t *testing.T) {
	t.Parallel()

	text, err := fileanalysis.Extract(strings.NewReader("name,email\nAlice,alice@example.com"), "text/csv")
	require.NoError(t, err)
	assert.Contains(t, text, "alice@example.com")
}

func TestExtract_PDF(t *testing.T) {
	t.Parallel()

	f, err := os.Open("testdata/sample.pdf")
	require.NoError(t, err)
	defer f.Close()

	text, err := fileanalysis.Extract(f, "application/pdf")
	require.NoError(t, err)
	assert.Contains(t, text, "123.456.789-09")
	assert.Contains(t, text, "user@example.com")
}

func TestExtract_PDFInvalidBytes(t *testing.T) {
	t.Parallel()

	_, err := fileanalysis.Extract(strings.NewReader("not a pdf"), "application/pdf")
	assert.Error(t, err)
}

func TestExtract_DOCX(t *testing.T) {
	t.Parallel()

	f, err := os.Open("testdata/sample.docx")
	require.NoError(t, err)
	defer f.Close()

	text, err := fileanalysis.Extract(f, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	require.NoError(t, err)
	assert.Contains(t, text, "123.456.789-09")
	assert.Contains(t, text, "user@example.com")
}

func TestExtract_PPTX(t *testing.T) {
	t.Parallel()

	f, err := os.Open("testdata/sample.pptx")
	require.NoError(t, err)
	defer f.Close()

	text, err := fileanalysis.Extract(f, "application/vnd.openxmlformats-officedocument.presentationml.presentation")
	require.NoError(t, err)
	assert.Contains(t, text, "123.456.789-09")
	assert.Contains(t, text, "user@example.com")
}

func TestExtract_UnsupportedFormat(t *testing.T) {
	t.Parallel()

	_, err := fileanalysis.Extract(strings.NewReader("<html>"), "text/html")
	assert.ErrorIs(t, err, fileanalysis.ErrUnsupportedFormat)
}

func TestExtract_ZIP(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	tw, _ := w.Create("notes.txt")
	tw.Write([]byte("CPF 123.456.789-09"))
	cw, _ := w.Create("data.csv")
	cw.Write([]byte("nome,email\nAlice,alice@example.com"))
	require.NoError(t, w.Close())

	text, err := fileanalysis.Extract(bytes.NewReader(buf.Bytes()), "application/zip")
	require.NoError(t, err)
	assert.Contains(t, text, "123.456.789-09")
	assert.Contains(t, text, "alice@example.com")
}

func TestExtract_ZIP_IgnoresUnsupportedEntries(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	iw, _ := w.Create("image.png")
	iw.Write([]byte{0x89, 0x50, 0x4e, 0x47})
	require.NoError(t, w.Close())

	text, err := fileanalysis.Extract(bytes.NewReader(buf.Bytes()), "application/zip")
	require.NoError(t, err)
	assert.Empty(t, text)
}

func TestExtract_ZIP_PathTraversalIgnored(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	ew, _ := w.Create("../evil.txt")
	ew.Write([]byte("CPF 111.111.111-11"))
	gw, _ := w.Create("good.txt")
	gw.Write([]byte("CPF 123.456.789-09"))
	require.NoError(t, w.Close())

	text, err := fileanalysis.Extract(bytes.NewReader(buf.Bytes()), "application/zip")
	require.NoError(t, err)
	assert.Contains(t, text, "123.456.789-09")
	assert.NotContains(t, text, "111.111.111-11")
}

func TestExtract_ZIP_Nested(t *testing.T) {
	t.Parallel()

	var inner bytes.Buffer
	iw := zip.NewWriter(&inner)
	tw, _ := iw.Create("doc.txt")
	tw.Write([]byte("CPF 123.456.789-09"))
	require.NoError(t, iw.Close())

	var outer bytes.Buffer
	ow := zip.NewWriter(&outer)
	nw, _ := ow.Create("inner.zip")
	nw.Write(inner.Bytes())
	require.NoError(t, ow.Close())

	text, err := fileanalysis.Extract(bytes.NewReader(outer.Bytes()), "application/zip")
	require.NoError(t, err)
	assert.Contains(t, text, "123.456.789-09")
}
