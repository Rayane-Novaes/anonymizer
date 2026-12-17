package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"github.com/Prosus-Cyber-Xchange/anonymizer/internal/fileanalysis"
	"github.com/Prosus-Cyber-Xchange/anonymizer/internal/monitoring"
	"github.com/Prosus-Cyber-Xchange/anonymizer/pkg/config"
	"github.com/Prosus-Cyber-Xchange/anonymizer/pkg/privacy"

	"github.com/Prosus-Cyber-Xchange/leakspok/analyzer"
	"github.com/Prosus-Cyber-Xchange/leakspok/pattern"
)

// Content encodings accepted by the analyze endpoint.
const (
	contentEncodingRaw    = "" // text content sent as-is (UTF-8)
	contentEncodingBase64 = "base64"
)

// AnalyzeRequest is the JSON body for POST /api/v1/analyze.
// Content holds the raw file bytes as a UTF-8 string, or base64 when
// ContentEncoding is "base64" (required for binary formats like PDF).
type AnalyzeRequest struct {
	Content         string                   `json:"content"`
	ContentEncoding string                   `json:"content_encoding,omitempty"`
	MIMEType        string                   `json:"mime_type"`
	SHA256          string                   `json:"sha256,omitempty"`
	Entities        []privacy.EntitySettings `json:"entities"`
}

// AnalyzeResponse is returned by POST /api/v1/analyze.
// It reports the entities detected in the file; it does not return the
// anonymized content.
type AnalyzeResponse struct {
	Status           string   `json:"status"`
	DetectedEntities []string `json:"detected_entities"`
	PIIEntities      []string `json:"pii_entities"`
	ContentSHA256    string   `json:"content_sha256"`
	MIMEType         string   `json:"mime_type"`
}

// AnalyzeHandler implements POST /api/v1/analyze.
type AnalyzeHandler struct {
	privacyService   *privacy.Service
	globalExceptions []privacy.ExceptionSettings
	logger           *slog.Logger
}

// NewAnalyzeHandler creates a file analysis handler that detects PII in documents.
func NewAnalyzeHandler(svc *privacy.Service, globalExceptions []privacy.ExceptionSettings, logger *slog.Logger) AnalyzeHandler {
	return AnalyzeHandler{
		privacyService:   svc,
		globalExceptions: globalExceptions,
		logger:           logger,
	}
}

// Analyze dispatches to the JSON or raw handler based on Content-Type.
// JSON requests carry the document and entities inline; raw requests send the
// file bytes directly and configure rules via the X-Anonymize-* headers.
func (h AnalyzeHandler) Analyze(w http.ResponseWriter, r *http.Request) {
	contentType := r.Header.Get("Content-Type")
	if idx := strings.Index(contentType, ";"); idx != -1 {
		contentType = strings.TrimSpace(contentType[:idx])
	}
	contentType = strings.ToLower(contentType)

	switch contentType {
	case "application/json", "":
		h.analyzeJSON(w, r)
	default:
		h.analyzeRaw(w, r, contentType)
	}
}

// analyzeJSON handles POST /api/v1/analyze with a JSON body carrying the
// document content (raw UTF-8 or base64) and inline entity settings.
func (h AnalyzeHandler) analyzeJSON(w http.ResponseWriter, r *http.Request) {
	span, ctx := monitoring.StartSpan(r.Context(), "file_analysis_request")
	defer span.Finish()

	var req AnalyzeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, fileanalysis.MaxRequestBodyBytes())).Decode(&req); err != nil {
		h.logger.WarnContext(ctx, "Failed to decode request body", slog.String("error", err.Error()))
		respondError(w, http.StatusBadRequest, "INVALID_REQUEST", "request body is not valid JSON")
		return
	}
	defer r.Body.Close()

	if req.MIMEType == "" {
		respondError(w, http.StatusBadRequest, "INVALID_REQUEST", "mime_type is required")
		return
	}

	if len(req.Entities) == 0 {
		respondError(w, http.StatusBadRequest, "INVALID_SETTINGS", "entities field cannot be empty or null")
		return
	}

	if !fileanalysis.IsSupportedMIME(req.MIMEType) {
		respondError(w, http.StatusUnprocessableEntity, "UNSUPPORTED_FORMAT",
			fmt.Sprintf("mime type %q is not supported", req.MIMEType))
		return
	}

	content, err := decodeContent(req.Content, req.ContentEncoding)
	if err != nil {
		respondError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	monitoring.SetTag(span, "file_analysis.content_size", len(content))

	// Compute the hash once: validate it if declared, and include it in the
	// response. The hash is computed over the original (decoded) bytes.
	sum := sha256.Sum256(content)
	contentHash := hex.EncodeToString(sum[:])

	if req.SHA256 != "" && !strings.EqualFold(contentHash, req.SHA256) {
		h.logger.WarnContext(ctx, "Hash mismatch", slog.String("declared", req.SHA256))
		monitoring.SetTag(span, "file_analysis.hash_mismatch", true)
		respondError(w, http.StatusBadRequest, "HASH_MISMATCH", "declared sha256 does not match content")
		return
	}

	settings := privacy.PrivacySettings{Entities: req.Entities}
	if err := config.ValidatePrivacyConfig(settings); err != nil {
		h.logger.WarnContext(ctx, "Invalid privacy settings", slog.String("error", err.Error()))
		monitoring.SetError(span, err)
		respondError(w, http.StatusBadRequest, "INVALID_SETTINGS", err.Error())
		return
	}

	rules, err := privacy.NewRuleBuilder(settings, privacy.WithGlobalExceptions(h.globalExceptions)).Build()
	if err != nil {
		h.logger.ErrorContext(ctx, "Failed to build rules from settings", slog.String("error", err.Error()))
		monitoring.SetError(span, err)
		respondError(w, http.StatusBadRequest, "INVALID_SETTINGS", err.Error())
		return
	}

	h.analyzeContent(w, ctx, span, content, req.MIMEType, rules, contentHash)
}

// analyzeRaw handles POST /api/v1/analyze with a raw body. The Content-Type is
// used as the document MIME type and the X-Anonymize-* headers configure the
// entity rules, mirroring the /anonymize text/plain contract.
func (h AnalyzeHandler) analyzeRaw(w http.ResponseWriter, r *http.Request, mimeType string) {
	span, ctx := monitoring.StartSpan(r.Context(), "file_analysis_request")
	defer span.Finish()

	if mimeType == "" {
		respondError(w, http.StatusBadRequest, "INVALID_REQUEST", "content-type header is required")
		return
	}

	if !fileanalysis.IsSupportedMIME(mimeType) {
		respondError(w, http.StatusUnprocessableEntity, "UNSUPPORTED_FORMAT",
			fmt.Sprintf("mime type %q is not supported", mimeType))
		return
	}

	headerMap := map[string]string{
		HeaderEntities:    r.Header.Get(HeaderEntities),
		HeaderStrategy:    r.Header.Get(HeaderStrategy),
		HeaderPlaceholder: r.Header.Get(HeaderPlaceholder),
		HeaderMaskChar:    r.Header.Get(HeaderMaskChar),
		HeaderMaskLength:  r.Header.Get(HeaderMaskLength),
	}

	if strings.TrimSpace(headerMap[HeaderEntities]) == "" {
		respondError(w, http.StatusBadRequest, "INVALID_HEADERS",
			HeaderEntities+" header is required when analyzing raw content")
		return
	}

	settings, err := parseAnonymizeHeaders(headerMap)
	if err != nil {
		respondError(w, http.StatusBadRequest, "INVALID_HEADERS", err.Error())
		return
	}
	if err := config.ValidatePrivacyConfig(settings); err != nil {
		respondError(w, http.StatusBadRequest, "INVALID_SETTINGS", err.Error())
		return
	}

	rules, err := privacy.NewRuleBuilder(settings, privacy.WithGlobalExceptions(h.globalExceptions)).Build()
	if err != nil {
		respondError(w, http.StatusBadRequest, "INVALID_SETTINGS", err.Error())
		return
	}

	content, err := io.ReadAll(io.LimitReader(r.Body, fileanalysis.MaxFileBytes()))
	if err != nil {
		respondError(w, http.StatusBadRequest, "INVALID_REQUEST", "failed to read request body")
		return
	}
	defer r.Body.Close()
	monitoring.SetTag(span, "file_analysis.content_size", len(content))

	sum := sha256.Sum256(content)
	contentHash := hex.EncodeToString(sum[:])

	h.analyzeContent(w, ctx, span, content, mimeType, rules, contentHash)
}

// analyzeContent runs the shared analysis pipeline over already-decoded bytes
// and reports the detected entities. It never returns anonymized content.
func (h AnalyzeHandler) analyzeContent(w http.ResponseWriter, ctx context.Context, span *monitoring.Span, content []byte, mimeType string, rules []analyzer.Rule, contentHash string) {
	// Extract is called only after the MIME allowlist check, so
	// fileanalysis.ErrUnsupportedFormat cannot occur here.
	text, err := fileanalysis.Extract(bytes.NewReader(content), mimeType)
	if err != nil {
		h.logger.ErrorContext(ctx, "Failed to extract text from file", slog.String("error", err.Error()))
		monitoring.SetError(span, err)
		respondError(w, http.StatusInternalServerError, "EXTRACTION_FAILED", "failed to extract text from file")
		return
	}

	// io.Discard avoids allocating a buffer for output we intentionally do not use.
	output, err := h.privacyService.AnonymizeWithRules(ctx, rules, []byte(text), io.Discard)
	if err != nil {
		h.logger.ErrorContext(ctx, "Failed to analyze content", slog.String("error", err.Error()))
		monitoring.SetError(span, err)
		respondError(w, http.StatusInternalServerError, "ANALYSIS_FAILED", "PII analysis failed")
		return
	}

	detected := toSortedEntityNames(output.Details.DetectedEntities)
	monitoring.SetTag(span, "file_analysis.detected_entities", len(detected))

	respondJSON(w, http.StatusOK, AnalyzeResponse{
		Status:           "ANALYZED",
		DetectedEntities: detected,
		PIIEntities:      detected,
		ContentSHA256:    contentHash,
		MIMEType:         fileanalysis.NormalizeMIME(mimeType),
	})
}

// decodeContent converts the request content into its original bytes.
// The empty encoding (default) treats content as raw UTF-8; "base64" decodes
// it as standard base64 (needed for binary formats like PDF).
func decodeContent(content, encoding string) ([]byte, error) {
	switch encoding {
	case contentEncodingRaw:
		return []byte(content), nil
	case contentEncodingBase64:
		decoded, err := base64.StdEncoding.DecodeString(content)
		if err != nil {
			return nil, fmt.Errorf("content is not valid base64: %w", err)
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("unsupported content_encoding %q", encoding)
	}
}

// toSortedEntityNames converts leakspok entities to uppercased, sorted names.
func toSortedEntityNames(entities []pattern.Entity) []string {
	names := make([]string, len(entities))
	for i, e := range entities {
		names[i] = strings.ToUpper(string(e))
	}
	sort.Strings(names)
	return names
}
