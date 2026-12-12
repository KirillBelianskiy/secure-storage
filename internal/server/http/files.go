package httpapi

import (
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"

	"github.com/KirillBelianskiy/secure-storage/internal/files/domain"
	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
	"github.com/KirillBelianskiy/secure-storage/internal/server/middleware"
)

func (a *api) upload(w http.ResponseWriter, r *http.Request) {
	format, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if format != "multipart/form-data" {
		writeProblem(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "expected multipart/form-data")
		return
	}
	limit := a.maxUpload + UploadOverhead
	if r.ContentLength > limit {
		a.writeError(w, r, &http.MaxBytesError{Limit: limit})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	reader, err := r.MultipartReader()
	if err != nil {
		a.writeError(w, r, errMalformedUpload)
		return
	}
	path, part, err := uploadParts(reader, r.Body)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	file, err := a.files.UploadFile(r.Context(), middleware.UserID(r.Context()), path, part)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/files/"+file.ID)
	writeJSON(w, http.StatusCreated, fileResponse(file))
}

// Read the short path before streaming file content. The file reader checks
// the closing boundary before reporting EOF so malformed uploads never publish.
func uploadParts(reader *multipart.Reader, body io.Reader) (string, io.Reader, error) {
	pathPart, err := reader.NextRawPart()
	if err != nil {
		return "", nil, uploadReadError(err)
	}
	if pathPart.FormName() != protocol.UploadPathField || pathPart.FileName() != "" {
		return "", nil, errMalformedUpload
	}
	path, err := io.ReadAll(io.LimitReader(pathPart, 1025))
	if err != nil {
		return "", nil, uploadReadError(err)
	}
	if err := domain.ValidatePath(string(path)); err != nil {
		return "", nil, err
	}
	filePart, err := reader.NextRawPart()
	if err != nil {
		return "", nil, uploadReadError(err)
	}
	if filePart.FormName() != protocol.UploadFileField || filePart.FileName() == "" {
		return "", nil, errMalformedUpload
	}
	return string(path), &uploadReader{filePart, reader, body}, nil
}

type uploadReader struct {
	part      *multipart.Part
	multipart *multipart.Reader
	body      io.Reader
}

func (r *uploadReader) Read(buffer []byte) (int, error) {
	n, err := r.part.Read(buffer)
	if errors.Is(err, io.EOF) {
		// NextRawPart wraps io.EOF if the closing boundary is missing.
		if _, nextErr := r.multipart.NextRawPart(); nextErr != io.EOF {
			return n, uploadReadError(nextErr)
		}
		if _, drainErr := io.Copy(io.Discard, r.body); drainErr != nil {
			return n, uploadReadError(drainErr)
		}
		return n, io.EOF
	}
	if err != nil {
		return n, uploadReadError(err)
	}
	return n, nil
}

func uploadReadError(err error) error {
	var sizeError *http.MaxBytesError
	if errors.As(err, &sizeError) {
		return err
	}
	return errMalformedUpload
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	files, err := a.files.ListFiles(r.Context(), middleware.UserID(r.Context()))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	result := make([]protocol.FileResponse, 0, len(files))
	for _, file := range files {
		result = append(result, fileResponse(file))
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *api) download(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !domain.IsFileUUID(id) {
		a.writeError(w, r, domain.ErrNotFound)
		return
	}
	file, content, err := a.files.DownloadFile(r.Context(), middleware.UserID(r.Context()), id)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	defer content.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(file.Size, 10))
	w.Header().Set("Content-Disposition", `attachment; filename="container.ssfc"`)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.Copy(w, content); err != nil {
		a.log.WarnContext(r.Context(), "download interrupted", "file_id", file.ID, "error", err)
	}
}

func (a *api) delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !domain.IsFileUUID(id) {
		a.writeError(w, r, domain.ErrNotFound)
		return
	}
	if err := a.files.DeleteFile(r.Context(), middleware.UserID(r.Context()), id); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func fileResponse(file domain.StoredFile) protocol.FileResponse {
	return protocol.FileResponse{ID: file.ID, Path: file.Path, Size: file.Size, CreatedAt: file.CreatedAt}
}
