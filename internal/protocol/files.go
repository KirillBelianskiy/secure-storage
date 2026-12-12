package protocol

import "time"

const (
	UploadPathField = "path"
	UploadFileField = "file"
)

type FileResponse struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}
