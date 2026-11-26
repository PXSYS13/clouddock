package yadisk

type diskInfo struct {
	TotalSpace  int64 `json:"total_space"`
	UsedSpace   int64 `json:"used_space"`
	TrashSize   int64 `json:"trash_size"`
	MaxFileSize int64 `json:"max_file_size"`
}

type resource struct {
	Name       string        `json:"name"`
	Path       string        `json:"path"`
	Type       string        `json:"type"`
	Size       int64         `json:"size"`
	Created    string        `json:"created"`
	Modified   string        `json:"modified"`
	MD5        string        `json:"md5"`
	SHA256     string        `json:"sha256"`
	MimeType   string        `json:"mime_type"`
	ResourceID string        `json:"resource_id"`
	Embedded   *resourceList `json:"_embedded"`
}

type resourceList struct {
	Items  []resource `json:"items"`
	Limit  int        `json:"limit"`
	Offset int        `json:"offset"`
	Path   string     `json:"path"`
	Total  int        `json:"total"`
}

type linkResponse struct {
	Href      string `json:"href"`
	Method    string `json:"method"`
	Templated bool   `json:"templated"`
}

type operationStatus struct {
	Status string `json:"status"`
}

type apiError struct {
	Message     string `json:"message"`
	Description string `json:"description"`
	ErrorCode   string `json:"error"`
}
