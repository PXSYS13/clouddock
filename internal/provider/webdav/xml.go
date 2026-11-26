package webdav

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxXMLResponseBytes = 32 << 20 // 32 MiB hard cap on PROPFIND responses

const propfindRequestBody = `<?xml version="1.0" encoding="utf-8"?>` +
	`<D:propfind xmlns:D="DAV:">` +
	`<D:prop>` +
	`<D:resourcetype/>` +
	`<D:getcontentlength/>` +
	`<D:getlastmodified/>` +
	`<D:getetag/>` +
	`<D:getcontenttype/>` +
	`<D:displayname/>` +
	`</D:prop>` +
	`</D:propfind>`

const propfindQuotaBody = `<?xml version="1.0" encoding="utf-8"?>` +
	`<D:propfind xmlns:D="DAV:">` +
	`<D:prop>` +
	`<D:quota-used-bytes/>` +
	`<D:quota-available-bytes/>` +
	`</D:prop>` +
	`</D:propfind>`

// davResponse represents one parsed <response> element from a RFC 4918 multistatus body.
type davResponse struct {
	Href              string
	IsDir             bool
	Size              int64
	ModTime           time.Time
	ETag              string
	ContentType       string
	DisplayName       string
	QuotaUsed         int64
	QuotaAvailable    int64
	HasQuotaUsed      bool
	HasQuotaAvailable bool
	HasOKPropstat     bool
}

// parseMultistatus parses an RFC 4918 multistatus XML response using a strict decoder with
// empty entity table and a 32 MiB limit, accepting any XML namespace prefix (D:, d:, default).
func parseMultistatus(r io.Reader) ([]davResponse, error) {
	lr := io.LimitReader(r, maxXMLResponseBytes+1)
	raw, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("read webdav xml: %w", err)
	}
	if int64(len(raw)) > maxXMLResponseBytes {
		return nil, fmt.Errorf("webdav xml response exceeds %d bytes", maxXMLResponseBytes)
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var (
		responses []davResponse
		seenRoot  bool
	)

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode webdav xml: %w", err)
		}

		switch t := tok.(type) {
		case xml.Directive:
			upper := strings.ToUpper(string(t))
			if strings.Contains(upper, "DOCTYPE") || strings.Contains(upper, "ENTITY") {
				return nil, errors.New("webdav xml: DTD/ENTITY directives are forbidden")
			}
		case xml.StartElement:
			local := strings.ToLower(t.Name.Local)
			if !seenRoot {
				if local != "multistatus" {
					return nil, fmt.Errorf("webdav xml: unexpected root element <%s>", t.Name.Local)
				}
				seenRoot = true
				continue
			}
			if local == "response" {
				resp, err := decodeResponseElement(dec)
				if err != nil {
					return nil, err
				}
				responses = append(responses, resp)
			}
		}
	}

	if !seenRoot {
		return nil, errors.New("webdav xml: empty or missing multistatus element")
	}
	return responses, nil
}

func decodeResponseElement(dec *xml.Decoder) (davResponse, error) {
	var out davResponse
	for {
		tok, err := dec.Token()
		if err != nil {
			return out, fmt.Errorf("decode response element: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch strings.ToLower(t.Name.Local) {
			case "href":
				text, err := readElementText(dec)
				if err != nil {
					return out, err
				}
				out.Href = strings.TrimSpace(text)
			case "propstat":
				if err := decodePropstatElement(dec, &out); err != nil {
					return out, err
				}
			default:
				if err := dec.Skip(); err != nil {
					return out, err
				}
			}
		case xml.EndElement:
			if strings.ToLower(t.Name.Local) == "response" {
				return out, nil
			}
		}
	}
}

type propValues struct {
	isDir             bool
	size              int64
	hasSize           bool
	modTime           time.Time
	etag              string
	contentType       string
	displayName       string
	quotaUsed         int64
	hasQuotaUsed      bool
	quotaAvailable    int64
	hasQuotaAvailable bool
}

func decodePropstatElement(dec *xml.Decoder, out *davResponse) error {
	var (
		statusText string
		props      propValues
	)

	for {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode propstat element: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch strings.ToLower(t.Name.Local) {
			case "status":
				text, err := readElementText(dec)
				if err != nil {
					return err
				}
				statusText = strings.TrimSpace(text)
			case "prop":
				if err := decodePropElement(dec, &props); err != nil {
					return err
				}
			default:
				if err := dec.Skip(); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if strings.ToLower(t.Name.Local) == "propstat" {
				if isPropstatOK(statusText) {
					out.HasOKPropstat = true
					if props.isDir {
						out.IsDir = true
					}
					if props.hasSize {
						out.Size = props.size
					}
					if !props.modTime.IsZero() {
						out.ModTime = props.modTime
					}
					if props.etag != "" {
						out.ETag = props.etag
					}
					if props.contentType != "" {
						out.ContentType = props.contentType
					}
					if props.displayName != "" {
						out.DisplayName = props.displayName
					}
					if props.hasQuotaUsed {
						out.QuotaUsed = props.quotaUsed
						out.HasQuotaUsed = true
					}
					if props.hasQuotaAvailable {
						out.QuotaAvailable = props.quotaAvailable
						out.HasQuotaAvailable = true
					}
				}
				return nil
			}
		}
	}
}

func decodePropElement(dec *xml.Decoder, props *propValues) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode prop element: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch strings.ToLower(t.Name.Local) {
			case "resourcetype":
				isCol, err := decodeResourceType(dec)
				if err != nil {
					return err
				}
				if isCol {
					props.isDir = true
				}
			case "getcontentlength":
				text, err := readElementText(dec)
				if err != nil {
					return err
				}
				if v, parseErr := strconv.ParseInt(strings.TrimSpace(text), 10, 64); parseErr == nil && v >= 0 {
					props.size = v
					props.hasSize = true
				}
			case "getlastmodified":
				text, err := readElementText(dec)
				if err != nil {
					return err
				}
				if tm, ok := parseDAVTime(strings.TrimSpace(text)); ok {
					props.modTime = tm
				}
			case "getetag":
				text, err := readElementText(dec)
				if err != nil {
					return err
				}
				props.etag = cleanETag(text)
			case "getcontenttype":
				text, err := readElementText(dec)
				if err != nil {
					return err
				}
				props.contentType = strings.TrimSpace(text)
			case "displayname":
				text, err := readElementText(dec)
				if err != nil {
					return err
				}
				props.displayName = strings.TrimSpace(text)
			case "quota-used-bytes":
				text, err := readElementText(dec)
				if err != nil {
					return err
				}
				if v, parseErr := strconv.ParseInt(strings.TrimSpace(text), 10, 64); parseErr == nil {
					props.quotaUsed = v
					props.hasQuotaUsed = true
				}
			case "quota-available-bytes":
				text, err := readElementText(dec)
				if err != nil {
					return err
				}
				if v, parseErr := strconv.ParseInt(strings.TrimSpace(text), 10, 64); parseErr == nil {
					props.quotaAvailable = v
					props.hasQuotaAvailable = true
				}
			default:
				if err := dec.Skip(); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if strings.ToLower(t.Name.Local) == "prop" {
				return nil
			}
		}
	}
}

func decodeResourceType(dec *xml.Decoder) (bool, error) {
	isCollection := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return false, fmt.Errorf("decode resourcetype: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if strings.ToLower(t.Name.Local) == "collection" {
				isCollection = true
			}
			if err := dec.Skip(); err != nil {
				return false, err
			}
		case xml.EndElement:
			if strings.ToLower(t.Name.Local) == "resourcetype" {
				return isCollection, nil
			}
		}
	}
}

func readElementText(dec *xml.Decoder) (string, error) {
	var sb strings.Builder
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			if depth == 1 {
				sb.Write(t)
			}
		case xml.StartElement:
			depth++
		case xml.EndElement:
			depth--
		}
	}
	return sb.String(), nil
}

func isPropstatOK(status string) bool {
	if status == "" {
		return true
	}
	fields := strings.Fields(status)
	if len(fields) >= 2 {
		code, err := strconv.Atoi(fields[1])
		return err == nil && code >= 200 && code < 300
	}
	return strings.Contains(status, "200")
}

func parseDAVTime(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	if tm, err := http.ParseTime(raw); err == nil {
		return tm.UTC(), true
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		time.RFC1123Z,
		time.RFC1123,
		"Mon, 2 Jan 2006 15:04:05 MST",
		"Mon, 2 Jan 2006 15:04:05 -0700",
	}
	for _, layout := range layouts {
		if tm, err := time.Parse(layout, raw); err == nil {
			return tm.UTC(), true
		}
	}
	return time.Time{}, false
}

func cleanETag(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "W/")
	s = strings.Trim(s, `"`)
	return s
}
