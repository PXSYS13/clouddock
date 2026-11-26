package azureblob

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const azureAPIVersion = "2023-11-03"

// SignSharedKey signs an Azure Blob Storage REST API request using the
// SharedKey HMAC-SHA256 authentication scheme (API version 2015-02-21 and later).
//
// It sets x-ms-date and x-ms-version if missing, constructs the canonical
// StringToSign (verb, standard headers, sorted lowercase x-ms-* headers, and
// canonicalized resource with sorted query parameters), and writes the
// Authorization header as "SharedKey <accountName>:<base64Signature>".
func SignSharedKey(req *http.Request, accountName string, decodedKey []byte) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("%w: request and URL are required", domain.ErrInvalidInput)
	}
	if accountName == "" {
		return fmt.Errorf("%w: account name is required", domain.ErrInvalidInput)
	}
	if len(decodedKey) == 0 {
		return fmt.Errorf("%w: decoded shared key is required", domain.ErrInvalidInput)
	}

	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if req.Header.Get("x-ms-date") == "" {
		req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	}
	if req.Header.Get("x-ms-version") == "" {
		req.Header.Set("x-ms-version", azureAPIVersion)
	}

	stringToSign, err := buildSharedKeyStringToSign(req, accountName)
	if err != nil {
		return err
	}

	mac := hmac.New(sha256.New, decodedKey)
	_, _ = mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	req.Header.Set("Authorization", fmt.Sprintf("SharedKey %s:%s", accountName, sig))
	return nil
}

func buildSharedKeyStringToSign(req *http.Request, accountName string) (string, error) {
	contentLength := canonicalContentLength(req)

	// Per Azure SharedKey spec, if x-ms-date is set, the Date line must be empty
	// unless the Date header itself is explicitly transmitted.
	dateHeader := req.Header.Get("Date")

	canonHeaders := canonicalizeMSHeaders(req.Header)
	canonResource, err := canonicalizeResource(req.URL, accountName)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.Grow(256 + len(canonHeaders) + len(canonResource))
	b.WriteString(strings.ToUpper(req.Method))
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("Content-Encoding"))
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("Content-Language"))
	b.WriteByte('\n')
	b.WriteString(contentLength)
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("Content-MD5"))
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("Content-Type"))
	b.WriteByte('\n')
	b.WriteString(dateHeader)
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("If-Modified-Since"))
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("If-Match"))
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("If-None-Match"))
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("If-Unmodified-Since"))
	b.WriteByte('\n')
	b.WriteString(req.Header.Get("Range"))
	b.WriteByte('\n')
	b.WriteString(canonHeaders)
	b.WriteString(canonResource)
	return b.String(), nil
}

// canonicalContentLength follows Azure Storage API >= 2015-02-21 rules:
// a zero Content-Length must be represented as an empty string in StringToSign.
func canonicalContentLength(req *http.Request) string {
	if cl := strings.TrimSpace(req.Header.Get("Content-Length")); cl != "" {
		if cl == "0" {
			return ""
		}
		return cl
	}
	if req.ContentLength > 0 {
		return strconv.FormatInt(req.ContentLength, 10)
	}
	return ""
}

func canonicalizeMSHeaders(hdr http.Header) string {
	msHeaders := make(map[string][]string)
	for k, vals := range hdr {
		lower := strings.ToLower(k)
		if !strings.HasPrefix(lower, "x-ms-") {
			continue
		}
		for _, v := range vals {
			cleaned := strings.Join(strings.Fields(v), " ")
			msHeaders[lower] = append(msHeaders[lower], cleaned)
		}
	}
	if len(msHeaders) == 0 {
		return ""
	}
	keys := make([]string, 0, len(msHeaders))
	for k := range msHeaders {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(strings.Join(msHeaders[k], ","))
		b.WriteByte('\n')
	}
	return b.String()
}

func canonicalizeResource(u *url.URL, accountName string) (string, error) {
	uriPath := u.EscapedPath()
	if uriPath == "" {
		uriPath = "/"
	} else if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}

	var b strings.Builder
	b.WriteByte('/')
	b.WriteString(accountName)
	b.WriteString(uriPath)

	if u.RawQuery == "" {
		return b.String(), nil
	}

	rawParams, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("azureblob sign: parse query: %w", err)
	}

	lowerParams := make(map[string][]string, len(rawParams))
	for k, vals := range rawParams {
		lk := strings.ToLower(k)
		lowerParams[lk] = append(lowerParams[lk], vals...)
	}

	names := make([]string, 0, len(lowerParams))
	for k := range lowerParams {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		vals := lowerParams[name]
		sort.Strings(vals)
		b.WriteByte('\n')
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(strings.Join(vals, ","))
	}
	return b.String(), nil
}
