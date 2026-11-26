package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	// EmptyPayloadHash is the lowercase hex SHA-256 of an empty byte slice.
	EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	sigV4Algorithm = "AWS4-HMAC-SHA256"
	sigV4Service   = "s3"
	sigV4Request   = "aws4_request"
	amzDateFormat  = "20060102T150405Z"
	shortDateFmt   = "20060102"
)

const upperHex = "0123456789ABCDEF"

// SignRequest signs req in-place using AWS Signature Version 4 (AWS4-HMAC-SHA256)
// for the S3 service. It sets X-Amz-Date, X-Amz-Content-Sha256, and Authorization.
func SignRequest(req *http.Request, accessKey, secretKey, region, payloadHash string, now time.Time) {
	if payloadHash == "" {
		payloadHash = EmptyPayloadHash
	}
	if region == "" {
		region = defaultRegion
	}

	utc := now.UTC()
	amzDate := utc.Format(amzDateFormat)
	dateStamp := utc.Format(shortDateFmt)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}

	canonicalURI := "/"
	if req.URL != nil && req.URL.Path != "" {
		canonicalURI = encodeS3Path(req.URL.Path)
		if !strings.HasPrefix(canonicalURI, "/") {
			canonicalURI = "/" + canonicalURI
		}
	}

	rawQuery := ""
	if req.URL != nil {
		rawQuery = req.URL.RawQuery
	}
	canonicalQuery := buildCanonicalQuery(rawQuery)
	canonicalHeaders, signedHeaders := buildCanonicalHeaders(host, req.Header)

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/%s", dateStamp, region, sigV4Service, sigV4Request)
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveSigningKey(secretKey, dateStamp, region, sigV4Service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authHeader := fmt.Sprintf(
		"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm,
		accessKey,
		credentialScope,
		signedHeaders,
		signature,
	)
	req.Header.Set("Authorization", authHeader)
}

// encodeS3Path percent-encodes an S3 URI path per RFC 3986, preserving '/'.
func encodeS3Path(p string) string {
	return awsPercentEncode(p, true)
}

// encodeQueryComponent percent-encodes a query key or value per RFC 3986.
func encodeQueryComponent(s string) string {
	return awsPercentEncode(s, false)
}

func awsPercentEncode(s string, keepSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) || (keepSlash && c == '/') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0F])
		}
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

type queryPair struct {
	key string
	val string
}

func buildCanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parsed, err := url.ParseQuery(rawQuery)
	if err != nil {
		// Fall back to splitting raw tokens if query has malformed escapes.
		return rawQuery
	}
	pairs := make([]queryPair, 0, len(parsed))
	for k, vals := range parsed {
		ek := encodeQueryComponent(k)
		if len(vals) == 0 {
			pairs = append(pairs, queryPair{key: ek, val: ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, queryPair{key: ek, val: encodeQueryComponent(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		return pairs[i].val < pairs[j].val
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.val)
	}
	return b.String()
}

func buildCanonicalHeaders(host string, hdr http.Header) (string, string) {
	collected := make(map[string][]string, 4)
	collected["host"] = []string{strings.ToLower(normalizeHeaderValue(host))}

	for k, vals := range hdr {
		lower := strings.ToLower(k)
		if !strings.HasPrefix(lower, "x-amz-") {
			continue
		}
		cleaned := make([]string, 0, len(vals))
		for _, v := range vals {
			cleaned = append(cleaned, normalizeHeaderValue(v))
		}
		collected[lower] = append(collected[lower], cleaned...)
	}

	names := make([]string, 0, len(collected))
	for k := range collected {
		names = append(names, k)
	}
	sort.Strings(names)

	var canon strings.Builder
	for _, name := range names {
		canon.WriteString(name)
		canon.WriteByte(':')
		canon.WriteString(strings.Join(collected[name], ","))
		canon.WriteByte('\n')
	}
	return canon.String(), strings.Join(names, ";")
}

func normalizeHeaderValue(v string) string {
	trimmed := strings.TrimSpace(v)
	var b strings.Builder
	b.Grow(len(trimmed))
	inSpace := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == ' ' || c == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return b.String()
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, sigV4Request)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
