package store

import (
	"context"
	"database/sql/driver"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"modernc.org/sqlite"
)

const (
	defaultSearchLimit = 50
	maxSearchLimit     = 500
)

var likeEscaper = strings.NewReplacer(
	`\`, `\\`,
	`%`, `\%`,
	`_`, `\_`,
)

func init() {
	// Register a Unicode-aware lowercase function so SQLite path searches
	// match Cyrillic and other non-ASCII scripts case-insensitively.
	if err := sqlite.RegisterDeterministicScalarFunction(
		"unicode_lower",
		1,
		func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			if len(args) != 1 || args[0] == nil {
				return nil, nil
			}
			switch v := args[0].(type) {
			case string:
				return strings.ToLower(v), nil
			case []byte:
				return strings.ToLower(string(v)), nil
			default:
				return strings.ToLower(fmt.Sprint(v)), nil
			}
		},
	); err != nil {
		log.Printf("store: register sqlite function unicode_lower: %v", err)
	}
}

// SearchQuery specifies filter, sorting, and pagination criteria for unified
// cross-cloud search over the file_index table.
type SearchQuery struct {
	Query       string
	EndpointIDs []string
	Ext         string // e.g. "pdf" or ".pdf" (case-insensitive)
	MinSize     int64  // >= 0
	MaxSize     int64  // > 0 to apply upper bound
	OnlyFiles   bool
	OnlyDirs    bool
	SortBy      string // "mod_time" (default) | "size" | "name"
	SortDesc    bool   // respected explicitly: true => DESC, false => ASC
	Limit       int    // default 50, max 500
	Offset      int    // >= 0
}

// SearchHit represents a single matched indexed entry hydrated with endpoint metadata.
type SearchHit struct {
	FileIndexID  int64               `json:"file_index_id"`
	EndpointID   string              `json:"endpoint_id"`
	EndpointName string              `json:"endpoint_name"`
	ProviderKind domain.ProviderKind `json:"provider_kind"`
	Path         string              `json:"path"`
	Name         string              `json:"name"`
	IsDir        bool                `json:"is_dir"`
	Size         int64               `json:"size"`
	ModTime      time.Time           `json:"mod_time"`
	SHA256       string              `json:"sha256,omitempty"`
	MD5          string              `json:"md5,omitempty"`
}

// SearchResult wraps paginated search hits and the total matching row count.
type SearchResult struct {
	Hits       []SearchHit `json:"hits"`
	TotalCount int64       `json:"total_count"`
	Limit      int         `json:"limit"`
	Offset     int         `json:"offset"`
}

// SearchFiles executes a parameterized cross-cloud search over file_index joined
// with endpoints, returning paginated hits and the total count of matches.
func (s *Store) SearchFiles(ctx context.Context, q SearchQuery) (SearchResult, error) {
	if s == nil || s.readDB == nil {
		return SearchResult{}, fmt.Errorf("search files: %w: store not initialized", domain.ErrInvalidInput)
	}

	limit, offset, orderClause, err := validateAndNormalizeSearchQuery(q)
	if err != nil {
		return SearchResult{}, err
	}

	whereSQL, whereArgs, err := buildSearchWhereClause(q)
	if err != nil {
		return SearchResult{}, err
	}

	const fromJoin = `FROM file_index fi JOIN endpoints e ON e.id = fi.endpoint_id`

	var totalCount int64
	// #nosec G202 -- fromJoin and whereSQL are strictly compile-time SQL fragments with ? placeholders
	countSQL := `SELECT COUNT(*) ` + fromJoin + whereSQL
	if err := s.readDB.QueryRowContext(ctx, countSQL, whereArgs...).Scan(&totalCount); err != nil {
		return SearchResult{}, fmt.Errorf("search files count: %w", err)
	}

	result := SearchResult{
		Hits:       make([]SearchHit, 0),
		TotalCount: totalCount,
		Limit:      limit,
		Offset:     offset,
	}
	if totalCount == 0 || int64(offset) >= totalCount {
		return result, nil
	}

	// #nosec G202 -- fromJoin, whereSQL, and orderClause are strictly compile-time SQL fragments/whitelists with ? placeholders
	selectSQL := `
SELECT fi.id, fi.endpoint_id, COALESCE(e.name, ''), COALESCE(e.kind, ''),
       fi.path, fi.name, fi.is_dir, fi.size, fi.mod_time, fi.sha256, fi.md5
` + fromJoin + whereSQL + ` ORDER BY ` + orderClause + ` LIMIT ? OFFSET ?`

	queryArgs := make([]any, 0, len(whereArgs)+2)
	queryArgs = append(queryArgs, whereArgs...)
	queryArgs = append(queryArgs, limit, offset)

	rows, err := s.readDB.QueryContext(ctx, selectSQL, queryArgs...)
	if err != nil {
		return SearchResult{}, fmt.Errorf("search files query: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			hit       SearchHit
			kind      string
			isDir     int
			modTimeNs int64
		)
		if err := rows.Scan(
			&hit.FileIndexID,
			&hit.EndpointID,
			&hit.EndpointName,
			&kind,
			&hit.Path,
			&hit.Name,
			&isDir,
			&hit.Size,
			&modTimeNs,
			&hit.SHA256,
			&hit.MD5,
		); err != nil {
			return SearchResult{}, fmt.Errorf("scan search hit: %w", err)
		}
		hit.ProviderKind = domain.ProviderKind(kind)
		hit.IsDir = intToBool(isDir)
		hit.ModTime = unixNanoToTime(modTimeNs)
		result.Hits = append(result.Hits, hit)
	}
	if err := rows.Err(); err != nil {
		return SearchResult{}, fmt.Errorf("iterate search hits: %w", err)
	}

	return result, nil
}

func validateAndNormalizeSearchQuery(q SearchQuery) (limit int, offset int, orderClause string, err error) {
	if q.MinSize < 0 {
		return 0, 0, "", fmt.Errorf("search files: %w: min_size must be >= 0", domain.ErrInvalidInput)
	}
	if q.MaxSize < 0 {
		return 0, 0, "", fmt.Errorf("search files: %w: max_size must be >= 0", domain.ErrInvalidInput)
	}
	if q.MaxSize > 0 && q.MinSize > q.MaxSize {
		return 0, 0, "", fmt.Errorf("search files: %w: min_size exceeds max_size", domain.ErrInvalidInput)
	}
	if q.OnlyFiles && q.OnlyDirs {
		return 0, 0, "", fmt.Errorf("search files: %w: only_files and only_dirs are mutually exclusive", domain.ErrInvalidInput)
	}
	if q.Limit < 0 {
		return 0, 0, "", fmt.Errorf("search files: %w: limit must be >= 0", domain.ErrInvalidInput)
	}
	if q.Offset < 0 {
		return 0, 0, "", fmt.Errorf("search files: %w: offset must be >= 0", domain.ErrInvalidInput)
	}

	limit = q.Limit
	if limit == 0 {
		limit = defaultSearchLimit
	} else if limit > maxSearchLimit {
		limit = maxSearchLimit
	}
	offset = q.Offset

	sortBy := strings.ToLower(strings.TrimSpace(q.SortBy))
	if sortBy == "" {
		sortBy = "mod_time"
	}

	switch sortBy {
	case "mod_time":
		if q.SortDesc {
			orderClause = "fi.mod_time DESC, fi.endpoint_id ASC, fi.path ASC"
		} else {
			orderClause = "fi.mod_time ASC, fi.endpoint_id ASC, fi.path ASC"
		}
	case "size":
		if q.SortDesc {
			orderClause = "fi.size DESC, fi.endpoint_id ASC, fi.path ASC"
		} else {
			orderClause = "fi.size ASC, fi.endpoint_id ASC, fi.path ASC"
		}
	case "name":
		if q.SortDesc {
			orderClause = "fi.name_lower DESC, fi.endpoint_id ASC, fi.path ASC"
		} else {
			orderClause = "fi.name_lower ASC, fi.endpoint_id ASC, fi.path ASC"
		}
	default:
		return 0, 0, "", fmt.Errorf("search files: %w: invalid sort_by %q", domain.ErrInvalidInput, q.SortBy)
	}

	return limit, offset, orderClause, nil
}

func buildSearchWhereClause(q SearchQuery) (string, []any, error) {
	var b strings.Builder
	args := make([]any, 0, len(q.EndpointIDs)+6)

	b.WriteString(" WHERE 1=1")

	if needle := strings.ToLower(strings.TrimSpace(q.Query)); needle != "" {
		pattern := "%" + escapeLikePattern(needle) + "%"
		b.WriteString(` AND (fi.name_lower LIKE ? ESCAPE '\' OR unicode_lower(fi.path) LIKE ? ESCAPE '\')`)
		args = append(args, pattern, pattern)
	}

	if rawExt := strings.TrimSpace(q.Ext); rawExt != "" {
		ext := strings.ToLower(strings.TrimPrefix(rawExt, "."))
		if ext == "" || strings.ContainsRune(ext, '/') {
			return "", nil, fmt.Errorf("search files: %w: invalid extension %q", domain.ErrInvalidInput, q.Ext)
		}
		b.WriteString(` AND fi.is_dir = 0 AND fi.name_lower LIKE ? ESCAPE '\'`)
		args = append(args, "%."+escapeLikePattern(ext))
	}

	if len(q.EndpointIDs) > 0 {
		clause, epArgs := endpointInClause("fi", q.EndpointIDs)
		b.WriteString(clause)
		args = append(args, epArgs...)
	}

	if q.MinSize > 0 {
		b.WriteString(` AND fi.size >= ?`)
		args = append(args, q.MinSize)
	}
	if q.MaxSize > 0 {
		b.WriteString(` AND fi.size <= ?`)
		args = append(args, q.MaxSize)
	}

	if q.OnlyFiles {
		b.WriteString(` AND fi.is_dir = 0`)
	} else if q.OnlyDirs {
		b.WriteString(` AND fi.is_dir = 1`)
	}

	return b.String(), args, nil
}

func escapeLikePattern(s string) string {
	return likeEscaper.Replace(s)
}
