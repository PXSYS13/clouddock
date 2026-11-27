package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// UpsertFileIndexBatch inserts or updates a batch of indexed files inside a single
// transaction while preserving cached hashes whenever size, mtime, etag, and type
// remain unchanged.
func (s *Store) UpsertFileIndexBatch(ctx context.Context, files []domain.IndexedFile) error {
	if len(files) == 0 {
		return nil
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin file_index batch upsert: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	const q = `
INSERT INTO file_index (
	endpoint_id, path, parent_path, name, name_lower, is_dir,
	size, mod_time, etag, native_id,
	sha256, md5, native_hash_algo, native_hash,
	hash_mod_time, hash_etag, scan_gen, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(endpoint_id, path) DO UPDATE SET
	parent_path = excluded.parent_path,
	name = excluded.name,
	name_lower = excluded.name_lower,
	is_dir = excluded.is_dir,
	size = excluded.size,
	mod_time = excluded.mod_time,
	etag = excluded.etag,
	native_id = excluded.native_id,
	sha256 = CASE
		WHEN excluded.sha256 != '' THEN excluded.sha256
		WHEN file_index.size = excluded.size
		     AND file_index.mod_time = excluded.mod_time
		     AND file_index.etag = excluded.etag
		     AND file_index.is_dir = excluded.is_dir
		THEN file_index.sha256
		ELSE ''
	END,
	md5 = CASE
		WHEN excluded.md5 != '' THEN excluded.md5
		WHEN file_index.size = excluded.size
		     AND file_index.mod_time = excluded.mod_time
		     AND file_index.etag = excluded.etag
		     AND file_index.is_dir = excluded.is_dir
		THEN file_index.md5
		ELSE ''
	END,
	native_hash_algo = CASE
		WHEN excluded.native_hash != '' THEN excluded.native_hash_algo
		WHEN file_index.size = excluded.size
		     AND file_index.mod_time = excluded.mod_time
		     AND file_index.etag = excluded.etag
		     AND file_index.is_dir = excluded.is_dir
		THEN file_index.native_hash_algo
		ELSE ''
	END,
	native_hash = CASE
		WHEN excluded.native_hash != '' THEN excluded.native_hash
		WHEN file_index.size = excluded.size
		     AND file_index.mod_time = excluded.mod_time
		     AND file_index.etag = excluded.etag
		     AND file_index.is_dir = excluded.is_dir
		THEN file_index.native_hash
		ELSE ''
	END,
	hash_mod_time = CASE
		WHEN excluded.sha256 != '' OR excluded.md5 != '' OR excluded.native_hash != '' THEN
			CASE WHEN excluded.hash_mod_time != 0 THEN excluded.hash_mod_time ELSE excluded.mod_time END
		WHEN file_index.size = excluded.size
		     AND file_index.mod_time = excluded.mod_time
		     AND file_index.etag = excluded.etag
		     AND file_index.is_dir = excluded.is_dir
		THEN file_index.hash_mod_time
		ELSE 0
	END,
	hash_etag = CASE
		WHEN excluded.sha256 != '' OR excluded.md5 != '' OR excluded.native_hash != '' THEN
			CASE WHEN excluded.hash_etag != '' THEN excluded.hash_etag ELSE excluded.etag END
		WHEN file_index.size = excluded.size
		     AND file_index.mod_time = excluded.mod_time
		     AND file_index.etag = excluded.etag
		     AND file_index.is_dir = excluded.is_dir
		THEN file_index.hash_etag
		ELSE ''
	END,
	scan_gen = excluded.scan_gen,
	updated_at = excluded.updated_at`

	stmt, err := tx.PrepareContext(ctx, q)
	if err != nil {
		return fmt.Errorf("prepare file_index upsert: %w", err)
	}
	defer stmt.Close()

	now := time.Now().UTC()
	for _, f := range files {
		if f.EndpointID == "" || f.Path == "" {
			return fmt.Errorf("upsert file_index: %w: endpoint_id and path required", domain.ErrInvalidInput)
		}
		name := f.Name
		if name == "" {
			name = path.Base(f.Path)
		}
		parentPath := f.ParentPath
		if parentPath == "" && strings.Contains(f.Path, "/") {
			d := path.Dir(f.Path)
			if d != "." {
				parentPath = d
			}
		}

		updatedAt := f.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = now
		}

		hashModTime := f.HashModTime
		hashETag := f.HashETag
		if (f.SHA256 != "" || f.MD5 != "" || f.NativeHash != "") && hashModTime.IsZero() {
			hashModTime = f.ModTime
			if hashETag == "" {
				hashETag = f.ETag
			}
		}

		if _, err := stmt.ExecContext(ctx,
			f.EndpointID, f.Path, parentPath, name, strings.ToLower(name), boolToInt(f.IsDir),
			f.Size, timeToUnixNano(f.ModTime), f.ETag, f.NativeID,
			f.SHA256, f.MD5, string(f.NativeHashAlgo), f.NativeHash,
			timeToUnixNano(hashModTime), hashETag, f.ScanGen, timeToUnixNano(updatedAt),
		); err != nil {
			return fmt.Errorf("upsert file_index %s:%s: %w", f.EndpointID, f.Path, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit file_index batch: %w", err)
	}
	return nil
}

// PruneStaleFiles deletes indexed entries for endpointID (optionally restricted to prefix)
// whose scan_gen is strictly less than minScanGen.
func (s *Store) PruneStaleFiles(ctx context.Context, endpointID, prefix string, minScanGen int64) (int64, error) {
	clean, lo, hi := prefixRange(prefix)
	var (
		res sql.Result
		err error
	)
	if clean == "" {
		res, err = s.writeDB.ExecContext(ctx,
			`DELETE FROM file_index WHERE endpoint_id = ? AND scan_gen < ?`,
			endpointID, minScanGen,
		)
	} else {
		res, err = s.writeDB.ExecContext(ctx,
			`DELETE FROM file_index WHERE endpoint_id = ? AND scan_gen < ? AND (path = ? OR (path >= ? AND path < ?))`,
			endpointID, minScanGen, clean, lo, hi,
		)
	}
	if err != nil {
		return 0, fmt.Errorf("prune stale files %s: %w", endpointID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune stale files rows affected: %w", err)
	}
	return n, nil
}

// ListIndexedFiles lists indexed entries for endpointID, optionally filtered to prefix.
func (s *Store) ListIndexedFiles(ctx context.Context, endpointID, prefix string) ([]domain.IndexedFile, error) {
	clean, lo, hi := prefixRange(prefix)
	var (
		rows *sql.Rows
		err  error
	)
	if clean == "" {
		rows, err = s.readDB.QueryContext(ctx, indexedFileSelect+`
WHERE endpoint_id = ?
ORDER BY path ASC`, endpointID)
	} else {
		rows, err = s.readDB.QueryContext(ctx, indexedFileSelect+`
WHERE endpoint_id = ? AND (path = ? OR (path >= ? AND path < ?))
ORDER BY path ASC`, endpointID, clean, lo, hi)
	}
	if err != nil {
		return nil, fmt.Errorf("list indexed files %s: %w", endpointID, err)
	}
	defer rows.Close()
	return scanIndexedFiles(rows)
}

// GetIndexedFile fetches a single indexed file by endpoint ID and path.
func (s *Store) GetIndexedFile(ctx context.Context, endpointID, filePath string) (domain.IndexedFile, error) {
	row := s.readDB.QueryRowContext(ctx, indexedFileSelect+`
WHERE endpoint_id = ? AND path = ?`, endpointID, filePath)
	f, err := scanIndexedFileRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.IndexedFile{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.IndexedFile{}, fmt.Errorf("get indexed file %s:%s: %w", endpointID, filePath, err)
	}
	return f, nil
}

// DeleteIndexedFile removes a single indexed file entry if present.
func (s *Store) DeleteIndexedFile(ctx context.Context, endpointID, filePath string) error {
	if _, err := s.writeDB.ExecContext(ctx,
		`DELETE FROM file_index WHERE endpoint_id = ? AND path = ?`,
		endpointID, filePath,
	); err != nil {
		return fmt.Errorf("delete indexed file %s:%s: %w", endpointID, filePath, err)
	}
	return nil
}

// UpdateFileHashes updates computed SHA-256 and/or MD5 hashes and records the
// mtime/etag observed when hashing.
func (s *Store) UpdateFileHashes(ctx context.Context, endpointID, filePath, sha256Hex, md5Hex string, mtime time.Time, etag string) error {
	now := time.Now().UTC().UnixNano()
	mtimeNs := timeToUnixNano(mtime)

	res, err := s.writeDB.ExecContext(ctx, `
UPDATE file_index
SET sha256 = CASE
        WHEN ? != '' THEN ?
        WHEN hash_mod_time = ? AND hash_etag = ? THEN sha256
        ELSE ''
    END,
    md5 = CASE
        WHEN ? != '' THEN ?
        WHEN hash_mod_time = ? AND hash_etag = ? THEN md5
        ELSE ''
    END,
    hash_mod_time = ?,
    hash_etag = ?,
    updated_at = ?
WHERE endpoint_id = ? AND path = ?`,
		sha256Hex, sha256Hex, mtimeNs, etag,
		md5Hex, md5Hex, mtimeNs, etag,
		mtimeNs, etag, now,
		endpointID, filePath,
	)
	if err != nil {
		return fmt.Errorf("update file hashes %s:%s: %w", endpointID, filePath, err)
	}
	return checkRowsAffected(res)
}

// CountIndexStats returns total non-directory file count and total bytes across the index.
func (s *Store) CountIndexStats(ctx context.Context) (totalFiles int64, totalBytes int64, err error) {
	err = s.readDB.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(size), 0) FROM file_index WHERE is_dir = 0`,
	).Scan(&totalFiles, &totalBytes)
	if err != nil {
		return 0, 0, fmt.Errorf("count index stats: %w", err)
	}
	return totalFiles, totalBytes, nil
}

// FindDuplicateSizeBuckets returns file sizes (>= minSize, > 0) that appear more than once
// across the selected endpoints (or all endpoints when endpointIDs is empty).
func (s *Store) FindDuplicateSizeBuckets(ctx context.Context, endpointIDs []string, minSize int64) ([]int64, error) {
	if minSize < 1 {
		minSize = 1
	}

	var b strings.Builder
	args := make([]any, 0, len(endpointIDs)+1)
	b.WriteString(`SELECT size FROM file_index WHERE is_dir = 0 AND size > 0 AND size >= ?`)
	args = append(args, minSize)
	if len(endpointIDs) > 0 {
		b.WriteString(` AND endpoint_id IN (` + inPlaceholders(len(endpointIDs)) + `)`)
		for _, id := range endpointIDs {
			args = append(args, id)
		}
	}
	b.WriteString(` GROUP BY size HAVING COUNT(*) > 1 ORDER BY size DESC`)

	rows, err := s.readDB.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("find duplicate size buckets: %w", err)
	}
	defer rows.Close()

	sizes := make([]int64, 0)
	for rows.Next() {
		var sz int64
		if err := rows.Scan(&sz); err != nil {
			return nil, fmt.Errorf("scan duplicate size bucket: %w", err)
		}
		sizes = append(sizes, sz)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate duplicate size buckets: %w", err)
	}
	return sizes, nil
}

// ListFilesBySize lists non-directory indexed files matching size across endpointIDs
// (or all endpoints when endpointIDs is empty).
func (s *Store) ListFilesBySize(ctx context.Context, endpointIDs []string, size int64) ([]domain.IndexedFile, error) {
	var b strings.Builder
	args := make([]any, 0, len(endpointIDs)+1)
	b.WriteString(indexedFileSelect)
	b.WriteString(` WHERE is_dir = 0 AND size = ?`)
	args = append(args, size)
	if len(endpointIDs) > 0 {
		b.WriteString(` AND endpoint_id IN (` + inPlaceholders(len(endpointIDs)) + `)`)
		for _, id := range endpointIDs {
			args = append(args, id)
		}
	}
	b.WriteString(` ORDER BY endpoint_id ASC, path ASC`)

	rows, err := s.readDB.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list files by size %d: %w", size, err)
	}
	defer rows.Close()
	return scanIndexedFiles(rows)
}

// FindExactDuplicateGroups returns exact duplicate groups matched by SHA-256 first,
// then MD5, then native provider hash, without double-counting copies across groups.
func (s *Store) FindExactDuplicateGroups(ctx context.Context, endpointIDs []string, minSize int64) ([]domain.DuplicateGroup, error) {
	if minSize < 1 {
		minSize = 1
	}

	groups := make([]domain.DuplicateGroup, 0)
	seenFileIDs := make(map[int64]int) // file_index.id -> index in groups

	shaGroups, err := s.queryHashDuplicateGroups(ctx, endpointIDs, minSize, "sha256", domain.HashSHA256)
	if err != nil {
		return nil, err
	}
	for _, g := range shaGroups {
		idx := len(groups)
		groups = append(groups, g)
		for _, c := range g.Copies {
			seenFileIDs[c.FileIndexID] = idx
		}
	}

	md5Groups, err := s.queryHashDuplicateGroups(ctx, endpointIDs, minSize, "md5", domain.HashMD5)
	if err != nil {
		return nil, err
	}
	mergeExactGroups(&groups, seenFileIDs, md5Groups)

	nativeGroups, err := s.queryNativeHashDuplicateGroups(ctx, endpointIDs, minSize)
	if err != nil {
		return nil, err
	}
	mergeExactGroups(&groups, seenFileIDs, nativeGroups)

	for i := range groups {
		finalizeDuplicateGroup(&groups[i])
	}
	sortDuplicateGroups(groups)
	return groups, nil
}

// FindProbableDuplicateGroups returns groups of files sharing lowercased name and size
// whose equality has not already been definitively settled by SHA-256 or MD5 hashes.
func (s *Store) FindProbableDuplicateGroups(ctx context.Context, endpointIDs []string, minSize int64) ([]domain.DuplicateGroup, error) {
	if minSize < 1 {
		minSize = 1
	}

	epFilter, epArgs := endpointInClause("f", endpointIDs)
	subFilter, subArgs := endpointInClause("fi", endpointIDs)

	// #nosec G201 -- subFilter and epFilter only emit parameterized IN (?, ?, ...) placeholders
	q := fmt.Sprintf(`
SELECT f.id, f.endpoint_id, COALESCE(e.name, ''), COALESCE(e.kind, ''),
       f.path, f.name_lower, f.size, f.mod_time,
       f.sha256, f.md5, f.native_hash_algo, f.native_hash
FROM file_index f
JOIN endpoints e ON e.id = f.endpoint_id
JOIN (
    SELECT fi.name_lower, fi.size
    FROM file_index fi
    WHERE fi.is_dir = 0 AND fi.size > 0 AND fi.size >= ?%s
    GROUP BY fi.name_lower, fi.size
    HAVING COUNT(*) > 1
) dup ON dup.name_lower = f.name_lower AND dup.size = f.size
WHERE f.is_dir = 0 AND f.size > 0 AND f.size >= ?%s
ORDER BY f.size DESC, f.name_lower ASC, f.endpoint_id ASC, f.path ASC`, subFilter, epFilter)

	args := make([]any, 0, 2+len(subArgs)+len(epArgs))
	args = append(args, minSize)
	args = append(args, subArgs...)
	args = append(args, minSize)
	args = append(args, epArgs...)

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("find probable duplicate groups: %w", err)
	}
	defer rows.Close()

	type bucketKey struct {
		nameLower string
		size      int64
	}
	buckets := make(map[bucketKey][]domain.DuplicateCopy)
	order := make([]bucketKey, 0)

	for rows.Next() {
		var (
			c          domain.DuplicateCopy
			kind       string
			nameLower  string
			modTimeNs  int64
			nativeAlgo string
		)
		if err := rows.Scan(
			&c.FileIndexID, &c.EndpointID, &c.EndpointName, &kind,
			&c.Path, &nameLower, &c.Size, &modTimeNs,
			&c.Hashes.SHA256, &c.Hashes.MD5, &nativeAlgo, &c.Hashes.NativeHash,
		); err != nil {
			return nil, fmt.Errorf("scan probable duplicate row: %w", err)
		}
		c.CopyID = fmt.Sprintf("copy:%d", c.FileIndexID)
		c.ProviderKind = domain.ProviderKind(kind)
		c.ModTime = unixNanoToTime(modTimeNs)
		c.Hashes.NativeAlgo = domain.HashAlgo(nativeAlgo)

		k := bucketKey{nameLower: nameLower, size: c.Size}
		if _, exists := buckets[k]; !exists {
			order = append(order, k)
		}
		buckets[k] = append(buckets[k], c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate probable duplicate rows: %w", err)
	}

	groups := make([]domain.DuplicateGroup, 0, len(order))
	for _, k := range order {
		copies := buckets[k]
		if len(copies) < 2 || isSettledByHash(copies) {
			continue
		}
		g := domain.DuplicateGroup{
			GroupID:   fmt.Sprintf("probable:%d:%s", k.size, k.nameLower),
			MatchType: domain.DupProbableNameSize,
			FileSize:  k.size,
			Copies:    copies,
		}
		finalizeDuplicateGroup(&g)
		groups = append(groups, g)
	}
	sortDuplicateGroups(groups)
	return groups, nil
}

func (s *Store) queryHashDuplicateGroups(
	ctx context.Context,
	endpointIDs []string,
	minSize int64,
	col string,
	algo domain.HashAlgo,
) ([]domain.DuplicateGroup, error) {
	epFilter, epArgs := endpointInClause("f", endpointIDs)
	subFilter, subArgs := endpointInClause("fi", endpointIDs)

	// #nosec G201 -- subFilter and epFilter only emit parameterized IN (?, ?, ...) placeholders
	q := fmt.Sprintf(`
SELECT f.id, f.endpoint_id, COALESCE(e.name, ''), COALESCE(e.kind, ''),
       f.path, f.size, f.mod_time,
       f.sha256, f.md5, f.native_hash_algo, f.native_hash, f.%s
FROM file_index f
JOIN endpoints e ON e.id = f.endpoint_id
JOIN (
    SELECT fi.size, fi.%s AS hash_val
    FROM file_index fi
    WHERE fi.is_dir = 0 AND fi.size > 0 AND fi.size >= ? AND fi.%s != ''%s
    GROUP BY fi.size, fi.%s
    HAVING COUNT(*) > 1
) dup ON dup.size = f.size AND dup.hash_val = f.%s
WHERE f.is_dir = 0 AND f.size > 0 AND f.size >= ? AND f.%s != ''%s
ORDER BY f.size DESC, f.%s ASC, f.endpoint_id ASC, f.path ASC`,
		col, col, col, subFilter, col, col, col, epFilter, col)

	args := make([]any, 0, 2+len(subArgs)+len(epArgs))
	args = append(args, minSize)
	args = append(args, subArgs...)
	args = append(args, minSize)
	args = append(args, epArgs...)

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("find %s duplicate groups: %w", col, err)
	}
	defer rows.Close()

	type groupKey struct {
		size int64
		hash string
	}
	byKey := make(map[groupKey]*domain.DuplicateGroup)
	order := make([]groupKey, 0)

	for rows.Next() {
		var (
			c          domain.DuplicateCopy
			kind       string
			modTimeNs  int64
			nativeAlgo string
			hashVal    string
		)
		if err := rows.Scan(
			&c.FileIndexID, &c.EndpointID, &c.EndpointName, &kind,
			&c.Path, &c.Size, &modTimeNs,
			&c.Hashes.SHA256, &c.Hashes.MD5, &nativeAlgo, &c.Hashes.NativeHash, &hashVal,
		); err != nil {
			return nil, fmt.Errorf("scan %s duplicate row: %w", col, err)
		}
		c.CopyID = fmt.Sprintf("copy:%d", c.FileIndexID)
		c.ProviderKind = domain.ProviderKind(kind)
		c.ModTime = unixNanoToTime(modTimeNs)
		c.Hashes.NativeAlgo = domain.HashAlgo(nativeAlgo)

		k := groupKey{size: c.Size, hash: hashVal}
		g, ok := byKey[k]
		if !ok {
			g = &domain.DuplicateGroup{
				GroupID:   fmt.Sprintf("exact:%s:%d:%s", algo, c.Size, hashVal),
				MatchType: domain.DupExactHash,
				HashAlgo:  algo,
				HashValue: hashVal,
				FileSize:  c.Size,
			}
			byKey[k] = g
			order = append(order, k)
		}
		g.Copies = append(g.Copies, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s duplicate rows: %w", col, err)
	}

	out := make([]domain.DuplicateGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out, nil
}

func (s *Store) queryNativeHashDuplicateGroups(
	ctx context.Context,
	endpointIDs []string,
	minSize int64,
) ([]domain.DuplicateGroup, error) {
	epFilter, epArgs := endpointInClause("f", endpointIDs)
	subFilter, subArgs := endpointInClause("fi", endpointIDs)

	// #nosec G201 -- subFilter and epFilter only emit parameterized IN (?, ?, ...) placeholders
	q := fmt.Sprintf(`
SELECT f.id, f.endpoint_id, COALESCE(e.name, ''), COALESCE(e.kind, ''),
       f.path, f.size, f.mod_time,
       f.sha256, f.md5, f.native_hash_algo, f.native_hash
FROM file_index f
JOIN endpoints e ON e.id = f.endpoint_id
JOIN (
    SELECT fi.size, fi.native_hash_algo, fi.native_hash
    FROM file_index fi
    WHERE fi.is_dir = 0 AND fi.size > 0 AND fi.size >= ?
          AND fi.native_hash_algo != '' AND fi.native_hash != ''%s
    GROUP BY fi.size, fi.native_hash_algo, fi.native_hash
    HAVING COUNT(*) > 1
) dup ON dup.size = f.size AND dup.native_hash_algo = f.native_hash_algo AND dup.native_hash = f.native_hash
WHERE f.is_dir = 0 AND f.size > 0 AND f.size >= ?
      AND f.native_hash_algo != '' AND f.native_hash != ''%s
ORDER BY f.size DESC, f.native_hash_algo ASC, f.native_hash ASC, f.endpoint_id ASC, f.path ASC`,
		subFilter, epFilter)

	args := make([]any, 0, 2+len(subArgs)+len(epArgs))
	args = append(args, minSize)
	args = append(args, subArgs...)
	args = append(args, minSize)
	args = append(args, epArgs...)

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("find native hash duplicate groups: %w", err)
	}
	defer rows.Close()

	type groupKey struct {
		size int64
		algo domain.HashAlgo
		hash string
	}
	byKey := make(map[groupKey]*domain.DuplicateGroup)
	order := make([]groupKey, 0)

	for rows.Next() {
		var (
			c          domain.DuplicateCopy
			kind       string
			modTimeNs  int64
			nativeAlgo string
		)
		if err := rows.Scan(
			&c.FileIndexID, &c.EndpointID, &c.EndpointName, &kind,
			&c.Path, &c.Size, &modTimeNs,
			&c.Hashes.SHA256, &c.Hashes.MD5, &nativeAlgo, &c.Hashes.NativeHash,
		); err != nil {
			return nil, fmt.Errorf("scan native hash duplicate row: %w", err)
		}
		c.CopyID = fmt.Sprintf("copy:%d", c.FileIndexID)
		c.ProviderKind = domain.ProviderKind(kind)
		c.ModTime = unixNanoToTime(modTimeNs)
		c.Hashes.NativeAlgo = domain.HashAlgo(nativeAlgo)

		k := groupKey{size: c.Size, algo: c.Hashes.NativeAlgo, hash: c.Hashes.NativeHash}
		g, ok := byKey[k]
		if !ok {
			g = &domain.DuplicateGroup{
				GroupID:   fmt.Sprintf("exact:%s:%d:%s", k.algo, k.size, k.hash),
				MatchType: domain.DupExactHash,
				HashAlgo:  k.algo,
				HashValue: k.hash,
				FileSize:  k.size,
			}
			byKey[k] = g
			order = append(order, k)
		}
		g.Copies = append(g.Copies, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate native hash duplicate rows: %w", err)
	}

	out := make([]domain.DuplicateGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out, nil
}

func mergeExactGroups(dst *[]domain.DuplicateGroup, seenFileIDs map[int64]int, candidates []domain.DuplicateGroup) {
	for _, cand := range candidates {
		targetIdx := -1
		conflict := false
		unseen := make([]domain.DuplicateCopy, 0, len(cand.Copies))

		for _, c := range cand.Copies {
			if idx, ok := seenFileIDs[c.FileIndexID]; ok {
				if targetIdx == -1 {
					targetIdx = idx
				} else if targetIdx != idx {
					conflict = true
				}
			} else {
				unseen = append(unseen, c)
			}
		}
		if len(unseen) == 0 || conflict {
			continue
		}
		if targetIdx >= 0 {
			for _, c := range unseen {
				(*dst)[targetIdx].Copies = append((*dst)[targetIdx].Copies, c)
				seenFileIDs[c.FileIndexID] = targetIdx
			}
			continue
		}
		if len(unseen) < 2 {
			continue
		}
		cand.Copies = unseen
		idx := len(*dst)
		*dst = append(*dst, cand)
		for _, c := range unseen {
			seenFileIDs[c.FileIndexID] = idx
		}
	}
}

func isSettledByHash(copies []domain.DuplicateCopy) bool {
	allSHA := true
	allMD5 := true
	for _, c := range copies {
		if c.Hashes.SHA256 == "" {
			allSHA = false
		}
		if c.Hashes.MD5 == "" {
			allMD5 = false
		}
	}
	return allSHA || allMD5
}

func finalizeDuplicateGroup(g *domain.DuplicateGroup) {
	sort.Slice(g.Copies, func(i, j int) bool {
		if g.Copies[i].EndpointID != g.Copies[j].EndpointID {
			return g.Copies[i].EndpointID < g.Copies[j].EndpointID
		}
		return g.Copies[i].Path < g.Copies[j].Path
	})

	if len(g.Copies) > 1 {
		g.WastedBytes = g.FileSize * int64(len(g.Copies)-1)
	} else {
		g.WastedBytes = 0
	}

	bestIdx := 0
	for i := range g.Copies {
		g.Copies[i].RecommendedKeep = false
		if g.Copies[i].ProviderKind == domain.ProviderLocal && g.Copies[bestIdx].ProviderKind != domain.ProviderLocal {
			bestIdx = i
		}
	}
	if len(g.Copies) > 0 {
		g.Copies[bestIdx].RecommendedKeep = true
	}
}

func sortDuplicateGroups(groups []domain.DuplicateGroup) {
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].WastedBytes != groups[j].WastedBytes {
			return groups[i].WastedBytes > groups[j].WastedBytes
		}
		if groups[i].FileSize != groups[j].FileSize {
			return groups[i].FileSize > groups[j].FileSize
		}
		return groups[i].GroupID < groups[j].GroupID
	})
}

func endpointInClause(alias string, endpointIDs []string) (string, []any) {
	if len(endpointIDs) == 0 {
		return "", nil
	}
	args := make([]any, len(endpointIDs))
	for i, id := range endpointIDs {
		args[i] = id
	}
	return fmt.Sprintf(" AND %s.endpoint_id IN (%s)", alias, inPlaceholders(len(endpointIDs))), args
}

const indexedFileSelect = `
SELECT id, endpoint_id, path, parent_path, name, is_dir,
       size, mod_time, etag, native_id,
       sha256, md5, native_hash_algo, native_hash,
       hash_mod_time, hash_etag, scan_gen, updated_at
FROM file_index`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanIndexedFileRow(s rowScanner) (domain.IndexedFile, error) {
	var (
		f           domain.IndexedFile
		isDir       int
		modTimeNs   int64
		nativeAlgo  string
		hashModNs   int64
		updatedAtNs int64
	)
	if err := s.Scan(
		&f.ID, &f.EndpointID, &f.Path, &f.ParentPath, &f.Name, &isDir,
		&f.Size, &modTimeNs, &f.ETag, &f.NativeID,
		&f.SHA256, &f.MD5, &nativeAlgo, &f.NativeHash,
		&hashModNs, &f.HashETag, &f.ScanGen, &updatedAtNs,
	); err != nil {
		return domain.IndexedFile{}, err
	}
	f.IsDir = intToBool(isDir)
	f.ModTime = unixNanoToTime(modTimeNs)
	f.NativeHashAlgo = domain.HashAlgo(nativeAlgo)
	f.HashModTime = unixNanoToTime(hashModNs)
	f.UpdatedAt = unixNanoToTime(updatedAtNs)
	return f, nil
}

func scanIndexedFiles(rows *sql.Rows) ([]domain.IndexedFile, error) {
	files := make([]domain.IndexedFile, 0)
	for rows.Next() {
		f, err := scanIndexedFileRow(rows)
		if err != nil {
			return nil, fmt.Errorf("scan indexed file: %w", err)
		}
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate indexed files: %w", err)
	}
	return files, nil
}
