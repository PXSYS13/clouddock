package gdrive

import (
	"fmt"
	"strings"
	"sync"
)

type cachedNode struct {
	id       string
	isDir    bool
	parentID string
}

type pathCache struct {
	mu      sync.RWMutex
	entries map[string]cachedNode
}

func newPathCache() *pathCache {
	return &pathCache{
		entries: make(map[string]cachedNode),
	}
}

func (c *pathCache) Get(relPath string) (cachedNode, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n, ok := c.entries[relPath]
	return n, ok
}

func (c *pathCache) Set(relPath string, node cachedNode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[relPath] = node
}

// Invalidate removes relPath and every descendant under relPath/.
// Passing an empty string clears the entire cache.
func (c *pathCache) Invalidate(relPath string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if relPath == "" {
		clear(c.entries)
		return
	}
	delete(c.entries, relPath)
	prefix := relPath + "/"
	for k := range c.entries {
		if strings.HasPrefix(k, prefix) {
			delete(c.entries, k)
		}
	}
}

func (c *pathCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
}

// escapeDriveQueryValue escapes backslashes and single quotes for Google Drive q parameters.
func escapeDriveQueryValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `'`, `\'`)
	return v
}

func buildChildQuery(parentID, name string) string {
	return fmt.Sprintf("'%s' in parents and name = '%s' and trashed = false",
		escapeDriveQueryValue(parentID),
		escapeDriveQueryValue(name),
	)
}

func buildListChildrenQuery(parentID string) string {
	return fmt.Sprintf("'%s' in parents and trashed = false", escapeDriveQueryValue(parentID))
}
