package main

import (
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

// List of paths to check for dependency files
var probePaths = []string{
	"/package.json",
	"/frontend/package.json",
	"/static/package.json",
	"/assets/package.json",
	"/public/package.json",
	"/app/package.json",
	"/build/package.json",
	"/dist/package.json",
}

// Fallback paths if package.json is not found
var fallbackPaths = []string{
	"/package-lock.json",
	"/yarn.lock",
}

// DiscoveredFile represents a found dependency file
type DiscoveredFile struct {
	URL     string
	Content []byte
	Type    string // "json" or "lock"
}

// LogFunc is a function for verbose logging
type LogFunc func(string, ...interface{})

// ProbeDomain scans a domain for dependency files
func ProbeDomain(domain string, client *http.Client, log LogFunc) ([]DiscoveredFile, error) {
	var foundFiles []DiscoveredFile
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Ensure domain has protocol
	if !strings.HasPrefix(domain, "http") {
		domain = "http://" + domain
	}
	domain = strings.TrimRight(domain, "/")

	// Channel to signal if we found a package.json to skip fallbacks
	foundPackageJSON := false

	// Scan primary paths first
	for _, path := range probePaths {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()

			// Jitter
			time.Sleep(time.Duration(rand.Intn(100)+50) * time.Millisecond)

			url := domain + p
			content, err := fetchFile(client, url)
			if err == nil {
				mu.Lock()
				foundFiles = append(foundFiles, DiscoveredFile{
					URL:     url,
					Content: content,
					Type:    "json",
				})
				foundPackageJSON = true
				mu.Unlock()
			} else if log != nil {
				log("[DEBUG] Failed to fetch %s: %v", url, err)
			}
		}(path)
	}
	wg.Wait()

	// If no package.json found, try fallbacks
	if !foundPackageJSON {
		for _, path := range fallbackPaths {
			wg.Add(1)
			go func(p string) {
				defer wg.Done()

				// Jitter
				time.Sleep(time.Duration(rand.Intn(100)+50) * time.Millisecond)

				url := domain + p
				content, err := fetchFile(client, url)
				if err == nil {
					fileType := "json"
					if strings.HasSuffix(p, "yarn.lock") {
						fileType = "yarn"
					}
					mu.Lock()
					foundFiles = append(foundFiles, DiscoveredFile{
						URL:     url,
						Content: content,
						Type:    fileType,
					})
					mu.Unlock()
				} else if log != nil {
					log("[DEBUG] Failed to fetch %s: %v", url, err)
				}
			}(path)
		}
		wg.Wait()
	}

	return foundFiles, nil
}

func fetchFile(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}
