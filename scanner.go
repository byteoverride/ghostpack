package main

import (
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Scanner struct {
	Ecosystems     []Ecosystem
	ScanClient     *http.Client
	AnalysisClient *http.Client
	Log            LogFunc
	RetryConfig    RetryConfig
	Stats          *ScanStats
	Writer         ResultWriter
}

func (s *Scanner) ScanDomain(domain string) {
	for _, eco := range s.Ecosystems {
		s.scanDomainForEcosystem(domain, eco)
	}
	s.Stats.addDomain()
}

func (s *Scanner) scanDomainForEcosystem(domain string, eco Ecosystem) {
	baseURL := normalizeDomain(domain)
	ecoName := eco.Name()

	foundFiles := s.probePathsConcurrently(baseURL, eco.DiscoveryPaths(), eco)

	if len(foundFiles) == 0 {
		foundFiles = s.probePathsConcurrently(baseURL, eco.FallbackPaths(), eco)
	}

	// Probe config files
	configFiles := s.probePathsConcurrently(baseURL, eco.ConfigFiles(), eco)
	for _, cf := range configFiles {
		registries := eco.ParseConfig(cf.Content)
		for _, reg := range registries {
			s.Writer.WriteRegistryInfo(domain, cf.URL, reg.URL, reg.Source)
		}
	}

	depFiles := 0
	analyzedPackages := make(map[string]bool)

	for _, file := range foundFiles {
		packages, err := eco.ParseFile(file.URL, file.Content)
		if err != nil {
			if s.Log != nil {
				s.Log("[WARN] Failed to parse %s: %v", file.URL, err)
			}
			continue
		}

		depFiles++
		s.Writer.WriteFound(domain, file.URL)

		for _, pkg := range packages {
			if analyzedPackages[pkg] {
				continue
			}
			analyzedPackages[pkg] = true

			result := checkWithRetry(s.AnalysisClient, eco, pkg, s.RetryConfig)
			s.Stats.addPackage(result.Status)

			s.Writer.WriteResult(ScanResult{
				Domain:      domain,
				FileURL:     file.URL,
				FileType:    file.URL, // the URL itself identifies the type
				PackageName: pkg,
				Status:      result.Status,
				IsScoped:    result.IsScoped,
				Ecosystem:   ecoName,
			})
		}
	}

	s.Stats.addFiles(depFiles)
}

type discoveredFile struct {
	URL     string
	Content []byte
}

func (s *Scanner) probePathsConcurrently(baseURL string, paths []string, eco Ecosystem) []discoveredFile {
	var found []discoveredFile
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, path := range paths {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()

			time.Sleep(time.Duration(rand.Intn(100)+50) * time.Millisecond)

			fullURL := baseURL + p

			ft := inferFetchType(eco, p)

			content, err := fetchFile(s.ScanClient, fullURL, ft)
			if err == nil {
				mu.Lock()
				found = append(found, discoveredFile{URL: fullURL, Content: content})
				mu.Unlock()
			} else if s.Log != nil {
				s.Log("[DEBUG] Failed to fetch %s: %v", fullURL, err)
			}
		}(path)
	}
	wg.Wait()

	return found
}

type fileTyper interface {
	FileType(path string) string
}

func inferFetchType(eco Ecosystem, path string) string {
	if ft, ok := eco.(fileTyper); ok {
		return ft.FileType(path)
	}
	switch {
	case strings.HasSuffix(path, ".json"):
		return "json"
	case strings.HasSuffix(path, ".lock"):
		return "text"
	case strings.HasSuffix(path, ".toml"), strings.HasSuffix(path, ".cfg"),
		strings.HasSuffix(path, ".txt"), strings.HasSuffix(path, ".py"),
		strings.HasSuffix(path, ".rb"), strings.HasSuffix(path, ".mod"),
		strings.HasSuffix(path, ".sum"):
		return "text"
	default:
		return "text"
	}
}

func checkWithRetry(client *http.Client, eco Ecosystem, pkg string, cfg RetryConfig) AnalysisResult {
	for attempt := 0; attempt <= cfg.MaxRetries; attempt++ {
		result := eco.CheckPackage(client, pkg)
		if result.Status != "RATE_LIMITED" && result.Status != "SERVER_ERROR" {
			return result
		}

		if attempt < cfg.MaxRetries {
			delay := cfg.BaseDelay * (1 << uint(attempt))
			if delay > cfg.MaxDelay {
				delay = cfg.MaxDelay
			}
			time.Sleep(delay)
		}
	}

	return AnalysisResult{
		PackageName: pkg,
		Status:      "ERROR",
		IsScoped:    len(pkg) > 0 && pkg[0] == '@',
	}
}
