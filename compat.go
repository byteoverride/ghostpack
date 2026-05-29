package main

import (
	"math/rand"
	"net/http"
	"sync"
	"time"
)

// Backward-compatible functions used by tests.

func ParsePackageJSON(content []byte) ([]string, error) {
	return parseNPMPackageJSON(content)
}

func ParsePackageLockJSON(content []byte) ([]string, error) {
	return parseNPMPackageLockJSON(content)
}

func ParseYarnLock(content []byte) ([]string, error) {
	return parseNPMYarnLock(content)
}

func CheckPackage(client *http.Client, pkgName string) AnalysisResult {
	eco := &NPMEcosystem{RegistryURL: registryURL}
	return eco.CheckPackage(client, pkgName)
}

type DiscoveredFile struct {
	URL     string
	Content []byte
	Type    string
}

func ProbeDomain(domain string, client *http.Client, log LogFunc) ([]DiscoveredFile, error) {
	eco := &NPMEcosystem{RegistryURL: registryURL}
	baseURL := normalizeDomain(domain)

	var foundFiles []DiscoveredFile
	var mu sync.Mutex
	var wg sync.WaitGroup

	probe := func(paths []string) {
		for _, path := range paths {
			wg.Add(1)
			go func(p string) {
				defer wg.Done()
				time.Sleep(time.Duration(rand.Intn(100)+50) * time.Millisecond)
				fullURL := baseURL + p
				ft := eco.FileType(p)
				content, err := fetchFile(client, fullURL, ft)
				if err == nil {
					mu.Lock()
					foundFiles = append(foundFiles, DiscoveredFile{URL: fullURL, Content: content, Type: ft})
					mu.Unlock()
				} else if log != nil {
					log("[DEBUG] Failed to fetch %s: %v", fullURL, err)
				}
			}(path)
		}
		wg.Wait()
	}

	probe(eco.DiscoveryPaths())

	hasDepFile := false
	for _, f := range foundFiles {
		if f.Type != "npmrc" {
			hasDepFile = true
			break
		}
	}

	if !hasDepFile {
		probe(eco.FallbackPaths())
	}

	// Filter out npmrc from "found files" for config purposes
	configPaths := eco.ConfigFiles()
	for _, cp := range configPaths {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			time.Sleep(time.Duration(rand.Intn(100)+50) * time.Millisecond)
			fullURL := baseURL + p
			content, err := fetchFile(client, fullURL, "npmrc")
			if err == nil {
				mu.Lock()
				foundFiles = append(foundFiles, DiscoveredFile{URL: fullURL, Content: content, Type: "npmrc"})
				mu.Unlock()
			}
		}(cp)
	}
	wg.Wait()

	return foundFiles, nil
}
