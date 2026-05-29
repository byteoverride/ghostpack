package main

import (
	"bufio"
	"fmt"
	"net/http"
	"strings"
)

type GoModEcosystem struct{}

func (g *GoModEcosystem) Name() string { return "go" }

func (g *GoModEcosystem) DiscoveryPaths() []string {
	return []string{
		"/go.mod",
		"/go.sum",
	}
}

func (g *GoModEcosystem) FallbackPaths() []string { return nil }

func (g *GoModEcosystem) ConfigFiles() []string { return nil }

func (g *GoModEcosystem) FileType(path string) string {
	if strings.HasSuffix(path, "go.sum") {
		return "gosum"
	}
	return "gomod"
}

func (g *GoModEcosystem) ParseFile(filePath string, content []byte) ([]string, error) {
	ft := g.FileType(filePath)
	switch ft {
	case "gomod":
		return parseGoMod(content)
	case "gosum":
		return parseGoSum(content)
	default:
		return nil, fmt.Errorf("unsupported Go file type: %s", ft)
	}
}

func (g *GoModEcosystem) ParseConfig(content []byte) []RegistryInfo { return nil }

func (g *GoModEcosystem) CheckPackage(client *http.Client, modulePath string) AnalysisResult {
	// Go modules use proxy.golang.org to check existence
	url := fmt.Sprintf("https://proxy.golang.org/%s/@v/list", modulePath)

	resp, err := client.Get(url)
	if err != nil {
		return AnalysisResult{PackageName: modulePath, Status: "ERROR"}
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == 200:
		return AnalysisResult{PackageName: modulePath, Status: "SAFE"}
	case resp.StatusCode == 404 || resp.StatusCode == 410:
		return AnalysisResult{PackageName: modulePath, Status: "VULNERABLE"}
	case resp.StatusCode == 429:
		return AnalysisResult{PackageName: modulePath, Status: "RATE_LIMITED"}
	case resp.StatusCode >= 500:
		return AnalysisResult{PackageName: modulePath, Status: "SERVER_ERROR"}
	default:
		return AnalysisResult{PackageName: modulePath, Status: "UNKNOWN"}
	}
}

func parseGoMod(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var modules []string
	inRequire := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		// Single-line require: require module/path v1.2.3
		if strings.HasPrefix(line, "require ") && !strings.HasSuffix(line, "(") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				modules = append(modules, parts[1])
			}
			continue
		}

		// Multi-line require block
		if line == "require (" || strings.HasPrefix(line, "require (") {
			inRequire = true
			continue
		}

		if line == ")" {
			inRequire = false
			continue
		}

		if inRequire {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				modules = append(modules, parts[0])
			}
		}
	}

	return Deduplicate(modules), nil
}

func parseGoSum(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var modules []string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// Format: module/path v1.2.3 h1:hash=
		// or: module/path v1.2.3/go.mod h1:hash=
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			modules = append(modules, parts[0])
		}
	}

	return Deduplicate(modules), nil
}
