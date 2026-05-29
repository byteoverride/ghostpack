package main

import (
	"bufio"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type RubyGemsEcosystem struct{}

func (r *RubyGemsEcosystem) Name() string { return "rubygems" }

func (r *RubyGemsEcosystem) DiscoveryPaths() []string {
	return []string{
		"/Gemfile",
		"/Gemfile.lock",
	}
}

func (r *RubyGemsEcosystem) FallbackPaths() []string {
	return []string{
		"/gems.rb",
	}
}

func (r *RubyGemsEcosystem) ConfigFiles() []string { return nil }

func (r *RubyGemsEcosystem) FileType(path string) string {
	if strings.HasSuffix(path, ".lock") {
		return "gemlock"
	}
	return "gemfile"
}

func (r *RubyGemsEcosystem) ParseFile(filePath string, content []byte) ([]string, error) {
	ft := r.FileType(filePath)
	switch ft {
	case "gemfile":
		return parseGemfile(content)
	case "gemlock":
		return parseGemfileLock(content)
	default:
		return nil, fmt.Errorf("unsupported Ruby file type: %s", ft)
	}
}

func (r *RubyGemsEcosystem) ParseConfig(content []byte) []RegistryInfo { return nil }

func (r *RubyGemsEcosystem) CheckPackage(client *http.Client, pkgName string) AnalysisResult {
	url := fmt.Sprintf("https://rubygems.org/api/v1/gems/%s.json", pkgName)

	resp, err := client.Get(url)
	if err != nil {
		return AnalysisResult{PackageName: pkgName, Status: "ERROR"}
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == 200:
		return AnalysisResult{PackageName: pkgName, Status: "SAFE"}
	case resp.StatusCode == 404:
		return AnalysisResult{PackageName: pkgName, Status: "VULNERABLE"}
	case resp.StatusCode == 429:
		return AnalysisResult{PackageName: pkgName, Status: "RATE_LIMITED"}
	case resp.StatusCode >= 500:
		return AnalysisResult{PackageName: pkgName, Status: "SERVER_ERROR"}
	default:
		return AnalysisResult{PackageName: pkgName, Status: "UNKNOWN"}
	}
}

var gemRe = regexp.MustCompile(`^\s*gem\s+['"]([a-zA-Z0-9._-]+)['"]`)

func parseGemfile(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var packages []string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		match := gemRe.FindStringSubmatch(line)
		if len(match) > 1 {
			packages = append(packages, match[1])
		}
	}

	return Deduplicate(packages), nil
}

func parseGemfileLock(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var packages []string
	inSpecs := false

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if trimmed == "specs:" {
			inSpecs = true
			continue
		}

		if inSpecs {
			// Gem names are indented with exactly 4 spaces (top-level gems)
			if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "      ") {
				// "    gem-name (version)"
				parts := strings.Fields(trimmed)
				if len(parts) >= 1 {
					name := parts[0]
					if name != "" && !strings.HasPrefix(name, "(") {
						packages = append(packages, name)
					}
				}
			}

			// End of specs section
			if len(line) > 0 && line[0] != ' ' {
				inSpecs = false
			}
		}
	}

	return Deduplicate(packages), nil
}
