package main

import (
	"bufio"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type PyPIEcosystem struct{}

func (p *PyPIEcosystem) Name() string { return "pypi" }

func (p *PyPIEcosystem) DiscoveryPaths() []string {
	return []string{
		"/requirements.txt",
		"/requirements-dev.txt",
		"/requirements/base.txt",
		"/requirements/dev.txt",
		"/requirements/prod.txt",
		"/Pipfile",
		"/pyproject.toml",
		"/setup.cfg",
	}
}

func (p *PyPIEcosystem) FallbackPaths() []string {
	return []string{
		"/setup.py",
	}
}

func (p *PyPIEcosystem) ConfigFiles() []string {
	return []string{
		"/pip.conf",
		"/.pypirc",
	}
}

func (p *PyPIEcosystem) FileType(path string) string {
	switch {
	case strings.HasSuffix(path, ".txt"):
		return "requirements"
	case strings.HasSuffix(path, "Pipfile"):
		return "pipfile"
	case strings.HasSuffix(path, ".toml"):
		return "toml"
	case strings.HasSuffix(path, ".cfg"):
		return "setupcfg"
	case strings.HasSuffix(path, ".py"):
		return "setuppy"
	case strings.HasSuffix(path, ".pypirc") || strings.HasSuffix(path, "pip.conf"):
		return "config"
	default:
		return "text"
	}
}

func (p *PyPIEcosystem) ParseFile(filePath string, content []byte) ([]string, error) {
	ft := p.FileType(filePath)
	switch ft {
	case "requirements":
		return parseRequirementsTxt(content)
	case "pipfile":
		return parsePipfile(content)
	case "toml":
		return parsePyprojectToml(content)
	case "setupcfg":
		return parseSetupCfg(content)
	case "setuppy":
		return parseSetupPy(content)
	default:
		return nil, fmt.Errorf("unsupported Python file type: %s", ft)
	}
}

func (p *PyPIEcosystem) ParseConfig(content []byte) []RegistryInfo {
	return parsePyPIConfig(content)
}

func (p *PyPIEcosystem) CheckPackage(client *http.Client, pkgName string) AnalysisResult {
	normalized := normalizePyPIName(pkgName)
	url := fmt.Sprintf("https://pypi.org/pypi/%s/json", normalized)
	isScoped := false

	resp, err := client.Get(url)
	if err != nil {
		return AnalysisResult{PackageName: pkgName, Status: "ERROR", IsScoped: isScoped}
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == 200:
		return AnalysisResult{PackageName: pkgName, Status: "SAFE", IsScoped: isScoped}
	case resp.StatusCode == 404:
		return AnalysisResult{PackageName: pkgName, Status: "VULNERABLE", IsScoped: isScoped}
	case resp.StatusCode == 429:
		return AnalysisResult{PackageName: pkgName, Status: "RATE_LIMITED", IsScoped: isScoped}
	case resp.StatusCode >= 500:
		return AnalysisResult{PackageName: pkgName, Status: "SERVER_ERROR", IsScoped: isScoped}
	default:
		return AnalysisResult{PackageName: pkgName, Status: "UNKNOWN", IsScoped: isScoped}
	}
}

func normalizePyPIName(name string) string {
	name = strings.ToLower(name)
	name = strings.ReplaceAll(name, "-", "_")
	name = strings.ReplaceAll(name, ".", "_")
	return name
}

var requirementsRe = regexp.MustCompile(`^([a-zA-Z0-9._-]+)`)

func parseRequirementsTxt(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var packages []string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		match := requirementsRe.FindStringSubmatch(line)
		if len(match) > 1 {
			packages = append(packages, match[1])
		}
	}

	return Deduplicate(packages), nil
}

var pipfilePkgRe = regexp.MustCompile(`^"?([a-zA-Z0-9._-]+)"?\s*=`)

func parsePipfile(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var packages []string
	inPackages := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if line == "[packages]" || line == "[dev-packages]" {
			inPackages = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			inPackages = false
			continue
		}

		if inPackages {
			match := pipfilePkgRe.FindStringSubmatch(line)
			if len(match) > 1 {
				packages = append(packages, match[1])
			}
		}
	}

	return Deduplicate(packages), nil
}

var tomlDepRe = regexp.MustCompile(`^([a-zA-Z0-9._-]+)`)

func parsePyprojectToml(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var packages []string
	inArray := false
	inDepSection := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Section headers
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inArray = false
			section := strings.Trim(line, "[]")
			inDepSection = strings.Contains(section, "dependencies") || strings.Contains(section, "requires")
			continue
		}

		// Array start: `dependencies = [` or `dev = [`
		if strings.Contains(line, "= [") || strings.Contains(line, "=[") {
			key := strings.TrimSpace(strings.SplitN(line, "=", 2)[0])
			isDep := key == "dependencies" || strings.HasSuffix(key, "-dependencies") ||
				strings.Contains(key, "require") || strings.Contains(key, "deps")
			if isDep || inDepSection {
				inArray = true
				continue
			}
		}

		if line == "]" {
			inArray = false
			continue
		}

		if inArray {
			cleaned := strings.Trim(line, `",' `)
			if cleaned == "" || cleaned == "]" {
				continue
			}
			match := tomlDepRe.FindStringSubmatch(cleaned)
			if len(match) > 1 && match[1] != "" {
				packages = append(packages, match[1])
			}
		}
	}

	return Deduplicate(packages), nil
}

func parseSetupCfg(content []byte) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var packages []string
	inInstallRequires := false

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if trimmed == "install_requires =" || strings.HasPrefix(trimmed, "install_requires=") || strings.HasPrefix(trimmed, "install_requires =") {
			inInstallRequires = true
			continue
		}

		if inInstallRequires {
			if trimmed == "" || (!strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && trimmed != "") {
				inInstallRequires = false
				continue
			}
			match := requirementsRe.FindStringSubmatch(trimmed)
			if len(match) > 1 {
				packages = append(packages, match[1])
			}
		}
	}

	return Deduplicate(packages), nil
}

var setupPyRe = regexp.MustCompile(`['"]([a-zA-Z0-9._-]+)[^'"]*['"]`)

func parseSetupPy(content []byte) ([]string, error) {
	text := string(content)
	var packages []string

	// Find install_requires=[...] blocks
	idx := strings.Index(text, "install_requires")
	if idx == -1 {
		return nil, nil
	}

	start := strings.Index(text[idx:], "[")
	if start == -1 {
		return nil, nil
	}
	end := strings.Index(text[idx+start:], "]")
	if end == -1 {
		return nil, nil
	}

	block := text[idx+start : idx+start+end+1]
	matches := setupPyRe.FindAllStringSubmatch(block, -1)
	for _, m := range matches {
		if len(m) > 1 {
			packages = append(packages, m[1])
		}
	}

	return Deduplicate(packages), nil
}

func parsePyPIConfig(content []byte) []RegistryInfo {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	var registries []RegistryInfo

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if strings.HasPrefix(line, "index-url") || strings.HasPrefix(line, "extra-index-url") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				val := strings.TrimSpace(parts[1])
				if val != "" && !strings.Contains(val, "pypi.org") {
					registries = append(registries, RegistryInfo{URL: val, Source: strings.TrimSpace(parts[0])})
				}
			}
		}

		if strings.HasPrefix(line, "repository") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				val := strings.TrimSpace(parts[1])
				if val != "" {
					registries = append(registries, RegistryInfo{URL: val, Source: "pypirc-repository"})
				}
			}
		}
	}

	return registries
}
