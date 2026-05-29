package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type NPMEcosystem struct {
	RegistryURL string
}

func (n *NPMEcosystem) Name() string { return "npm" }

func (n *NPMEcosystem) DiscoveryPaths() []string {
	return []string{
		"/package.json",
		"/frontend/package.json",
		"/static/package.json",
		"/assets/package.json",
		"/public/package.json",
		"/app/package.json",
		"/build/package.json",
		"/dist/package.json",
	}
}

func (n *NPMEcosystem) FallbackPaths() []string {
	return []string{
		"/package-lock.json",
		"/yarn.lock",
	}
}

func (n *NPMEcosystem) ConfigFiles() []string {
	return []string{
		"/.npmrc",
		"/app/.npmrc",
		"/frontend/.npmrc",
	}
}

func (n *NPMEcosystem) FileType(path string) string {
	if strings.HasSuffix(path, "yarn.lock") {
		return "yarn"
	}
	if strings.HasSuffix(path, "package-lock.json") {
		return "lockjson"
	}
	if strings.HasSuffix(path, ".npmrc") {
		return "npmrc"
	}
	return "json"
}

func (n *NPMEcosystem) ParseFile(filePath string, content []byte) ([]string, error) {
	ft := n.FileType(filePath)
	switch ft {
	case "json":
		return parseNPMPackageJSON(content)
	case "lockjson":
		return parseNPMPackageLockJSON(content)
	case "yarn":
		return parseNPMYarnLock(content)
	default:
		return nil, fmt.Errorf("unsupported file type: %s", ft)
	}
}

func (n *NPMEcosystem) ParseConfig(content []byte) []RegistryInfo {
	return ParseNpmrc(content)
}

func (n *NPMEcosystem) CheckPackage(client *http.Client, pkgName string) AnalysisResult {
	regURL := n.RegistryURL
	if regURL == "" {
		regURL = DefaultRegistryURL
	}
	url := fmt.Sprintf("%s/%s", regURL, pkgName)
	isScoped := strings.HasPrefix(pkgName, "@")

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

// NPM-specific parsers

type npmPackageJSON struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	BundledDependencies  []string          `json:"bundledDependencies"`
	BundleDependencies   []string          `json:"bundleDependencies"`
}

func parseNPMPackageJSON(content []byte) ([]string, error) {
	var pkg npmPackageJSON
	if err := json.Unmarshal(content, &pkg); err != nil {
		return nil, err
	}

	var packages []string
	for k := range pkg.Dependencies {
		packages = append(packages, k)
	}
	for k := range pkg.DevDependencies {
		packages = append(packages, k)
	}
	for k := range pkg.PeerDependencies {
		packages = append(packages, k)
	}
	for k := range pkg.OptionalDependencies {
		packages = append(packages, k)
	}
	packages = append(packages, pkg.BundledDependencies...)
	packages = append(packages, pkg.BundleDependencies...)

	return Deduplicate(packages), nil
}

func parseNPMPackageLockJSON(content []byte) ([]string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(content, &raw); err != nil {
		return nil, err
	}

	var packages []string

	if packagesRaw, ok := raw["packages"]; ok {
		var pkgMap map[string]json.RawMessage
		if err := json.Unmarshal(packagesRaw, &pkgMap); err == nil {
			for path := range pkgMap {
				if path == "" {
					continue
				}
				name := extractPackageNameFromNodeModulesPath(path)
				if name != "" {
					packages = append(packages, name)
				}
			}
		}
	}

	if depsRaw, ok := raw["dependencies"]; ok {
		var depsMap map[string]json.RawMessage
		if err := json.Unmarshal(depsRaw, &depsMap); err == nil {
			for name := range depsMap {
				packages = append(packages, name)
			}
		}
	}

	return Deduplicate(packages), nil
}

func extractPackageNameFromNodeModulesPath(path string) string {
	const prefix = "node_modules/"
	idx := strings.LastIndex(path, prefix)
	if idx == -1 {
		return ""
	}
	name := path[idx+len(prefix):]
	if name == "" {
		return ""
	}
	if strings.HasPrefix(name, "@") && !strings.Contains(name, "/") {
		return ""
	}
	return name
}

var npmYarnLockRe = regexp.MustCompile(`^"?(@[a-zA-Z0-9._\-]+/[a-zA-Z0-9._\-]+|[a-zA-Z0-9._\-]+)@`)

func parseNPMYarnLock(content []byte) ([]string, error) {
	lines := strings.Split(string(content), "\n")
	var packages []string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		match := npmYarnLockRe.FindStringSubmatch(line)
		if len(match) > 1 {
			packages = append(packages, match[1])
		}
	}

	return Deduplicate(packages), nil
}
