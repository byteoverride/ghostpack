package main

import (
	"fmt"
	"net/http"
	"strings"
)

// AnalysisResult holds the result of a package check
type AnalysisResult struct {
	PackageName string
	Status      string // "SAFE", "VULNERABLE", "ERROR"
	IsScoped    bool
}

// CheckPackage checks if a package exists on the public NPM registry
func CheckPackage(client *http.Client, pkgName string) AnalysisResult {
	url := fmt.Sprintf("https://registry.npmjs.org/%s", pkgName)
	isScoped := strings.HasPrefix(pkgName, "@")

	resp, err := client.Get(url)
	if err != nil {
		return AnalysisResult{PackageName: pkgName, Status: "ERROR", IsScoped: isScoped}
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		return AnalysisResult{PackageName: pkgName, Status: "VULNERABLE", IsScoped: isScoped}
	} else if resp.StatusCode == 200 {
		return AnalysisResult{PackageName: pkgName, Status: "SAFE", IsScoped: isScoped}
	}

	return AnalysisResult{PackageName: pkgName, Status: "UNKNOWN", IsScoped: isScoped}
}
