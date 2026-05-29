package main

const DefaultRegistryURL = "https://registry.npmjs.org"

type AnalysisResult struct {
	PackageName string
	Status      string // "SAFE", "VULNERABLE", "RATE_LIMITED", "SERVER_ERROR", "ERROR", "UNKNOWN"
	IsScoped    bool
}

var registryURL = DefaultRegistryURL
