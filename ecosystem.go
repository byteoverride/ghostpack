package main

import "net/http"

type Ecosystem interface {
	Name() string
	DiscoveryPaths() []string
	FallbackPaths() []string
	ParseFile(filePath string, content []byte) ([]string, error)
	CheckPackage(client *http.Client, pkg string) AnalysisResult
	ConfigFiles() []string
	ParseConfig(content []byte) []RegistryInfo
}

func DefaultEcosystems() []Ecosystem {
	return []Ecosystem{
		&NPMEcosystem{RegistryURL: registryURL},
		&PyPIEcosystem{},
		&RubyGemsEcosystem{},
		&GoModEcosystem{},
	}
}

func FilterEcosystems(all []Ecosystem, names []string) []Ecosystem {
	if len(names) == 0 {
		return all
	}
	set := make(map[string]bool)
	for _, n := range names {
		set[n] = true
	}
	var filtered []Ecosystem
	for _, eco := range all {
		if set[eco.Name()] {
			filtered = append(filtered, eco)
		}
	}
	return filtered
}
