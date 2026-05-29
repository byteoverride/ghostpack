package main

import (
	"bufio"
	"strings"
)

type RegistryInfo struct {
	URL    string
	Source string
}

func ParseNpmrc(content []byte) []RegistryInfo {
	var registries []RegistryInfo
	scanner := bufio.NewScanner(strings.NewReader(string(content)))

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "registry=") || strings.HasPrefix(line, "registry =") {
			val := strings.TrimPrefix(line, "registry")
			val = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(val), "="))
			if val != "" && val != "https://registry.npmjs.org/" && val != "https://registry.npmjs.org" {
				registries = append(registries, RegistryInfo{URL: val, Source: "registry"})
			}
		}

		// Scoped registry: @scope:registry=https://...
		if strings.Contains(line, ":registry=") || strings.Contains(line, ":registry =") {
			parts := strings.SplitN(line, ":registry", 2)
			if len(parts) == 2 {
				scope := strings.TrimSpace(parts[0])
				val := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[1]), "="))
				if val != "" {
					registries = append(registries, RegistryInfo{
						URL:    val,
						Source: "scope:" + scope,
					})
				}
			}
		}
	}

	return registries
}
