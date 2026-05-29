package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxFileSize = 10 * 1024 * 1024 // 10 MB

type LogFunc func(string, ...interface{})

var schemePreference = ""

func normalizeDomain(domain string) string {
	if strings.HasPrefix(domain, "http") {
		return strings.TrimRight(domain, "/")
	}
	switch schemePreference {
	case "https":
		return "https://" + strings.TrimRight(domain, "/")
	default:
		return "http://" + strings.TrimRight(domain, "/")
	}
}

func fetchFile(client *http.Client, url string, expectedType string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	ct := resp.Header.Get("Content-Type")
	if ct != "" && !isAcceptableContentType(ct, expectedType) {
		return nil, fmt.Errorf("unexpected content-type: %s", ct)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFileSize))
	if err != nil {
		return nil, err
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty response body")
	}

	if expectedType == "json" || expectedType == "lockjson" {
		if trimmed[0] != '{' {
			return nil, fmt.Errorf("content does not look like JSON (starts with %q)", string(trimmed[:1]))
		}
	}

	return body, nil
}

func isAcceptableContentType(ct string, fileType string) bool {
	ct = strings.ToLower(ct)
	if strings.Contains(ct, "text/html") {
		return false
	}
	if strings.Contains(ct, "application/json") || strings.Contains(ct, "text/plain") || strings.Contains(ct, "application/octet-stream") {
		return true
	}
	if fileType == "yarn" && strings.Contains(ct, "text/") {
		return true
	}
	if fileType == "npmrc" || fileType == "text" || fileType == "config" {
		if strings.Contains(ct, "text/") || strings.Contains(ct, "application/octet-stream") {
			return true
		}
	}
	return false
}
