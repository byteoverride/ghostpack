package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

type ScanResult struct {
	Domain      string `json:"domain"`
	FileURL     string `json:"file_url"`
	FileType    string `json:"file_type"`
	PackageName string `json:"package_name"`
	Status      string `json:"status"`
	IsScoped    bool   `json:"is_scoped"`
	Ecosystem   string `json:"ecosystem"`
}

type OutputFormat string

const (
	FormatText OutputFormat = "text"
	FormatJSON OutputFormat = "json"
	FormatJSONL OutputFormat = "jsonl"
	FormatCSV  OutputFormat = "csv"
)

type ResultWriter interface {
	WriteResult(result ScanResult) error
	WriteRegistryInfo(domain, fileURL, regURL, source string) error
	WriteFound(domain, fileURL string) error
	Flush() error
}

// TextWriter streams colored text output (original behavior)
type TextWriter struct {
	w              io.Writer
	mu             sync.Mutex
	vulnOnly       bool
	red, green, yellow, cyan func(a ...interface{}) string
}

func NewTextWriter(w io.Writer, vulnOnly bool, red, green, yellow, cyan func(a ...interface{}) string) *TextWriter {
	return &TextWriter{w: w, vulnOnly: vulnOnly, red: red, green: green, yellow: yellow, cyan: cyan}
}

func (t *TextWriter) WriteFound(domain, fileURL string) error {
	if t.vulnOnly {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := fmt.Fprintf(t.w, "%s %s | Found %s\n", t.green("[FOUND]"), domain, fileURL)
	return err
}

func (t *TextWriter) WriteResult(r ScanResult) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if r.Status == "VULNERABLE" {
		prefix := ""
		if r.IsScoped {
			prefix = t.red("[!!! SCOPED !!!] ") + " "
		}
		_, err := fmt.Fprintf(t.w, "%s%s %s | %s | Package: %s\n",
			prefix, t.red("[VULNERABLE]"), r.Domain, r.FileURL, t.red(r.PackageName))
		return err
	}

	if t.vulnOnly {
		return nil
	}

	if r.Status == "SAFE" && r.IsScoped {
		_, err := fmt.Fprintf(t.w, "%s %s | %s | Package: %s\n",
			t.green("[SAFE]"), r.Domain, r.FileURL, r.PackageName)
		return err
	}

	return nil
}

func (t *TextWriter) WriteRegistryInfo(domain, fileURL, regURL, source string) error {
	if t.vulnOnly {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := fmt.Fprintf(t.w, "%s %s | %s | Internal registry: %s (%s)\n",
		t.yellow("[REGISTRY]"), domain, fileURL, t.cyan(regURL), source)
	return err
}

func (t *TextWriter) Flush() error { return nil }

// JSONWriter buffers all results and writes JSON array at end
type JSONWriter struct {
	w       io.Writer
	mu      sync.Mutex
	results []ScanResult
	vulnOnly bool
}

func NewJSONWriter(w io.Writer, vulnOnly bool) *JSONWriter {
	return &JSONWriter{w: w, vulnOnly: vulnOnly}
}

func (j *JSONWriter) WriteFound(domain, fileURL string) error { return nil }

func (j *JSONWriter) WriteResult(r ScanResult) error {
	if j.vulnOnly && r.Status != "VULNERABLE" {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.results = append(j.results, r)
	return nil
}

func (j *JSONWriter) WriteRegistryInfo(domain, fileURL, regURL, source string) error {
	return nil
}

func (j *JSONWriter) Flush() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.results == nil {
		j.results = []ScanResult{}
	}
	enc := json.NewEncoder(j.w)
	enc.SetIndent("", "  ")
	return enc.Encode(j.results)
}

// JSONLWriter writes one JSON object per line (streaming)
type JSONLWriter struct {
	w  io.Writer
	mu sync.Mutex
	vulnOnly bool
}

func NewJSONLWriter(w io.Writer, vulnOnly bool) *JSONLWriter {
	return &JSONLWriter{w: w, vulnOnly: vulnOnly}
}

func (j *JSONLWriter) WriteFound(domain, fileURL string) error { return nil }

func (j *JSONLWriter) WriteResult(r ScanResult) error {
	if j.vulnOnly && r.Status != "VULNERABLE" {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(j.w, "%s\n", data)
	return err
}

func (j *JSONLWriter) WriteRegistryInfo(domain, fileURL, regURL, source string) error {
	return nil
}

func (j *JSONLWriter) Flush() error { return nil }

// CSVWriter writes CSV output
type CSVWriter struct {
	w        *csv.Writer
	mu       sync.Mutex
	started  bool
	vulnOnly bool
}

func NewCSVWriter(w io.Writer, vulnOnly bool) *CSVWriter {
	return &CSVWriter{w: csv.NewWriter(w), vulnOnly: vulnOnly}
}

func (c *CSVWriter) WriteFound(domain, fileURL string) error { return nil }

func (c *CSVWriter) WriteResult(r ScanResult) error {
	if c.vulnOnly && r.Status != "VULNERABLE" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.started {
		c.w.Write([]string{"Domain", "File URL", "File Type", "Package", "Status", "Scoped", "Ecosystem"})
		c.started = true
	}
	scoped := "false"
	if r.IsScoped {
		scoped = "true"
	}
	return c.w.Write([]string{r.Domain, r.FileURL, r.FileType, r.PackageName, r.Status, scoped, r.Ecosystem})
}

func (c *CSVWriter) WriteRegistryInfo(domain, fileURL, regURL, source string) error {
	return nil
}

func (c *CSVWriter) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.w.Flush()
	return c.w.Error()
}
