package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"
)

type headerFlags []string

func (h *headerFlags) String() string {
	return fmt.Sprint(*h)
}

func (h *headerFlags) Set(value string) error {
	*h = append(*h, value)
	return nil
}

func main() {
	var headers headerFlags
	concurrency := flag.Int("w", 20, "Number of concurrent workers")
	singleTarget := flag.String("u", "", "Single target URL/Domain to scan")
	verbose := flag.Bool("v", false, "Enable verbose output")
	registry := flag.String("registry", DefaultRegistryURL, "NPM registry URL")
	scheme := flag.String("scheme", "", "Force URL scheme (http or https)")
	fileInput := flag.String("f", "", "Read domains from file")
	outputFile := flag.String("o", "", "Write output to file")
	jsonOutput := flag.Bool("json", false, "Output as JSON")
	jsonlOutput := flag.Bool("jsonl", false, "Output as JSON Lines")
	csvOutput := flag.Bool("csv", false, "Output as CSV")
	vulnOnly := flag.Bool("vulnerable-only", false, "Only show vulnerable packages")
	proxyURL := flag.String("proxy", "", "HTTP/SOCKS5 proxy URL")
	timeout := flag.Duration("timeout", 10*time.Second, "HTTP request timeout")
	ecosystemFlag := flag.String("ecosystem", "", "Comma-separated ecosystems to scan (default: all)")
	flag.Var(&headers, "H", "Custom header (can be used multiple times, e.g. -H 'Authorization: Token')")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: cat domains.txt | ghostpack [options]\n")
		fmt.Fprintf(os.Stderr, "       ghostpack -u https://target.com [options]\n")
		fmt.Fprintf(os.Stderr, "       ghostpack -f domains.txt [options]\n\n")
		fmt.Fprintf(os.Stderr, "GhostPack - Dependency Confusion Scanner\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  cat domains.txt | ghostpack -w 50 -H \"Cookie: session=123\"\n")
		fmt.Fprintf(os.Stderr, "  ghostpack -f domains.txt --json -o results.json\n")
		fmt.Fprintf(os.Stderr, "  ghostpack -u target.com --vulnerable-only\n")
		fmt.Fprintf(os.Stderr, "  ghostpack -f domains.txt --ecosystem npm,pypi\n")
	}

	flag.Parse()

	registryURL = strings.TrimRight(*registry, "/")
	schemePreference = *scheme

	domains := collectDomains(*singleTarget, *fileInput)
	if len(domains) == 0 {
		fmt.Fprintln(os.Stderr, "No domains provided.")
		os.Exit(1)
	}

	var outWriter *os.File
	if *outputFile != "" {
		f, err := os.Create(*outputFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error creating output file: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		outWriter = f
	} else {
		outWriter = os.Stdout
	}

	red := color.New(color.FgRed, color.Bold).SprintFunc()
	green := color.New(color.FgGreen).SprintFunc()
	yellow := color.New(color.FgYellow).SprintFunc()
	cyan := color.New(color.FgCyan).SprintFunc()

	var writer ResultWriter
	switch {
	case *jsonOutput:
		writer = NewJSONWriter(outWriter, *vulnOnly)
	case *jsonlOutput:
		writer = NewJSONLWriter(outWriter, *vulnOnly)
	case *csvOutput:
		writer = NewCSVWriter(outWriter, *vulnOnly)
	default:
		writer = NewTextWriter(outWriter, *vulnOnly, red, green, yellow, cyan)
	}

	// Build ecosystems
	ecosystems := DefaultEcosystems()
	if *ecosystemFlag != "" {
		names := strings.Split(*ecosystemFlag, ",")
		ecosystems = FilterEcosystems(ecosystems, names)
		if len(ecosystems) == 0 {
			fmt.Fprintf(os.Stderr, "No matching ecosystems for: %s\n", *ecosystemFlag)
			os.Exit(1)
		}
	}

	ecoNames := make([]string, len(ecosystems))
	for i, e := range ecosystems {
		ecoNames[i] = e.Name()
	}
	fmt.Fprintf(os.Stderr, "GhostPack started. Scanning %d domains with %d workers [%s]...\n",
		len(domains), *concurrency, strings.Join(ecoNames, ", "))

	baseTransport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
	}

	if *proxyURL != "" {
		pURL, err := url.Parse(*proxyURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid proxy URL: %v\n", err)
			os.Exit(1)
		}
		baseTransport.Proxy = http.ProxyURL(pURL)
	}

	analysisClient := &http.Client{
		Timeout:   *timeout,
		Transport: baseTransport,
	}

	scanTransport := &TransportWithHeaders{
		Wrapped: baseTransport,
		Headers: headers,
	}

	scanClient := &http.Client{
		Timeout:   *timeout,
		Transport: scanTransport,
	}

	var log LogFunc
	if *verbose {
		log = func(format string, a ...interface{}) {
			fmt.Fprintf(os.Stderr, format+"\n", a...)
		}
	}

	var stats ScanStats
	startTime := time.Now()

	scanner := &Scanner{
		Ecosystems:     ecosystems,
		ScanClient:     scanClient,
		AnalysisClient: analysisClient,
		Log:            log,
		RetryConfig:    DefaultRetryConfig,
		Stats:          &stats,
		Writer:         writer,
	}

	jobs := make(chan string, len(domains))
	var wg sync.WaitGroup

	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range jobs {
				scanner.ScanDomain(domain)
			}
		}()
	}

	for _, d := range domains {
		jobs <- d
	}
	close(jobs)

	wg.Wait()
	writer.Flush()

	elapsed := time.Since(startTime)
	fmt.Fprintf(os.Stderr, "\nScan complete: %d domains scanned, %d files found, %d packages checked\n",
		stats.Domains.Load(), stats.Files.Load(), stats.Packages.Load())
	fmt.Fprintf(os.Stderr, "  VULNERABLE: %d | SAFE: %d | ERROR: %d\n",
		stats.Vulnerable.Load(), stats.Safe.Load(), stats.Errors.Load())
	fmt.Fprintf(os.Stderr, "  Duration: %s\n", elapsed.Round(time.Millisecond))
}

func collectDomains(singleTarget, fileInput string) []string {
	var domains []string

	if singleTarget != "" {
		domains = append(domains, singleTarget)
	}

	if fileInput != "" {
		f, err := os.Open(fileInput)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading file %s: %v\n", fileInput, err)
			os.Exit(1)
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line != "" {
				domains = append(domains, line)
			}
		}
	}

	if singleTarget == "" && fileInput == "" {
		stat, _ := os.Stdin.Stat()
		if (stat.Mode() & os.ModeCharDevice) != 0 {
			flag.Usage()
			os.Exit(0)
		}
		s := bufio.NewScanner(os.Stdin)
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line != "" {
				domains = append(domains, line)
			}
		}
	}

	return domains
}

type ScanStats struct {
	Domains    atomic.Int64
	Files      atomic.Int64
	Packages   atomic.Int64
	Vulnerable atomic.Int64
	Safe       atomic.Int64
	Errors     atomic.Int64
}

func (s *ScanStats) addDomain()     { s.Domains.Add(1) }
func (s *ScanStats) addFiles(n int) { s.Files.Add(int64(n)) }
func (s *ScanStats) addPackage(status string) {
	s.Packages.Add(1)
	switch status {
	case "VULNERABLE":
		s.Vulnerable.Add(1)
	case "SAFE":
		s.Safe.Add(1)
	case "ERROR", "RATE_LIMITED", "SERVER_ERROR", "UNKNOWN":
		s.Errors.Add(1)
	}
}

type TransportWithHeaders struct {
	Wrapped http.RoundTripper
	Headers []string
}

func (t *TransportWithHeaders) RoundTrip(req *http.Request) (*http.Response, error) {
	r2 := new(http.Request)
	*r2 = *req
	r2.Header = make(http.Header, len(req.Header))
	for k, s := range req.Header {
		r2.Header[k] = append([]string(nil), s...)
	}

	for _, h := range t.Headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			r2.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
		}
	}

	return t.Wrapped.RoundTrip(r2)
}
