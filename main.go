package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"strings"

	"github.com/fatih/color"
)

// Array flags for multiple headers
type headerFlags []string

func (h *headerFlags) String() string {
	return fmt.Sprint(*h)
}

func (h *headerFlags) Set(value string) error {
	*h = append(*h, value)
	return nil
}

func main() {
	// CLI Flags
	var headers headerFlags
	concurrency := flag.Int("w", 20, "Number of concurrent workers")
	singleTarget := flag.String("u", "", "Single target URL/Domain to scan")
	verbose := flag.Bool("v", false, "Enable verbose output")
	flag.Var(&headers, "H", "Custom header (can be used multiple times, e.g. -H 'Authorization: Token')")

	// Custom Usage
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: cat domains.txt | ghostpack [options]\n")
		fmt.Fprintf(os.Stderr, "       ghostpack -u https://target.com [options]\n\n")
		fmt.Fprintf(os.Stderr, "GhostPack - Dependency Confusion Scanner\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExample:\n")
		fmt.Fprintf(os.Stderr, "  cat domains.txt | ghostpack -w 50 -H \"Cookie: session=123\"\n")
	}

	flag.Parse()

	// Input reading
	var domains []string

	if *singleTarget != "" {
		domains = append(domains, *singleTarget)
	} else {
		stat, _ := os.Stdin.Stat()
		if (stat.Mode() & os.ModeCharDevice) != 0 {
			// Stdin is a terminal, meaning no input piped and no -u flag
			flag.Usage()
			os.Exit(0)
		}

		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := scanner.Text()
			if line != "" {
				domains = append(domains, line)
			}
		}
	}

	if len(domains) == 0 {
		fmt.Println("No domains provided.")
		os.Exit(1)
	}

	// Output styling
	red := color.New(color.FgRed, color.Bold).SprintFunc()
	green := color.New(color.FgGreen).SprintFunc()
	yellow := color.New(color.FgYellow).SprintFunc()
	cyan := color.New(color.FgCyan).SprintFunc()

	fmt.Printf("GhostPack started. Scanning %d domains with %d workers...\n", len(domains), *concurrency)

	// HTTP Clients setup
	baseTransport := http.DefaultTransport

	// Global semaphore
	sem := make(chan struct{}, *concurrency)

	// Transport with Semaphore logic
	semTransport := &TransportWithSemaphore{
		Wrapped: baseTransport,
		Sem:     sem,
	}

	// Analysis Client (Clean, for NPM registry)
	analysisClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: semTransport,
	}

	// Scan Client (With Headers, for target domains)
	// We need another wrapper for headers? Or just use a Transport that adds headers AND uses the semaphore.
	// Order: Client -> HeaderTransport -> SemaphoreTransport -> Network
	// This way headers are added, then we wait for semaphore.

	scanTransport := &TransportWithHeaders{
		Wrapped: semTransport, // Chain: Headers -> Semaphore -> Base
		Headers: headers,
	}

	scanClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: scanTransport,
	}

	// Worker Pool
	domainChan := make(chan string, len(domains))
	for _, d := range domains {
		domainChan <- d
	}
	close(domainChan)

	var wg sync.WaitGroup

	// Logger
	var log LogFunc
	if *verbose {
		log = func(format string, a ...interface{}) {
			fmt.Printf(format+"\n", a...)
		}
	}

	// Launch workers
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range domainChan {
				processDomain(domain, scanClient, analysisClient, log, red, green, yellow, cyan)
			}
		}()
	}

	wg.Wait()
}

// TransportWithSemaphore limits concurrency
type TransportWithSemaphore struct {
	Wrapped http.RoundTripper
	Sem     chan struct{}
}

func (t *TransportWithSemaphore) RoundTrip(req *http.Request) (*http.Response, error) {
	t.Sem <- struct{}{}
	defer func() { <-t.Sem }()
	return t.Wrapped.RoundTrip(req)
}

// TransportWithHeaders adds custom headers
type TransportWithHeaders struct {
	Wrapped http.RoundTripper
	Headers []string
}

func (t *TransportWithHeaders) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone request to avoid data races or mutating original if retries happen (though here we build fresh requests)
	r2 := new(http.Request)
	*r2 = *req
	r2.Header = make(http.Header, len(req.Header))
	for k, s := range req.Header {
		r2.Header[k] = append([]string(nil), s...)
	}

	// Add custom headers
	for _, h := range t.Headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			r2.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
		}
	}

	return t.Wrapped.RoundTrip(r2)
}

func processDomain(domain string, scanClient, analysisClient *http.Client, log LogFunc, red, green, yellow, cyan func(a ...interface{}) string) {
	// Use scanClient for probing (sends headers)
	files, err := ProbeDomain(domain, scanClient, log)
	if err != nil {
		return
	}

	analyzedPackages := make(map[string]bool)

	for _, file := range files {
		var packages []string
		var parseErr error

		if file.Type == "json" {
			packages, parseErr = ParsePackageJSON(file.Content)
		} else if file.Type == "yarn" {
			packages, parseErr = ParseYarnLock(file.Content)
		}

		if parseErr != nil {
			continue
		}

		fmt.Printf("%s %s | Found %s\n", green("[FOUND]"), domain, file.URL)

		for _, pkg := range packages {
			// Deduplicate analysis per domain scan
			if active, exists := analyzedPackages[pkg]; exists && active {
				continue
			}
			analyzedPackages[pkg] = true

			// Use analysisClient for checking NPM (no headers)
			result := CheckPackage(analysisClient, pkg)

			if result.Status == "VULNERABLE" {
				prefix := ""
				if result.IsScoped {
					prefix = red("[!!! SCOPED !!!] ")
				}
				fmt.Printf("%s%s %s | %s | Package: %s\n",
					prefix,
					red("[VULNERABLE]"),
					domain,
					file.URL,
					red(pkg),
				)
			} else if result.Status == "SAFE" {
				if result.IsScoped {
					fmt.Printf("%s %s | %s | Package: %s\n",
						green("[SAFE]"),
						domain,
						file.URL,
						pkg,
					)
				}
			}
		}
	}
}
