package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestGhostPackCore(t *testing.T) {
	mockRegistry := func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/@internal/secret-pkg" {
			return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
		}
		if req.URL.Path == "/react" {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
	}

	client := &http.Client{
		Transport: &MockTransport{RoundTripFunc: mockRegistry},
	}

	res1 := CheckPackage(client, "@internal/secret-pkg")
	if res1.Status != "VULNERABLE" {
		t.Errorf("Expected @internal/secret-pkg to be VULNERABLE, got %s", res1.Status)
	}

	res2 := CheckPackage(client, "react")
	if res2.Status != "SAFE" {
		t.Errorf("Expected react to be SAFE, got %s", res2.Status)
	}

	pkgJSON := `{"dependencies": {"react": "^17.0.0"}, "devDependencies": {"@internal/secret-pkg": "1.0.0"}}`
	pkgs, err := ParsePackageJSON([]byte(pkgJSON))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(pkgs) != 2 {
		t.Errorf("Expected 2 packages, found %d", len(pkgs))
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/package.json" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			w.Write([]byte(pkgJSON))
		} else {
			w.WriteHeader(404)
		}
	}))
	defer ts.Close()

	probeClient := &http.Client{}
	found, err := ProbeDomain(ts.URL, probeClient, nil)
	if err != nil {
		t.Fatalf("ProbeDomain failed: %v", err)
	}

	if len(found) == 0 {
		t.Fatal("Expected to find package.json, found nothing")
	}
	if found[0].Type != "json" {
		t.Errorf("Expected type json, got %s", found[0].Type)
	}
}

func TestProtocolDefault(t *testing.T) {
	var mu sync.Mutex
	var schemes []string
	mockTransport := func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		schemes = append(schemes, req.URL.Scheme)
		mu.Unlock()
		return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
	}

	client := &http.Client{
		Transport: &MockTransport{RoundTripFunc: mockTransport},
	}

	ProbeDomain("example.com", client, nil)

	mu.Lock()
	defer mu.Unlock()
	if len(schemes) == 0 {
		t.Fatal("No requests made")
	}
	for _, s := range schemes {
		if s != "http" {
			t.Errorf("Expected scheme http, got %s", s)
		}
	}
}

func TestParseAllDependencyTypes(t *testing.T) {
	content := []byte(`{
		"dependencies": {"react": "^18.0.0"},
		"devDependencies": {"jest": "^29.0.0"},
		"peerDependencies": {"react-dom": "^18.0.0"},
		"optionalDependencies": {"fsevents": "^2.3.0"},
		"bundledDependencies": ["internal-tool"]
	}`)

	pkgs, err := ParsePackageJSON(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"react":         true,
		"jest":          true,
		"react-dom":     true,
		"fsevents":      true,
		"internal-tool": true,
	}
	if len(pkgs) != len(expected) {
		t.Errorf("Expected %d packages, got %d: %v", len(expected), len(pkgs), pkgs)
	}
	for _, p := range pkgs {
		if !expected[p] {
			t.Errorf("Unexpected package: %s", p)
		}
	}
}

func TestParseYarnLockScoped(t *testing.T) {
	content := []byte(`
"@babel/core@^7.0.0":
  version "7.23.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.23.0.tgz"

"lodash_merge@^4.6.2":
  version "4.6.2"

"react@^18.0.0":
  version "18.2.0"
`)
	pkgs, err := ParseYarnLock(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"@babel/core":  true,
		"lodash_merge": true,
		"react":        true,
	}
	if len(pkgs) != len(expected) {
		t.Errorf("Expected %d packages, got %d: %v", len(expected), len(pkgs), pkgs)
	}
	for _, p := range pkgs {
		if !expected[p] {
			t.Errorf("Unexpected package: %s", p)
		}
	}
}

func TestParsePackageLockJSON(t *testing.T) {
	content := []byte(`{
		"name": "my-app",
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "my-app"},
			"node_modules/react": {"version": "18.2.0"},
			"node_modules/@internal/utils": {"version": "1.0.0"},
			"node_modules/lodash": {"version": "4.17.21"}
		}
	}`)

	pkgs, err := ParsePackageLockJSON(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"react":           true,
		"@internal/utils": true,
		"lodash":          true,
	}
	if len(pkgs) != len(expected) {
		t.Errorf("Expected %d packages, got %d: %v", len(expected), len(pkgs), pkgs)
	}
	for _, p := range pkgs {
		if !expected[p] {
			t.Errorf("Unexpected package: %s", p)
		}
	}
}

func TestParsePackageLockV1(t *testing.T) {
	content := []byte(`{
		"name": "my-app",
		"lockfileVersion": 1,
		"dependencies": {
			"react": {"version": "18.2.0", "resolved": "https://registry.npmjs.org/react/-/react-18.2.0.tgz"},
			"@scope/pkg": {"version": "1.0.0"}
		}
	}`)

	pkgs, err := ParsePackageLockJSON(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"react":      true,
		"@scope/pkg": true,
	}
	if len(pkgs) != len(expected) {
		t.Errorf("Expected %d packages, got %d: %v", len(expected), len(pkgs), pkgs)
	}
}

func TestFetchFileRejectsHTML(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		w.Write([]byte("<html><body>Not Found</body></html>"))
	}))
	defer ts.Close()

	client := &http.Client{}
	_, err := fetchFile(client, ts.URL+"/package.json", "json")
	if err == nil {
		t.Error("Expected error for HTML content-type, got nil")
	}
}

func TestFetchFileRejectsNonJSON(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		w.Write([]byte("This is not JSON at all"))
	}))
	defer ts.Close()

	client := &http.Client{}
	_, err := fetchFile(client, ts.URL+"/package.json", "json")
	if err == nil {
		t.Error("Expected error for non-JSON content, got nil")
	}
}

func TestFetchFileAcceptsValidJSON(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(`{"dependencies": {}}`))
	}))
	defer ts.Close()

	client := &http.Client{}
	body, err := fetchFile(client, ts.URL+"/package.json", "json")
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}
	if len(body) == 0 {
		t.Error("Expected non-empty body")
	}
}

func TestContentTypeValidation(t *testing.T) {
	cases := []struct {
		ct       string
		fileType string
		want     bool
	}{
		{"text/html; charset=utf-8", "json", false},
		{"application/json", "json", true},
		{"text/plain", "json", true},
		{"text/plain", "yarn", true},
		{"application/octet-stream", "json", true},
		{"text/yaml", "yarn", true},
		{"text/html", "yarn", false},
	}
	for _, tc := range cases {
		got := isAcceptableContentType(tc.ct, tc.fileType)
		if got != tc.want {
			t.Errorf("isAcceptableContentType(%q, %q) = %v, want %v", tc.ct, tc.fileType, got, tc.want)
		}
	}
}

func TestMalformedJSON(t *testing.T) {
	_, err := ParsePackageJSON([]byte(`{not valid json`))
	if err == nil {
		t.Error("Expected error for malformed JSON")
	}
}

func TestEmptyDependencies(t *testing.T) {
	content := []byte(`{}`)
	pkgs, err := ParsePackageJSON(content)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if len(pkgs) != 0 {
		t.Errorf("Expected 0 packages, got %d", len(pkgs))
	}
}

func TestDeduplication(t *testing.T) {
	input := []string{"react", "lodash", "react", "express", "lodash"}
	result := Deduplicate(input)
	if len(result) != 3 {
		t.Errorf("Expected 3 unique items, got %d: %v", len(result), result)
	}
}

func TestCheckPackageStatuses(t *testing.T) {
	cases := []struct {
		path   string
		pkg    string
		status int
		want   string
	}{
		{"/react", "react", 200, "SAFE"},
		{"/@internal/pkg", "@internal/pkg", 404, "VULNERABLE"},
		{"/unknown", "unknown", 500, "SERVER_ERROR"},
	}

	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s_%d", tc.pkg, tc.status), func(t *testing.T) {
			mock := func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Body: http.NoBody}, nil
			}
			client := &http.Client{Transport: &MockTransport{RoundTripFunc: mock}}
			result := CheckPackage(client, tc.pkg)
			if result.Status != tc.want {
				t.Errorf("CheckPackage(%q) status = %q, want %q", tc.pkg, result.Status, tc.want)
			}
			if tc.pkg[0] == '@' && !result.IsScoped {
				t.Errorf("Expected IsScoped=true for %q", tc.pkg)
			}
		})
	}
}

func TestDiscoveryFallback(t *testing.T) {
	yarnContent := `
"react@^18.0.0":
  version "18.2.0"
`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/yarn.lock" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			w.Write([]byte(yarnContent))
		} else {
			w.WriteHeader(404)
		}
	}))
	defer ts.Close()

	client := &http.Client{}
	found, err := ProbeDomain(ts.URL, client, nil)
	if err != nil {
		t.Fatalf("ProbeDomain failed: %v", err)
	}
	if len(found) == 0 {
		t.Fatal("Expected fallback to find yarn.lock")
	}
	if found[0].Type != "yarn" {
		t.Errorf("Expected type yarn, got %s", found[0].Type)
	}
}

type MockTransport struct {
	RoundTripFunc func(req *http.Request) (*http.Response, error)
}

func (m *MockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.RoundTripFunc(req)
}
