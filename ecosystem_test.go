package main

import (
	"net/http"
	"testing"
)

// PyPI Tests

func TestParseRequirementsTxt(t *testing.T) {
	content := []byte(`
# This is a comment
flask==2.0.0
requests>=2.28.0
-e git+https://github.com/example/repo.git
django~=4.2
boto3
# another comment
celery[redis]>=5.0
`)
	pkgs, err := parseRequirementsTxt(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"flask":    true,
		"requests": true,
		"django":   true,
		"boto3":    true,
		"celery":   true,
	}
	for _, p := range pkgs {
		if !expected[p] {
			t.Errorf("Unexpected package: %s", p)
		}
		delete(expected, p)
	}
	for p := range expected {
		t.Errorf("Missing package: %s", p)
	}
}

func TestParsePipfile(t *testing.T) {
	content := []byte(`
[packages]
flask = "*"
requests = ">=2.28"
django = {version = ">=4.2"}

[dev-packages]
pytest = "*"
black = ">=22.0"

[requires]
python_version = "3.11"
`)
	pkgs, err := parsePipfile(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"flask":    true,
		"requests": true,
		"django":   true,
		"pytest":   true,
		"black":    true,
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

func TestParsePyprojectToml(t *testing.T) {
	content := []byte(`
[project]
name = "my-app"
version = "1.0.0"
dependencies = [
    "flask>=2.0",
    "requests",
    "django~=4.2",
]

[project.optional-dependencies]
dev = [
    "pytest",
    "black",
]

[tool.poetry]
name = "my-app"
`)
	pkgs, err := parsePyprojectToml(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"flask":    true,
		"requests": true,
		"django":   true,
		"pytest":   true,
		"black":    true,
	}
	if len(pkgs) != len(expected) {
		t.Errorf("Expected %d packages, got %d: %v", len(expected), len(pkgs), pkgs)
	}
}

func TestParseSetupPy(t *testing.T) {
	content := []byte(`
from setuptools import setup

setup(
    name="my-app",
    install_requires=[
        'flask>=2.0',
        'requests',
        'django',
    ],
)
`)
	pkgs, err := parseSetupPy(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"flask":    true,
		"requests": true,
		"django":   true,
	}
	if len(pkgs) != len(expected) {
		t.Errorf("Expected %d packages, got %d: %v", len(expected), len(pkgs), pkgs)
	}
}

func TestPyPINormalization(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"Flask", "flask"},
		{"my-package", "my_package"},
		{"some.pkg", "some_pkg"},
		{"UPPER-Case.Name", "upper_case_name"},
	}
	for _, tc := range cases {
		got := normalizePyPIName(tc.input)
		if got != tc.want {
			t.Errorf("normalizePyPIName(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestPyPICheckPackage(t *testing.T) {
	eco := &PyPIEcosystem{}
	mock := func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/pypi/flask/json" {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
	}
	client := &http.Client{Transport: &MockTransport{RoundTripFunc: mock}}

	r1 := eco.CheckPackage(client, "flask")
	if r1.Status != "SAFE" {
		t.Errorf("Expected flask SAFE, got %s", r1.Status)
	}

	r2 := eco.CheckPackage(client, "internal-company-lib")
	if r2.Status != "VULNERABLE" {
		t.Errorf("Expected internal-company-lib VULNERABLE, got %s", r2.Status)
	}
}

// RubyGems Tests

func TestParseGemfile(t *testing.T) {
	content := []byte(`
source 'https://rubygems.org'
# comment
gem 'rails', '~> 7.0'
gem "puma", ">= 5.0"
gem 'bootsnap', require: false
`)
	pkgs, err := parseGemfile(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"rails":    true,
		"puma":     true,
		"bootsnap": true,
	}
	if len(pkgs) != len(expected) {
		t.Errorf("Expected %d packages, got %d: %v", len(expected), len(pkgs), pkgs)
	}
}

func TestParseGemfileLock(t *testing.T) {
	content := []byte(`
GEM
  remote: https://rubygems.org/
  specs:
    actioncable (7.0.8)
      actionpack (= 7.0.8)
    actionpack (7.0.8)
      rack (~> 2.2, >= 2.2.4)
    puma (6.4.0)
      nio4r (~> 2.0)
    rack (2.2.8)

PLATFORMS
  ruby

DEPENDENCIES
  puma (~> 6.0)
`)
	pkgs, err := parseGemfileLock(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"actioncable": true,
		"actionpack":  true,
		"puma":        true,
		"rack":        true,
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

func TestRubyGemsCheckPackage(t *testing.T) {
	eco := &RubyGemsEcosystem{}
	mock := func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/api/v1/gems/rails.json" {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
	}
	client := &http.Client{Transport: &MockTransport{RoundTripFunc: mock}}

	r1 := eco.CheckPackage(client, "rails")
	if r1.Status != "SAFE" {
		t.Errorf("Expected rails SAFE, got %s", r1.Status)
	}

	r2 := eco.CheckPackage(client, "internal-gem")
	if r2.Status != "VULNERABLE" {
		t.Errorf("Expected internal-gem VULNERABLE, got %s", r2.Status)
	}
}

// Go Module Tests

func TestParseGoMod(t *testing.T) {
	content := []byte(`
module github.com/example/myapp

go 1.21

require (
	github.com/gin-gonic/gin v1.9.1
	github.com/lib/pq v1.10.9
	golang.org/x/crypto v0.14.0
)

require (
	github.com/go-playground/validator/v10 v10.15.5 // indirect
)
`)
	pkgs, err := parseGoMod(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"github.com/gin-gonic/gin":                true,
		"github.com/lib/pq":                       true,
		"golang.org/x/crypto":                     true,
		"github.com/go-playground/validator/v10":   true,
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

func TestParseGoSum(t *testing.T) {
	content := []byte(`
github.com/gin-gonic/gin v1.9.1 h1:4idEAncQnU5cB7BeOkPtxjfCSye0AAm1R0RVIqFPSHw=
github.com/gin-gonic/gin v1.9.1/go.mod h1:hPrL/0KcuqOSECYgYWuahoLELA=
github.com/lib/pq v1.10.9 h1:YXG7RB+JIjhP29X+OtkiDnYaXQwpS4JEWq7dtCCRUEw=
github.com/lib/pq v1.10.9/go.mod h1:AlVN5x4E4T544tWzH6hKFbGRn7nbIS=
`)
	pkgs, err := parseGoSum(content)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	expected := map[string]bool{
		"github.com/gin-gonic/gin": true,
		"github.com/lib/pq":       true,
	}
	if len(pkgs) != len(expected) {
		t.Errorf("Expected %d packages, got %d: %v", len(expected), len(pkgs), pkgs)
	}
}

func TestGoModCheckPackage(t *testing.T) {
	eco := &GoModEcosystem{}
	mock := func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/github.com/gin-gonic/gin/@v/list" {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
	}
	client := &http.Client{Transport: &MockTransport{RoundTripFunc: mock}}

	r1 := eco.CheckPackage(client, "github.com/gin-gonic/gin")
	if r1.Status != "SAFE" {
		t.Errorf("Expected gin SAFE, got %s", r1.Status)
	}

	r2 := eco.CheckPackage(client, "internal.corp.com/pkg")
	if r2.Status != "VULNERABLE" {
		t.Errorf("Expected internal module VULNERABLE, got %s", r2.Status)
	}
}

// Ecosystem Interface Tests

func TestEcosystemFilter(t *testing.T) {
	all := DefaultEcosystems()
	if len(all) != 4 {
		t.Errorf("Expected 4 default ecosystems, got %d", len(all))
	}

	filtered := FilterEcosystems(all, []string{"npm", "pypi"})
	if len(filtered) != 2 {
		t.Errorf("Expected 2 filtered ecosystems, got %d", len(filtered))
	}

	names := make(map[string]bool)
	for _, e := range filtered {
		names[e.Name()] = true
	}
	if !names["npm"] || !names["pypi"] {
		t.Errorf("Expected npm and pypi, got %v", names)
	}
}

func TestEcosystemFilterEmpty(t *testing.T) {
	all := DefaultEcosystems()
	filtered := FilterEcosystems(all, nil)
	if len(filtered) != len(all) {
		t.Errorf("Expected all ecosystems when filter is nil, got %d", len(filtered))
	}
}
