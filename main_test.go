package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBannerSaysGodir(t *testing.T) {
	if !strings.Contains(banner, "Godir") || strings.Contains(banner, "dirsearch v") {
		t.Fatalf("banner is wrong:\n%s", banner)
	}
}

func TestExpandWordlistExtensions(t *testing.T) {
	cfg := &Config{Extensions: "php,html", WordlistMax: 500000}
	out, err := expandWordlist([]string{"admin", "index.%EXT%", "login.php"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"admin": true, "index.php": true, "index.html": true, "login.php": true}
	if len(out) != len(want) {
		t.Fatalf("got %v", out)
	}
	for _, e := range out {
		if !want[e] {
			t.Fatalf("unexpected entry %q in %v", e, out)
		}
	}
}

func TestExpandForceAndExclude(t *testing.T) {
	cfg := &Config{Extensions: "php", ForceExt: true, ExcludeExt: "log", WordlistMax: 500000}
	out, err := expandWordlist([]string{"admin", "debug.log", "api/"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(out, ",")
	for _, want := range []string{"admin", "admin.php", "api/"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %v", want, out)
		}
	}
	if strings.Contains(joined, "debug.log") {
		t.Fatalf("excluded extension leaked: %v", out)
	}
}

func TestParseStatusAndSize(t *testing.T) {
	set, err := parseStatusSet("200,300-302,403")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{200, 300, 301, 302, 403} {
		if !set[code] {
			t.Fatalf("missing %d", code)
		}
	}
	if set[404] {
		t.Fatal("404 should not be in set")
	}
	for input, want := range map[string]int64{"0": 0, "512B": 512, "4KB": 4096, "2MB": 2 * 1024 * 1024} {
		got, err := parseSize(input)
		if err != nil || got != want {
			t.Fatalf("parseSize(%q) = %d, %v; want %d", input, got, err, want)
		}
	}
}

func testScanner(t *testing.T, entries []string) *Scanner {
	t.Helper()
	cfg := &Config{
		Threads: 10, Timeout: 5, Method: "GET", Retries: 0,
		RecursionStat: "200-399,401,403", SkipOnStatus: "429",
		ExcludeSubdirs: "%ff/,.;/,..;/,;/,./,../,%2e/,%2e%2e/",
		Quiet:          true, NoColor: true,
	}
	s, err := newScanner(cfg, entries)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScanTargetFindsPaths(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "admin panel here")
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin", http.StatusFound)
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "nope")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s := testScanner(t, []string{"admin", "login", ".env", "missing", "also-missing"})
	if err := s.scanTarget(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	results := s.sortedResults()
	if len(results) != 3 {
		t.Fatalf("want 3 results, got %d: %+v", len(results), results)
	}
	byPath := map[string]int{}
	for _, r := range results {
		byPath[r.Path] = r.Status
	}
	if byPath["/admin"] != 200 || byPath["/login"] != 302 || byPath["/.env"] != 403 {
		t.Fatalf("wrong results: %v", byPath)
	}
}

func TestWildcardCalibration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/real" {
			fmt.Fprint(w, "the one real page with different content length")
			return
		}
		fmt.Fprint(w, "soft 404 same body")
	}))
	defer srv.Close()

	s := testScanner(t, []string{"real", "fake1", "fake2", "fake3"})
	if err := s.scanTarget(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	results := s.sortedResults()
	if len(results) != 1 || results[0].Path != "/real" {
		t.Fatalf("calibration failed, got %+v", results)
	}
}

func TestRecursiveScan(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "api root")
	})
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "users list")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s := testScanner(t, []string{"api/", "users"})
	s.cfg.Recursive = true
	s.cfg.MaxDepth = 2
	if err := s.scanTarget(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, r := range s.sortedResults() {
		found[r.Path] = true
	}
	if !found["/api/"] || !found["/api/users"] {
		t.Fatalf("recursion missed paths: %v", found)
	}
}

func TestEmbeddedWordlistLoads(t *testing.T) {
	cfg := &Config{Extensions: "php", WordlistMax: 500000}
	entries, err := loadWordlist(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 9000 {
		t.Fatalf("embedded dicc.txt looks truncated: %d entries", len(entries))
	}
	cfg2 := &Config{Categories: "common", Extensions: "php", WordlistMax: 500000}
	catEntries, err := loadWordlist(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if len(catEntries) == 0 {
		t.Fatal("common category is empty")
	}
}

func TestReportsRender(t *testing.T) {
	results := []*Result{{URL: "http://x/admin", Path: "/admin", Status: 200, Size: 42}}
	for _, format := range []string{"simple", "plain", "json", "csv", "md", "xml", "html"} {
		out, err := renderReport(format, results)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !strings.Contains(string(out), "admin") {
			t.Fatalf("%s report missing result: %s", format, out)
		}
	}
}
