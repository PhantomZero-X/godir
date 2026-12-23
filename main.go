// Godir - a Go port of the dirsearch web path discovery tool.
//
// Original project: https://github.com/maurosoria/dirsearch
// Copyright (C) Mauro Soria and contributors.
// Licensed under the GNU General Public License v2.0 (see LICENSE).
//
// Use Godir only against systems you own or are explicitly authorized
// to test.
package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"html"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const version = "0.1.0"

const banner = `
   ____          _ _
  / ___| ___  __| (_)_ __
 | |  _ / _ \/ _` + "`" + ` | | '__|
 | |_| | (_) | (_| | | |
  \____|\___/ \__,_|_|_|   v` + version + `
        Godir - web path discovery (Go port of dirsearch)
`

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

type Config struct {
	URLs           multiFlag
	URLsFile       string
	Stdin          bool
	Wordlists      string
	Categories     string
	WordlistMax    int
	Extensions     string
	ForceExt       bool
	OverwriteExt   bool
	ExcludeExt     string
	Prefixes       string
	Suffixes       string
	Upper          bool
	Lower          bool
	Capital        bool
	Threads        int
	Recursive      bool
	DeepRecursive  bool
	ForceRecursive bool
	MaxDepth       int
	RecursionStat  string
	Subdirs        string
	ExcludeSubdirs string
	IncludeStatus  string
	ExcludeStatus  string
	ExcludeSizes   string
	ExcludeTexts   multiFlag
	ExcludeRegex   string
	ExcludeRedir   string
	MinSize        string
	MaxSize        string
	SkipOnStatus   string
	MaxTime        int
	Method         string
	Data           string
	DataFile       string
	Headers        multiFlag
	HeadersFile    string
	Follow         bool
	RandomAgent    bool
	Auth           string
	AuthType       string
	UserAgent      string
	Cookie         string
	Timeout        float64
	Delay          float64
	Proxies        multiFlag
	ProxiesFile    string
	ProxyAuth      string
	Tor            bool
	Scheme         string
	MaxRate        int
	Retries        int
	Insecure       bool
	Crawl          bool
	FindBackup     bool
	FullURL        bool
	NoColor        bool
	Quiet          bool
	Verbose        bool
	NoCalibration  bool
	OutputFormats  string
	OutputFile     string
	SaveResponse   string
	Version        bool

	// Recognized upstream flags that are not ported yet. They fail loudly
	// instead of pretending to work.
	CIDR        string
	RawFile     string
	NmapReport  string
	SessionFile string
	MySQLURL    string
	PostgresURL string
}

func parseFlags(args []string) (*Config, error) {
	// Accept dirsearch-style -hh as --help-all (same help).
	for i, a := range args {
		if a == "-hh" {
			args[i] = "-h"
		}
	}
	cfg := &Config{}
	fs := flag.NewFlagSet("godir", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, banner)
		fmt.Fprintln(os.Stderr, "Usage: godir -u URL [-e php,html,js] [options]")
		fmt.Fprintln(os.Stderr, "       godir -u https://target -r -R 3 -t 50 -o report.json -O json")
		fmt.Fprintln(os.Stderr, "\nOptions:")
		fs.PrintDefaults()
	}

	fs.Var(&cfg.URLs, "u", "Target URL (repeatable)")
	fs.Var(&cfg.URLs, "url", "Target URL (repeatable)")
	fs.StringVar(&cfg.URLsFile, "l", "", "URL list file")
	fs.StringVar(&cfg.URLsFile, "urls-file", "", "URL list file")
	fs.BoolVar(&cfg.Stdin, "stdin", false, "Read target URL(s) from STDIN")
	fs.StringVar(&cfg.Wordlists, "w", "", "Wordlist files/directories, comma-separated (default: embedded dicc.txt)")
	fs.StringVar(&cfg.Wordlists, "wordlists", "", "Wordlist files/directories, comma-separated")
	fs.StringVar(&cfg.Categories, "wordlist-categories", "", "Embedded categories, comma-separated (e.g. common,conf,web,php/wordpress; 'all' for everything)")
	fs.IntVar(&cfg.WordlistMax, "wordlist-max-size", 500000, "Maximum generated wordlist entries before aborting")
	fs.StringVar(&cfg.Extensions, "e", "", "Extensions, comma-separated (e.g. php,asp); '*' for common extensions; default php,asp,aspx,jsp,html,htm")
	fs.StringVar(&cfg.Extensions, "extensions", "", "Extensions, comma-separated")
	fs.BoolVar(&cfg.ForceExt, "f", false, "Add extensions to the end of every wordlist entry")
	fs.BoolVar(&cfg.ForceExt, "force-extensions", false, "Add extensions to the end of every wordlist entry")
	fs.BoolVar(&cfg.OverwriteExt, "overwrite-extensions", false, "Overwrite existing extensions in the wordlist with -e extensions")
	fs.StringVar(&cfg.ExcludeExt, "exclude-extensions", "", "Exclude entries with these extensions, comma-separated")
	fs.StringVar(&cfg.Prefixes, "prefixes", "", "Add custom prefixes to all wordlist entries, comma-separated")
	fs.StringVar(&cfg.Suffixes, "suffixes", "", "Add custom suffixes to all wordlist entries, comma-separated")
	fs.BoolVar(&cfg.Upper, "U", false, "Uppercase wordlist")
	fs.BoolVar(&cfg.Upper, "uppercase", false, "Uppercase wordlist")
	fs.BoolVar(&cfg.Lower, "L", false, "Lowercase wordlist")
	fs.BoolVar(&cfg.Lower, "lowercase", false, "Lowercase wordlist")
	fs.BoolVar(&cfg.Capital, "C", false, "Capitalize wordlist")
	fs.BoolVar(&cfg.Capital, "capital", false, "Capitalize wordlist")

	fs.IntVar(&cfg.Threads, "t", 25, "Number of threads")
	fs.IntVar(&cfg.Threads, "threads", 25, "Number of threads")
	fs.BoolVar(&cfg.Recursive, "r", false, "Brute-force recursively")
	fs.BoolVar(&cfg.Recursive, "recursive", false, "Brute-force recursively")
	fs.BoolVar(&cfg.DeepRecursive, "deep-recursive", false, "Recursive scan on every directory depth of found paths")
	fs.BoolVar(&cfg.ForceRecursive, "force-recursive", false, "Recursive scan for every found path, not only directories")
	fs.IntVar(&cfg.MaxDepth, "R", 0, "Maximum recursion depth (0 = unlimited)")
	fs.IntVar(&cfg.MaxDepth, "max-recursion-depth", 0, "Maximum recursion depth (0 = unlimited)")
	fs.StringVar(&cfg.RecursionStat, "recursion-status", "200-399,401,403", "Status codes that trigger recursive scan")
	fs.StringVar(&cfg.Subdirs, "subdirs", "", "Scan these sub-directories of the target, comma-separated")
	fs.StringVar(&cfg.ExcludeSubdirs, "exclude-subdirs", "%ff/,.;/,..;/,;/,./,../,%2e/,%2e%2e/", "Exclude these subdirectories during recursive scan")
	fs.StringVar(&cfg.IncludeStatus, "i", "", "Include status codes, comma-separated, ranges ok (e.g. 200,300-399)")
	fs.StringVar(&cfg.IncludeStatus, "include-status", "", "Include status codes")
	fs.StringVar(&cfg.ExcludeStatus, "x", "", "Exclude status codes, comma-separated, ranges ok (default: 404)")
	fs.StringVar(&cfg.ExcludeStatus, "exclude-status", "", "Exclude status codes")
	fs.StringVar(&cfg.ExcludeSizes, "exclude-sizes", "", "Exclude responses by size, comma-separated (e.g. 0,0B,4KB)")
	fs.Var(&cfg.ExcludeTexts, "exclude-text", "Exclude responses containing this text (repeatable)")
	fs.StringVar(&cfg.ExcludeRegex, "exclude-regex", "", "Exclude responses matching this body regex")
	fs.StringVar(&cfg.ExcludeRedir, "exclude-redirect", "", "Exclude responses whose redirect URL matches this regex/text")
	fs.StringVar(&cfg.MinSize, "min-response-size", "", "Minimum response length (e.g. 1024,1KB)")
	fs.StringVar(&cfg.MaxSize, "max-response-size", "", "Maximum response length (e.g. 1024,1KB)")
	fs.StringVar(&cfg.SkipOnStatus, "skip-on-status", "429", "Skip target when hitting these status codes (0 disables)")
	fs.IntVar(&cfg.MaxTime, "max-time", 0, "Maximum runtime in seconds (0 = unlimited)")

	fs.StringVar(&cfg.Method, "m", "GET", "HTTP method")
	fs.StringVar(&cfg.Method, "http-method", "GET", "HTTP method")
	fs.StringVar(&cfg.Data, "d", "", "HTTP request data")
	fs.StringVar(&cfg.Data, "data", "", "HTTP request data")
	fs.StringVar(&cfg.DataFile, "data-file", "", "Read request body from file")
	fs.Var(&cfg.Headers, "H", "HTTP request header 'Name: Value' (repeatable)")
	fs.Var(&cfg.Headers, "header", "HTTP request header 'Name: Value' (repeatable)")
	fs.StringVar(&cfg.HeadersFile, "headers-file", "", "File containing HTTP request headers, one per line")
	fs.BoolVar(&cfg.Follow, "F", false, "Follow HTTP redirects")
	fs.BoolVar(&cfg.Follow, "follow-redirects", false, "Follow HTTP redirects")
	fs.BoolVar(&cfg.RandomAgent, "random-agent", false, "Choose a random User-Agent for each request")
	fs.StringVar(&cfg.Auth, "auth", "", "Authentication credential (user:password, or token for bearer)")
	fs.StringVar(&cfg.AuthType, "auth-type", "basic", "Authentication type: basic, bearer, jwt")
	fs.StringVar(&cfg.UserAgent, "user-agent", "", "Custom User-Agent")
	fs.StringVar(&cfg.Cookie, "cookie", "", "Cookie header value")

	fs.Float64Var(&cfg.Timeout, "timeout", 7.5, "Connection timeout in seconds")
	fs.Float64Var(&cfg.Delay, "delay", 0, "Delay between requests in seconds")
	fs.Var(&cfg.Proxies, "p", "Proxy URL http://, https:// or socks5:// (repeatable, rotated)")
	fs.Var(&cfg.Proxies, "proxy", "Proxy URL (repeatable, rotated)")
	fs.StringVar(&cfg.ProxiesFile, "proxies-file", "", "File containing proxy servers, one per line")
	fs.StringVar(&cfg.ProxyAuth, "proxy-auth", "", "Proxy authentication credential user:password")
	fs.BoolVar(&cfg.Tor, "tor", false, "Use Tor as proxy (socks5://127.0.0.1:9050)")
	fs.StringVar(&cfg.Scheme, "scheme", "", "Scheme to use when the URL has none (default: https, http for localhost)")
	fs.IntVar(&cfg.MaxRate, "max-rate", 0, "Maximum requests per second (0 = unlimited)")
	fs.IntVar(&cfg.Retries, "retries", 1, "Retries for failed requests")
	fs.BoolVar(&cfg.Insecure, "k", false, "Skip TLS certificate verification")
	fs.BoolVar(&cfg.Insecure, "insecure", false, "Skip TLS certificate verification")

	fs.BoolVar(&cfg.Crawl, "crawl", false, "Crawl found pages for new same-host paths and check them")
	fs.BoolVar(&cfg.FindBackup, "find-backup", false, "Look for backup files of discovered files")
	fs.BoolVar(&cfg.NoCalibration, "no-calibration", false, "Disable wildcard/soft-404 calibration probes")
	fs.BoolVar(&cfg.FullURL, "full-url", false, "Show full URLs in output")
	fs.BoolVar(&cfg.NoColor, "no-color", false, "No colored output")
	fs.BoolVar(&cfg.Quiet, "q", false, "Quiet mode (results only)")
	fs.BoolVar(&cfg.Quiet, "quiet-mode", false, "Quiet mode (results only)")
	fs.BoolVar(&cfg.Verbose, "v", false, "Verbose output with response time and content type")
	fs.BoolVar(&cfg.Verbose, "verbose", false, "Verbose output")
	fs.StringVar(&cfg.OutputFormats, "O", "", "Report formats, comma-separated (simple, plain, json, csv, md, xml, html)")
	fs.StringVar(&cfg.OutputFormats, "output-formats", "", "Report formats, comma-separated")
	fs.StringVar(&cfg.OutputFile, "o", "", "Output file location (supports {format} {extension} {host} {scheme} {port} {date} {datetime})")
	fs.StringVar(&cfg.OutputFile, "output-file", "", "Output file location")
	fs.StringVar(&cfg.SaveResponse, "save-response", "", "Save matched response bodies into this directory")
	fs.BoolVar(&cfg.Version, "version", false, "Show version and exit")

	fs.StringVar(&cfg.CIDR, "cidr", "", "NOT PORTED YET: target CIDR range")
	fs.StringVar(&cfg.RawFile, "raw", "", "NOT PORTED YET: raw HTTP request file")
	fs.StringVar(&cfg.NmapReport, "nmap-report", "", "NOT PORTED YET: nmap report file")
	fs.StringVar(&cfg.SessionFile, "s", "", "NOT PORTED YET: session file")
	fs.StringVar(&cfg.SessionFile, "session", "", "NOT PORTED YET: session file")
	fs.StringVar(&cfg.MySQLURL, "mysql-url", "", "NOT PORTED YET: MySQL output")
	fs.StringVar(&cfg.PostgresURL, "postgres-url", "", "NOT PORTED YET: PostgreSQL output")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	// Positional arguments are treated as target URLs too.
	cfg.URLs = append(cfg.URLs, fs.Args()...)
	return cfg, nil
}

func (cfg *Config) validate() error {
	for name, val := range map[string]string{
		"--cidr": cfg.CIDR, "--raw": cfg.RawFile, "--nmap-report": cfg.NmapReport,
		"--session": cfg.SessionFile, "--mysql-url": cfg.MySQLURL, "--postgres-url": cfg.PostgresURL,
	} {
		if val != "" {
			return fmt.Errorf("%s is not ported to Godir yet; refusing to fake it", name)
		}
	}
	if cfg.Threads < 1 {
		return fmt.Errorf("threads must be >= 1")
	}
	if cfg.Timeout <= 0 {
		return fmt.Errorf("timeout must be > 0")
	}
	if cfg.Delay < 0 || cfg.Retries < 0 || cfg.MaxRate < 0 || cfg.MaxDepth < 0 {
		return fmt.Errorf("delay/retries/max-rate/max-recursion-depth must be >= 0")
	}
	switch strings.ToLower(cfg.AuthType) {
	case "basic", "bearer", "jwt":
	default:
		return fmt.Errorf("auth-type %q is not ported yet (basic, bearer, jwt only)", cfg.AuthType)
	}
	if cfg.DataFile != "" {
		b, err := os.ReadFile(cfg.DataFile)
		if err != nil {
			return err
		}
		cfg.Data = string(b)
	}
	if cfg.HeadersFile != "" {
		lines, err := readLines(cfg.HeadersFile)
		if err != nil {
			return err
		}
		cfg.Headers = append(cfg.Headers, lines...)
	}
	if cfg.ProxiesFile != "" {
		lines, err := readLines(cfg.ProxiesFile)
		if err != nil {
			return err
		}
		cfg.Proxies = append(cfg.Proxies, lines...)
	}
	if cfg.Tor {
		cfg.Proxies = append(cfg.Proxies, "socks5://127.0.0.1:9050")
	}
	return nil
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

func (cfg *Config) targets() ([]string, error) {
	targets := []string(cfg.URLs)
	if cfg.URLsFile != "" {
		lines, err := readLines(cfg.URLsFile)
		if err != nil {
			return nil, err
		}
		targets = append(targets, lines...)
	}
	if cfg.Stdin {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			if line := strings.TrimSpace(sc.Text()); line != "" {
				targets = append(targets, line)
			}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	// Split comma-separated URLs, like dirsearch allows in some inputs.
	var out []string
	for _, t := range targets {
		for _, part := range strings.Split(t, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out, nil
}

func run(cfg *Config) error {
	if cfg.Version {
		fmt.Printf("Godir v%s\n", version)
		return nil
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	targets, err := cfg.targets()
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		fmt.Fprint(os.Stderr, banner)
		return fmt.Errorf("no target: pass -u URL, -l urls.txt, or --stdin (see -h)")
	}

	entries, err := loadWordlist(cfg)
	if err != nil {
		return err
	}
	scanner, err := newScanner(cfg, entries)
	if err != nil {
		return err
	}

	if !cfg.Quiet {
		fmt.Print(banner)
		fmt.Fprintf(os.Stderr, "[*] Godir v%s | targets: %d | wordlist entries: %d | threads: %d\n",
			version, len(targets), len(entries), cfg.Threads)
		fmt.Fprintln(os.Stderr, "[!] Only scan systems you own or are explicitly authorized to test.")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if cfg.MaxTime > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.MaxTime)*time.Second)
		defer cancel()
	}

	start := time.Now()
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		if err := scanner.scanTarget(ctx, target); err != nil {
			fmt.Fprintf(os.Stderr, "[!] %s: %v\n", target, err)
		}
	}
	results := scanner.sortedResults()
	if !cfg.Quiet {
		fmt.Fprintf(os.Stderr, "[*] Done in %s | %d requests | %d results\n",
			time.Since(start).Round(time.Millisecond), scanner.requests.Load(), len(results))
	}
	if cfg.SaveResponse != "" {
		if err := saveResponses(cfg.SaveResponse, results); err != nil {
			return err
		}
	}
	return writeReports(cfg, targets, results)
}

func saveResponses(dir string, results []*Result) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for i, r := range results {
		name := fmt.Sprintf("%04d_%d_%s", i, r.Status,
			strings.NewReplacer("/", "_", ":", "_", "?", "_", "&", "_").Replace(strings.TrimPrefix(r.Path, "/")))
		if name == fmt.Sprintf("%04d_%d_", i, r.Status) {
			name += "root"
		}
		if err := os.WriteFile(filepath.Join(dir, name), r.body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

var formatExt = map[string]string{
	"simple": "txt", "plain": "txt", "json": "json", "csv": "csv",
	"md": "md", "xml": "xml", "html": "html",
}

func writeReports(cfg *Config, targets []string, results []*Result) error {
	formats := splitCSV(cfg.OutputFormats)
	if len(formats) == 0 {
		if cfg.OutputFile == "" {
			return nil
		}
		ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(cfg.OutputFile)), ".")
		if _, ok := formatExt[ext]; ok {
			formats = []string{ext}
		} else {
			formats = []string{"plain"}
		}
	}
	for _, format := range formats {
		format = strings.ToLower(format)
		ext, ok := formatExt[format]
		if !ok {
			return fmt.Errorf("output format %q is not ported yet (simple, plain, json, csv, md, xml, html)", format)
		}
		path := cfg.OutputFile
		if path == "" {
			path = "godir-report." + ext
		}
		path = expandOutputPath(path, format, ext, targets)
		if len(formats) > 1 && cfg.OutputFile != "" &&
			!strings.Contains(cfg.OutputFile, "{format}") && !strings.Contains(cfg.OutputFile, "{extension}") {
			e := filepath.Ext(path)
			path = strings.TrimSuffix(path, e) + "-" + format + e
		}
		if dir := filepath.Dir(path); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
		}
		content, err := renderReport(format, results)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, content, 0o644); err != nil {
			return err
		}
		if !cfg.Quiet {
			fmt.Fprintf(os.Stderr, "[*] Report written: %s\n", path)
		}
	}
	return nil
}

func expandOutputPath(path, format, ext string, targets []string) string {
	host, scheme, port := "multi", "http", "80"
	if len(targets) == 1 {
		if u, err := parseTarget(targets[0], ""); err == nil {
			host, scheme = u.Hostname(), u.Scheme
			port = u.Port()
			if port == "" {
				if scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
		}
	}
	now := time.Now()
	repl := strings.NewReplacer(
		"{format}", format, "{extension}", ext, "{host}", host,
		"{scheme}", scheme, "{port}", port,
		"{date}", now.Format("02-01-2006"),
		"{datetime}", now.Format("2006-01-02_15-04-05"),
	)
	return repl.Replace(path)
}

func renderReport(format string, results []*Result) ([]byte, error) {
	switch format {
	case "simple":
		var b strings.Builder
		for _, r := range results {
			fmt.Fprintln(&b, r.URL)
		}
		return []byte(b.String()), nil
	case "plain":
		var b strings.Builder
		for _, r := range results {
			fmt.Fprintf(&b, "%d\t%d\t%s", r.Status, r.Size, r.URL)
			if r.Redirect != "" {
				fmt.Fprintf(&b, "\t-> %s", r.Redirect)
			}
			b.WriteByte('\n')
		}
		return []byte(b.String()), nil
	case "json":
		if results == nil {
			results = []*Result{}
		}
		return json.MarshalIndent(results, "", "  ")
	case "csv":
		var b strings.Builder
		w := csv.NewWriter(&b)
		_ = w.Write([]string{"url", "path", "status", "size", "words", "lines", "content_type", "redirect", "duration_ms"})
		for _, r := range results {
			_ = w.Write([]string{r.URL, r.Path, strconv.Itoa(r.Status), strconv.FormatInt(r.Size, 10),
				strconv.Itoa(r.Words), strconv.Itoa(r.Lines), r.ContentType, r.Redirect, strconv.FormatInt(r.DurationMS, 10)})
		}
		w.Flush()
		return []byte(b.String()), w.Error()
	case "md":
		var b strings.Builder
		b.WriteString("# Godir report\n\n| Status | Size | URL | Redirect |\n|---:|---:|---|---|\n")
		for _, r := range results {
			fmt.Fprintf(&b, "| %d | %d | %s | %s |\n", r.Status, r.Size, r.URL, r.Redirect)
		}
		return []byte(b.String()), nil
	case "xml":
		type xmlResult struct {
			URL      string `xml:"url,attr"`
			Status   int    `xml:"status,attr"`
			Size     int64  `xml:"size,attr"`
			Redirect string `xml:"redirect,attr,omitempty"`
		}
		type xmlReport struct {
			XMLName xml.Name    `xml:"godir"`
			Results []xmlResult `xml:"result"`
		}
		rep := xmlReport{}
		for _, r := range results {
			rep.Results = append(rep.Results, xmlResult{r.URL, r.Status, r.Size, r.Redirect})
		}
		out, err := xml.MarshalIndent(rep, "", "  ")
		return append([]byte(xml.Header), out...), err
	case "html":
		var b strings.Builder
		b.WriteString("<!doctype html><meta charset=utf-8><title>Godir report</title>")
		b.WriteString("<h1>Godir report</h1><table border=1 cellspacing=0 cellpadding=6>")
		b.WriteString("<tr><th>Status<th>Size<th>URL<th>Redirect</tr>")
		for _, r := range results {
			fmt.Fprintf(&b, "<tr><td>%d<td>%d<td><a href=%q>%s</a><td>%s</tr>",
				r.Status, r.Size, r.URL, html.EscapeString(r.URL), html.EscapeString(r.Redirect))
		}
		b.WriteString("</table>")
		return []byte(b.String()), nil
	}
	return nil, fmt.Errorf("unknown format %q", format)
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func sortResults(results []*Result) {
	sort.Slice(results, func(i, j int) bool {
		if results[i].URL != results[j].URL {
			return results[i].URL < results[j].URL
		}
		return results[i].Status < results[j].Status
	})
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "godir:", err)
		os.Exit(2)
	}
	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "godir:", err)
		os.Exit(1)
	}
}
