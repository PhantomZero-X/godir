package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Result struct {
	URL         string `json:"url"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	Size        int64  `json:"size"`
	Words       int    `json:"words"`
	Lines       int    `json:"lines"`
	ContentType string `json:"content_type,omitempty"`
	Redirect    string `json:"redirect,omitempty"`
	DurationMS  int64  `json:"duration_ms"`

	body []byte
}

type signature struct {
	status int
	size   int64
}

type Scanner struct {
	cfg     *Config
	entries []string
	uas     []string

	include   statusSet
	exclude   statusSet
	recursion statusSet
	skipOn    statusSet
	exclSizes map[int64]bool
	minSize   int64
	maxSize   int64
	exclRegex *regexp.Regexp
	exclRedir *regexp.Regexp

	clientsMu sync.Mutex
	clients   map[string]*http.Client
	proxyIdx  atomic.Int64
	requests  atomic.Int64

	rateMu   sync.Mutex
	nextSlot time.Time

	mu      sync.Mutex
	results []*Result
	seen    map[string]bool
	printMu sync.Mutex
}

func newScanner(cfg *Config, entries []string) (*Scanner, error) {
	s := &Scanner{
		cfg: cfg, entries: entries, uas: loadUserAgents(),
		exclSizes: map[int64]bool{}, minSize: -1, maxSize: -1,
		clients: map[string]*http.Client{}, seen: map[string]bool{},
	}
	var err error
	if s.include, err = parseStatusSet(cfg.IncludeStatus); err != nil {
		return nil, err
	}
	if cfg.ExcludeStatus == "" && len(s.include) == 0 {
		s.exclude = statusSet{404: true}
	} else if s.exclude, err = parseStatusSet(cfg.ExcludeStatus); err != nil {
		return nil, err
	}
	if s.recursion, err = parseStatusSet(cfg.RecursionStat); err != nil {
		return nil, err
	}
	if s.skipOn, err = parseStatusSet(cfg.SkipOnStatus); err != nil {
		return nil, err
	}
	for _, part := range splitCSV(cfg.ExcludeSizes) {
		size, err := parseSize(part)
		if err != nil {
			return nil, err
		}
		s.exclSizes[size] = true
	}
	if cfg.MinSize != "" {
		if s.minSize, err = parseSize(cfg.MinSize); err != nil {
			return nil, err
		}
	}
	if cfg.MaxSize != "" {
		if s.maxSize, err = parseSize(cfg.MaxSize); err != nil {
			return nil, err
		}
	}
	if cfg.ExcludeRegex != "" {
		if s.exclRegex, err = regexp.Compile(cfg.ExcludeRegex); err != nil {
			return nil, fmt.Errorf("exclude-regex: %w", err)
		}
	}
	if cfg.ExcludeRedir != "" {
		if s.exclRedir, err = regexp.Compile(cfg.ExcludeRedir); err != nil {
			// Fall back to literal text matching.
			s.exclRedir = regexp.MustCompile(regexp.QuoteMeta(cfg.ExcludeRedir))
		}
	}
	for _, h := range cfg.Headers {
		if !strings.Contains(h, ":") {
			return nil, fmt.Errorf("header %q must look like 'Name: Value'", h)
		}
	}
	for _, p := range cfg.Proxies {
		if _, err := s.clientFor(p); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Scanner) clientFor(proxy string) (*http.Client, error) {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if c, ok := s.clients[proxy]; ok {
		return c, nil
	}
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: s.cfg.Insecure}, //nolint:gosec // user-controlled -k flag
		MaxIdleConnsPerHost: s.cfg.Threads,
		DialContext: (&net.Dialer{
			Timeout: time.Duration(s.cfg.Timeout * float64(time.Second)),
		}).DialContext,
	}
	if proxy != "" {
		raw := proxy
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		pu, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("proxy %q: %w", proxy, err)
		}
		if s.cfg.ProxyAuth != "" && pu.User == nil {
			user, pass, _ := strings.Cut(s.cfg.ProxyAuth, ":")
			pu.User = url.UserPassword(user, pass)
		}
		switch pu.Scheme {
		case "http", "https":
			transport.Proxy = http.ProxyURL(pu)
		case "socks5", "socks5h":
			transport.DialContext = socks5Dialer(pu, time.Duration(s.cfg.Timeout*float64(time.Second)))
		default:
			return nil, fmt.Errorf("proxy scheme %q not supported (http, https, socks5)", pu.Scheme)
		}
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(s.cfg.Timeout * float64(time.Second)),
	}
	if !s.cfg.Follow {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	s.clients[proxy] = client
	return client, nil
}

func (s *Scanner) nextClient() *http.Client {
	if len(s.cfg.Proxies) == 0 {
		c, _ := s.clientFor("")
		return c
	}
	idx := s.proxyIdx.Add(1) - 1
	c, _ := s.clientFor(s.cfg.Proxies[int(idx)%len(s.cfg.Proxies)])
	return c
}

func (s *Scanner) waitRate(ctx context.Context) error {
	if s.cfg.MaxRate <= 0 {
		return nil
	}
	s.rateMu.Lock()
	now := time.Now()
	slot := s.nextSlot
	if slot.Before(now) {
		slot = now
	}
	s.nextSlot = slot.Add(time.Second / time.Duration(s.cfg.MaxRate))
	s.rateMu.Unlock()
	if wait := time.Until(slot); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (s *Scanner) doRequest(ctx context.Context, rawURL string) (*Result, error) {
	var lastErr error
	for attempt := 0; attempt <= s.cfg.Retries; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if err := s.waitRate(ctx); err != nil {
			return nil, err
		}
		if s.cfg.Delay > 0 {
			select {
			case <-time.After(time.Duration(s.cfg.Delay * float64(time.Second))):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		res, err := s.doOnce(ctx, rawURL)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func (s *Scanner) doOnce(ctx context.Context, rawURL string) (*Result, error) {
	var body io.Reader
	if s.cfg.Data != "" {
		body = strings.NewReader(s.cfg.Data)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(s.cfg.Method), rawURL, body)
	if err != nil {
		return nil, err
	}
	ua := s.cfg.UserAgent
	if s.cfg.RandomAgent && len(s.uas) > 0 {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(s.uas))))
		ua = s.uas[n.Int64()]
	}
	if ua == "" {
		ua = "Godir/" + version
	}
	req.Header.Set("User-Agent", ua)
	if s.cfg.Cookie != "" {
		req.Header.Set("Cookie", s.cfg.Cookie)
	}
	for _, h := range s.cfg.Headers {
		name, value, _ := strings.Cut(h, ":")
		req.Header.Set(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	if s.cfg.Auth != "" {
		switch strings.ToLower(s.cfg.AuthType) {
		case "basic":
			user, pass, _ := strings.Cut(s.cfg.Auth, ":")
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
		case "bearer", "jwt":
			token := strings.TrimSpace(strings.TrimPrefix(s.cfg.Auth, "Bearer "))
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}

	s.requests.Add(1)
	start := time.Now()
	resp, err := s.nextClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return nil, err
	}
	stored := data
	if len(stored) > 256<<10 {
		stored = stored[:256<<10]
	}
	path := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		path = u.RequestURI()
	}
	return &Result{
		URL: rawURL, Path: path, Status: resp.StatusCode,
		Size: int64(len(data)), Words: len(strings.Fields(string(data))),
		Lines:       strings.Count(string(data), "\n") + 1,
		ContentType: resp.Header.Get("Content-Type"),
		Redirect:    resp.Header.Get("Location"),
		DurationMS:  time.Since(start).Milliseconds(),
		body:        stored,
	}, nil
}

func (s *Scanner) keep(r *Result, sig *signature) bool {
	if len(s.include) > 0 {
		if !s.include[r.Status] {
			return false
		}
	} else if s.exclude[r.Status] {
		return false
	}
	if sig != nil && r.Status == sig.status && r.Size == sig.size {
		return false
	}
	if s.exclSizes[r.Size] {
		return false
	}
	if s.minSize >= 0 && r.Size < s.minSize {
		return false
	}
	if s.maxSize >= 0 && r.Size > s.maxSize {
		return false
	}
	for _, text := range s.cfg.ExcludeTexts {
		if strings.Contains(string(r.body), text) {
			return false
		}
	}
	if s.exclRegex != nil && s.exclRegex.Match(r.body) {
		return false
	}
	if s.exclRedir != nil && r.Redirect != "" && s.exclRedir.MatchString(r.Redirect) {
		return false
	}
	return true
}

type job struct {
	url  string
	path string
}

// calibrate probes two random paths. If both return the same non-404
// status and size, the target is a wildcard/soft-404 machine and that
// signature gets filtered out.
func (s *Scanner) calibrate(ctx context.Context, base string) *signature {
	if s.cfg.NoCalibration {
		return nil
	}
	var sig *signature
	for i := 0; i < 2; i++ {
		buf := make([]byte, 8)
		_, _ = rand.Read(buf)
		probe := base + "godir-calibration-" + hex.EncodeToString(buf)
		res, err := s.doRequest(ctx, probe)
		if err != nil || res.Status == 404 {
			return nil
		}
		cur := &signature{status: res.Status, size: res.Size}
		if sig == nil {
			sig = cur
		} else if *sig != *cur {
			return nil
		}
	}
	if !s.cfg.Quiet {
		fmt.Fprintf(os.Stderr, "[*] Wildcard/soft-404 detected at %s (status %d, %dB); filtering matches\n",
			base, sig.status, sig.size)
	}
	return sig
}

func (s *Scanner) scanJobs(ctx context.Context, jobs []job, sig *signature) []*Result {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobCh := make(chan job)
	var wg sync.WaitGroup
	var foundMu sync.Mutex
	var found []*Result

	workers := s.cfg.Threads
	if workers > len(jobs) {
		workers = len(jobs)
	}
	if workers < 1 {
		workers = 1
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobCh {
				if ctx.Err() != nil {
					return
				}
				res, err := s.doRequest(ctx, j.url)
				if err != nil {
					continue
				}
				if s.skipOn[res.Status] {
					if !s.cfg.Quiet {
						s.printMu.Lock()
						fmt.Fprintf(os.Stderr, "[!] Hit skip-on-status %d at %s; skipping rest of this target\n", res.Status, j.url)
						s.printMu.Unlock()
					}
					cancel()
					return
				}
				if !s.keep(res, sig) {
					continue
				}
				foundMu.Lock()
				found = append(found, res)
				foundMu.Unlock()
				s.mu.Lock()
				s.results = append(s.results, res)
				s.mu.Unlock()
				s.printResult(res)
			}
		}()
	}
	go func() {
		defer close(jobCh)
		for _, j := range jobs {
			s.mu.Lock()
			if s.seen[j.url] {
				s.mu.Unlock()
				continue
			}
			s.seen[j.url] = true
			s.mu.Unlock()
			select {
			case jobCh <- j:
			case <-ctx.Done():
				return
			}
		}
	}()
	wg.Wait()
	return found
}

func (s *Scanner) printResult(r *Result) {
	s.printMu.Lock()
	defer s.printMu.Unlock()
	display := r.Path
	if s.cfg.FullURL || s.cfg.Quiet {
		display = r.URL
	}
	line := fmt.Sprintf("[%s] %d - %s - %s", time.Now().Format("15:04:05"), r.Status, humanSize(r.Size), display)
	if r.Redirect != "" {
		line += " -> " + r.Redirect
	}
	if s.cfg.Verbose {
		line += fmt.Sprintf(" (%dms, %s)", r.DurationMS, r.ContentType)
	}
	if !s.cfg.NoColor && !s.cfg.Quiet && isTTY() {
		line = colorForStatus(r.Status) + line + "\033[0m"
	}
	fmt.Println(line)
}

func isTTY() bool {
	info, err := os.Stdout.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func colorForStatus(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "\033[32m"
	case status >= 300 && status < 400:
		return "\033[36m"
	case status == 401 || status == 403:
		return "\033[33m"
	default:
		return "\033[31m"
	}
}

func humanSize(n int64) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.1fMB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024)
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func parseTarget(raw, scheme string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		if scheme == "" {
			host := raw
			if i := strings.Index(host, "/"); i >= 0 {
				host = host[:i]
			}
			hostname := host
			if h, _, err := net.SplitHostPort(host); err == nil {
				hostname = h
			}
			if hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1" {
				scheme = "http"
			} else {
				scheme = "https"
			}
		}
		raw = scheme + "://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid target URL %q", raw)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func joinEntry(base, entry string) string {
	if strings.HasPrefix(entry, "/") {
		if u, err := url.Parse(base); err == nil {
			return u.Scheme + "://" + u.Host + entry
		}
	}
	return base + strings.TrimPrefix(entry, "/")
}

type queueItem struct {
	base  string
	depth int
}

func (s *Scanner) scanTarget(ctx context.Context, rawTarget string) error {
	target, err := parseTarget(rawTarget, s.cfg.Scheme)
	if err != nil {
		return err
	}
	if !s.cfg.Quiet {
		fmt.Fprintf(os.Stderr, "[*] Target: %s\n", target.String())
	}
	before := len(s.sortedResults())

	var queue []queueItem
	visited := map[string]bool{}
	enqueue := func(base string, depth int) {
		if !strings.HasSuffix(base, "/") {
			base += "/"
		}
		if visited[base] {
			return
		}
		for _, excl := range splitCSV(s.cfg.ExcludeSubdirs) {
			if strings.HasSuffix(base, "/"+strings.TrimPrefix(excl, "/")) && depth > 0 {
				return
			}
		}
		visited[base] = true
		queue = append(queue, queueItem{base: base, depth: depth})
	}
	enqueue(target.String(), 0)
	for _, sub := range splitCSV(s.cfg.Subdirs) {
		enqueue(joinEntry(target.String(), strings.Trim(sub, "/")+"/"), 0)
	}

	for len(queue) > 0 {
		if ctx.Err() != nil {
			break
		}
		item := queue[0]
		queue = queue[1:]
		sig := s.calibrate(ctx, item.base)
		jobs := make([]job, 0, len(s.entries))
		for _, entry := range s.entries {
			jobs = append(jobs, job{url: joinEntry(item.base, entry), path: entry})
		}
		found := s.scanJobs(ctx, jobs, sig)

		if !s.cfg.Recursive && !s.cfg.DeepRecursive && !s.cfg.ForceRecursive {
			continue
		}
		if s.cfg.MaxDepth > 0 && item.depth >= s.cfg.MaxDepth {
			continue
		}
		for _, r := range found {
			if !s.recursion[r.Status] && !s.cfg.ForceRecursive {
				continue
			}
			for _, candidate := range recursionCandidates(r, s.cfg) {
				enqueue(candidate, item.depth+1)
				if s.cfg.DeepRecursive {
					if u, err := url.Parse(candidate); err == nil {
						parts := strings.Split(strings.Trim(u.Path, "/"), "/")
						for i := 1; i < len(parts); i++ {
							parent := u.Scheme + "://" + u.Host + "/" + strings.Join(parts[:i], "/") + "/"
							enqueue(parent, item.depth+1)
						}
					}
				}
			}
		}
	}

	// Crawl + backup second passes over what this target produced.
	targetResults := s.sortedResults()[before:]
	var extra []job
	if s.cfg.Crawl {
		for _, r := range targetResults {
			for _, link := range extractLinks(r) {
				extra = append(extra, job{url: link, path: link})
			}
		}
	}
	if s.cfg.FindBackup {
		for _, r := range targetResults {
			if entryExtension(r.URL) == "" {
				continue
			}
			for _, suffix := range []string{".bak", ".old", "~", ".orig", ".save", ".swp", ".backup", ".zip", ".tar.gz"} {
				extra = append(extra, job{url: r.URL + suffix, path: r.Path + suffix})
			}
		}
	}
	if len(extra) > 0 && ctx.Err() == nil {
		s.scanJobs(ctx, extra, nil)
	}
	return nil
}

func recursionCandidates(r *Result, cfg *Config) []string {
	var out []string
	add := func(raw string) {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			u.RawQuery = ""
			u.Fragment = ""
			if !strings.HasSuffix(u.Path, "/") {
				u.Path += "/"
			}
			out = append(out, u.String())
		}
	}
	if strings.HasSuffix(r.Path, "/") || cfg.ForceRecursive {
		add(r.URL)
	}
	if r.Redirect != "" {
		if base, err := url.Parse(r.URL); err == nil {
			if ref, err := url.Parse(r.Redirect); err == nil {
				resolved := base.ResolveReference(ref).String()
				if strings.HasSuffix(resolved, "/") || cfg.ForceRecursive {
					add(resolved)
				}
			}
		}
	}
	// Extensionless 200/403 paths are usually directories in disguise.
	if entryExtension(r.URL) == "" && (r.Status == 200 || r.Status == 401 || r.Status == 403) {
		add(r.URL)
	}
	return dedupe(out)
}

var linkRe = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"'#]+)["']`)

func extractLinks(r *Result) []string {
	if !strings.Contains(strings.ToLower(r.ContentType), "html") && len(r.body) == 0 {
		return nil
	}
	base, err := url.Parse(r.URL)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range linkRe.FindAllSubmatch(r.body, -1) {
		ref, err := url.Parse(string(m[1]))
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(ref)
		if resolved.Host != base.Host {
			continue
		}
		resolved.Fragment = ""
		out = append(out, resolved.String())
	}
	return dedupe(out)
}

func (s *Scanner) sortedResults() []*Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Result, len(s.results))
	copy(out, s.results)
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

// --- minimal SOCKS5 dialer (stdlib only) ---

func socks5Dialer(proxyURL *url.URL, timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", proxyURL.Host)
		if err != nil {
			return nil, err
		}
		fail := func(err error) (net.Conn, error) {
			conn.Close()
			return nil, err
		}
		if timeout > 0 {
			_ = conn.SetDeadline(time.Now().Add(timeout))
			defer conn.SetDeadline(time.Time{})
		}
		hasAuth := proxyURL.User != nil
		methods := []byte{0x00}
		if hasAuth {
			methods = append(methods, 0x02)
		}
		greeting := append([]byte{0x05, byte(len(methods))}, methods...)
		if _, err := conn.Write(greeting); err != nil {
			return fail(err)
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return fail(err)
		}
		if buf[0] != 0x05 {
			return fail(fmt.Errorf("socks5: bad version %d", buf[0]))
		}
		if buf[1] == 0x02 {
			user := proxyURL.User.Username()
			pass, _ := proxyURL.User.Password()
			auth := []byte{0x01, byte(len(user))}
			auth = append(auth, user...)
			auth = append(auth, byte(len(pass)))
			auth = append(auth, pass...)
			if _, err := conn.Write(auth); err != nil {
				return fail(err)
			}
			if _, err := io.ReadFull(conn, buf); err != nil {
				return fail(err)
			}
			if buf[1] != 0x00 {
				return fail(fmt.Errorf("socks5: authentication failed"))
			}
		} else if buf[1] != 0x00 {
			return fail(fmt.Errorf("socks5: no acceptable auth method"))
		}

		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return fail(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return fail(err)
		}
		req := []byte{0x05, 0x01, 0x00}
		if ip := net.ParseIP(host); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				req = append(req, 0x01)
				req = append(req, ip4...)
			} else {
				req = append(req, 0x04)
				req = append(req, ip.To16()...)
			}
		} else {
			if len(host) > 255 {
				return fail(fmt.Errorf("socks5: hostname too long"))
			}
			req = append(req, 0x03, byte(len(host)))
			req = append(req, host...)
		}
		var portBytes [2]byte
		binary.BigEndian.PutUint16(portBytes[:], uint16(port))
		req = append(req, portBytes[:]...)
		if _, err := conn.Write(req); err != nil {
			return fail(err)
		}
		head := make([]byte, 4)
		if _, err := io.ReadFull(conn, head); err != nil {
			return fail(err)
		}
		if head[1] != 0x00 {
			return fail(fmt.Errorf("socks5: connect failed, reply code %d", head[1]))
		}
		var addrLen int
		switch head[3] {
		case 0x01:
			addrLen = 4
		case 0x04:
			addrLen = 16
		case 0x03:
			lenBuf := make([]byte, 1)
			if _, err := io.ReadFull(conn, lenBuf); err != nil {
				return fail(err)
			}
			addrLen = int(lenBuf[0])
		default:
			return fail(fmt.Errorf("socks5: bad address type %d", head[3]))
		}
		if _, err := io.ReadFull(conn, make([]byte, addrLen+2)); err != nil {
			return fail(err)
		}
		return conn, nil
	}
}
