package main

import (
	"bufio"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Embedded wordlists come from the upstream dirsearch project
// (GPL-2.0, see LICENSE and NOTICE).
//
//go:embed db/dicc.txt db/user-agents.txt db/categories db/templates
var embeddedDB embed.FS

var defaultExtensions = []string{"php", "asp", "aspx", "jsp", "html", "htm"}

var commonExtensions = []string{
	"php", "asp", "aspx", "jsp", "html", "htm", "js", "json", "xml", "txt",
	"bak", "old", "zip", "sql", "log", "conf", "ini", "env", "py", "rb",
	"pl", "cgi", "sh", "swp", "tmp", "backup", "orig", "save", "dist",
	"sample", "example", "md", "yml", "yaml", "toml",
}

func loadWordlist(cfg *Config) ([]string, error) {
	var raw []string
	if cfg.Wordlists == "" && cfg.Categories == "" {
		lines, err := readEmbeddedLines("db/dicc.txt")
		if err != nil {
			return nil, err
		}
		raw = append(raw, lines...)
	}
	for _, path := range splitCSV(cfg.Wordlists) {
		lines, err := readWordlistPath(path)
		if err != nil {
			return nil, err
		}
		raw = append(raw, lines...)
	}
	for _, cat := range splitCSV(cfg.Categories) {
		lines, err := readCategory(cat)
		if err != nil {
			return nil, err
		}
		raw = append(raw, lines...)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("wordlist is empty, genius")
	}
	return expandWordlist(raw, cfg)
}

func readEmbeddedLines(name string) ([]string, error) {
	data, err := embeddedDB.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return splitLines(string(data)), nil
}

func readCategory(cat string) ([]string, error) {
	cat = strings.Trim(strings.TrimSpace(cat), "/")
	if cat == "all" {
		var out []string
		err := fs.WalkDir(embeddedDB, "db/categories", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".txt") {
				return err
			}
			lines, err := readEmbeddedLines(path)
			out = append(out, lines...)
			return err
		})
		return out, err
	}
	lines, err := readEmbeddedLines("db/categories/" + cat + ".txt")
	if err != nil {
		return nil, fmt.Errorf("unknown wordlist category %q (try common, conf, web, vcs, backups, db, logs, keys, aggressive, php/wordpress, all)", cat)
	}
	return lines, nil
}

func readWordlistPath(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return readLinesKeep(path)
	}
	var files []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []string
	for _, f := range files {
		lines, err := readLinesKeep(f)
		if err != nil {
			return nil, err
		}
		out = append(out, lines...)
	}
	return out, nil
}

// readLinesKeep keeps entries like "!.htaccess" intact; only blank lines
// and #-comments are dropped.
func readLinesKeep(path string) ([]string, error) {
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

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

func selectedExtensions(cfg *Config) []string {
	exts := splitCSV(cfg.Extensions)
	if len(exts) == 0 {
		return defaultExtensions
	}
	var out []string
	for _, e := range exts {
		e = strings.TrimPrefix(strings.TrimSpace(e), ".")
		if e == "*" {
			out = append(out, commonExtensions...)
		} else if e != "" {
			out = append(out, e)
		}
	}
	return dedupe(out)
}

func expandWordlist(raw []string, cfg *Config) ([]string, error) {
	exts := selectedExtensions(cfg)
	excludeExt := map[string]bool{}
	for _, e := range splitCSV(cfg.ExcludeExt) {
		excludeExt[strings.ToLower(strings.TrimPrefix(e, "."))] = true
	}
	prefixes := splitCSV(cfg.Prefixes)
	suffixes := splitCSV(cfg.Suffixes)

	seen := map[string]bool{}
	var out []string
	add := func(entry string) {
		entry = strings.TrimSpace(entry)
		if entry == "" || seen[entry] {
			return
		}
		if ext := entryExtension(entry); ext != "" && excludeExt[ext] {
			return
		}
		seen[entry] = true
		out = append(out, entry)
	}

	for _, entry := range raw {
		entry = transformCase(entry, cfg)
		variants := []string{entry}
		for _, p := range prefixes {
			variants = append(variants, p+entry)
		}
		if !strings.HasSuffix(entry, "/") {
			for _, s := range suffixes {
				variants = append(variants, entry+s)
				for _, p := range prefixes {
					variants = append(variants, p+entry+s)
				}
			}
		}
		for _, v := range variants {
			if cfg.ForceExt && !strings.Contains(v, "%EXT%") && excludeExt[entryExtension(v)] {
				continue
			}
			switch {
			case strings.Contains(v, "%EXT%"):
				for _, e := range exts {
					add(strings.ReplaceAll(v, "%EXT%", e))
				}
			case cfg.OverwriteExt && entryExtension(v) != "":
				base := v[:len(v)-len(entryExtension(v))-1]
				for _, e := range exts {
					add(base + "." + e)
				}
			case cfg.ForceExt && !strings.HasSuffix(v, "/"):
				add(v)
				for _, e := range exts {
					if !strings.HasSuffix(strings.ToLower(v), "."+strings.ToLower(e)) {
						add(v + "." + e)
					}
				}
			default:
				add(v)
			}
			if cfg.WordlistMax > 0 && len(out) > cfg.WordlistMax {
				return nil, fmt.Errorf("generated wordlist exceeds --wordlist-max-size=%d; raise it or trim the list", cfg.WordlistMax)
			}
		}
	}
	return out, nil
}

func transformCase(entry string, cfg *Config) string {
	switch {
	case cfg.Upper:
		return strings.ToUpper(entry)
	case cfg.Lower:
		return strings.ToLower(entry)
	case cfg.Capital:
		r := []rune(strings.ToLower(entry))
		if len(r) > 0 {
			r[0] = unicode.ToUpper(r[0])
		}
		return string(r)
	}
	return entry
}

// entryExtension returns the lowercased extension of the last path
// segment, without query/fragment noise. "" when there is none.
func entryExtension(entry string) string {
	if i := strings.IndexAny(entry, "?#"); i >= 0 {
		entry = entry[:i]
	}
	seg := entry
	if i := strings.LastIndex(entry, "/"); i >= 0 {
		seg = entry[i+1:]
	}
	i := strings.LastIndex(seg, ".")
	if i <= 0 || i == len(seg)-1 {
		return ""
	}
	return strings.ToLower(seg[i+1:])
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// --- status / size parsing ---

type statusSet map[int]bool

func parseStatusSet(s string) (statusSet, error) {
	set := statusSet{}
	for _, part := range splitCSV(s) {
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			loN, err1 := strconv.Atoi(strings.TrimSpace(lo))
			hiN, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || loN > hiN {
				return nil, fmt.Errorf("invalid status range %q", part)
			}
			for code := loN; code <= hiN; code++ {
				set[code] = true
			}
			continue
		}
		code, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid status code %q", part)
		}
		set[code] = true
	}
	return set, nil
}

func parseSize(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	mult := int64(1)
	for _, su := range []struct {
		suffix string
		mult   int64
	}{{"KB", 1024}, {"MB", 1024 * 1024}, {"GB", 1024 * 1024 * 1024}, {"B", 1}} {
		if strings.HasSuffix(s, su.suffix) {
			mult = su.mult
			s = strings.TrimSpace(strings.TrimSuffix(s, su.suffix))
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n * mult, nil
}

func loadUserAgents() []string {
	lines, err := readEmbeddedLines("db/user-agents.txt")
	if err != nil || len(lines) == 0 {
		return []string{"Godir/" + version}
	}
	return lines
}
