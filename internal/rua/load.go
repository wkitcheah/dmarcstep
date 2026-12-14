package rua

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Limits. They are variables only so tests can lower them.
var (
	maxFileBytes   int64 = 50 << 20  // size of one file on disk
	maxReportBytes int64 = 50 << 20  // decompressed size of one XML document
	maxFileExpand  int64 = 200 << 20 // decompressed total of one archive
	maxZipEntries        = 100
	maxFiles             = 5000 // files read from directories in one call
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("exceeds the %d MiB limit", limit>>20)
	}
	return data, nil
}

// decode sniffs the content (not the file name): gzip, zip or plain XML.
// Zip is accepted only at the top level, so archives cannot nest.
func decode(data []byte, allowZip bool) ([]Report, error) {
	switch {
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		xmlData, err := readLimited(gz, maxReportBytes)
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		rep, err := parseXML(xmlData)
		if err != nil {
			return nil, err
		}
		return []Report{rep}, nil
	case allowZip && bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return decodeZip(data)
	default:
		if int64(len(data)) > maxReportBytes {
			return nil, fmt.Errorf("exceeds the %d MiB limit", maxReportBytes>>20)
		}
		rep, err := parseXML(data)
		if err != nil {
			return nil, err
		}
		return []Report{rep}, nil
	}
}

// decodeZip reads every file member in memory. Member names are only used in
// error messages, never as paths, so there is no zip-slip exposure.
func decodeZip(data []byte) ([]Report, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("zip: %w", err)
	}
	if len(zr.File) > maxZipEntries {
		return nil, fmt.Errorf("zip has %d entries, limit is %d", len(zr.File), maxZipEntries)
	}
	budget := maxFileExpand
	var reports []Report
	var errs []error
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := safeName(f.Name)
		limit := maxReportBytes
		if budget < limit {
			limit = budget
		}
		rc, err := f.Open()
		if err != nil {
			errs = append(errs, fmt.Errorf("zip member %q: %w", name, err))
			continue
		}
		b, err := readLimited(rc, limit)
		rc.Close()
		if err != nil {
			errs = append(errs, fmt.Errorf("zip member %q: %w", name, err))
			if budget <= 0 {
				break
			}
			continue
		}
		budget -= int64(len(b))
		reps, err := decode(b, false)
		if err != nil {
			errs = append(errs, fmt.Errorf("zip member %q: %w", name, err))
			continue
		}
		reports = append(reports, reps...)
	}
	return reports, errors.Join(errs...)
}

// safeName makes an archive member name safe to print.
func safeName(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// LoadFile reads one report file (XML, gzip or zip, detected by content).
// It may return reports together with a non-nil error when only some zip
// members failed.
func LoadFile(path string) ([]Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := readLimited(f, maxFileBytes)
	if err != nil {
		return nil, err
	}
	return decode(data, true)
}

// LoadPaths reads each path, which may be a file or a directory. Directories
// are read non-recursively; only regular files are read (symlinks and dotfiles
// are skipped). Problems with one file are returned as errors, and the
// remaining files are still read.
func LoadPaths(paths []string) ([]Report, []error) {
	var reports []Report
	var errs []error
	budget := maxFiles
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var files []string
		if info.IsDir() {
			entries, err := os.ReadDir(p)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, e := range entries {
				if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
					continue
				}
				files = append(files, filepath.Join(p, e.Name()))
			}
		} else {
			files = []string{p}
		}
		for _, f := range files {
			if budget <= 0 {
				errs = append(errs, fmt.Errorf("more than %d files; the rest were not read", maxFiles))
				return reports, errs
			}
			budget--
			reps, err := LoadFile(f)
			reports = append(reports, reps...)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f, err))
			}
		}
	}
	return reports, errs
}
