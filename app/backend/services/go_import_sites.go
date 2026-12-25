// Read source files as syntax trees; no build or test of the scanned module.
package main

import (
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type site struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Target string `json:"target"`
}

func main() {
	var paths []string
	if err := json.NewDecoder(os.Stdin).Decode(&paths); err != nil {
		os.Exit(1)
	}
	wanted := make(map[string]bool)
	for _, path := range paths {
		wanted[path] = true
	}
	root := os.Args[1]
	status := "analyzed"
	var sites []site
	files, entries := 0, 0
	var bytes int64
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			status = "partial"
			return nil
		}
		entries++
		if entries > 30000 || files > 1500 || bytes > 24<<20 || len(sites) >= 5000 {
			status = "partial"
			return fs.SkipAll
		}
		if d.IsDir() && path != root {
			_, err := os.Lstat(filepath.Join(path, "go.mod"))
			if !errors.Is(err, fs.ErrNotExist) || strings.HasPrefix(d.Name(), ".") ||
				d.Name() == "vendor" || d.Name() == "node_modules" || d.Name() == "testdata" {
				return fs.SkipDir
			}
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		files++
		info, err := d.Info()
		if err != nil || info.Size() > 256<<10 {
			status = "partial"
			return nil
		}
		bytes += info.Size()
		fset := token.NewFileSet()
		tree, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			status = "partial"
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, imp := range tree.Imports {
			target, err := strconv.Unquote(imp.Path.Value)
			if err == nil && wanted[target] {
				sites = append(sites, site{filepath.ToSlash(rel), fset.PositionFor(imp.Path.Pos(), false).Line, target})
			}
		}
		return nil
	})
	if err != nil {
		status = "partial"
	} else if files == 0 && status == "analyzed" {
		status = "no_go_sources"
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"status": status, "sites": sites})
}
