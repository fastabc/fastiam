//go:build ignore

// Check actual Go imports across all platforms and build tags to prevent
// cross-module imports of internal packages and validate module path prefixes.
// Run via: make check-imports
package main

import (
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type modules map[string]struct{ Path string }

func (mods modules) owner(name string, byImport bool) string {
	best, owner := -1, ""
	for dir, mod := range mods {
		prefix := dir
		if byImport {
			prefix = mod.Path
		} else if dir == "." {
			prefix = ""
		}
		if len(prefix) > best && (prefix == "" || name == prefix || strings.HasPrefix(name, prefix+"/")) {
			best, owner = len(prefix), dir
		}
	}
	return owner
}

func discoverModules() (modules, error) {
	cmd := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "go.mod", "**/go.mod")
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("discover go.mod files: %w", err)
	}
	seen := map[string]struct{}{}
	var files []string
	for _, name := range strings.Split(string(raw), "\x00") {
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		files = append(files, name)
	}
	sort.Strings(files)

	mods := modules{}
	for _, file := range files {
		info, err := os.Lstat(file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlinked manifest: %s", file)
		}
		edit := exec.Command("go", "mod", "edit", "-json", file)
		edit.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off")
		edit.Stderr = os.Stderr
		out, err := edit.Output()
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", file, err)
		}
		var manifest struct {
			Module struct {
				Path string
			}
		}
		if err := json.Unmarshal(out, &manifest); err != nil {
			return nil, fmt.Errorf("decode %s: %w", file, err)
		}
		if manifest.Module.Path == "" {
			return nil, fmt.Errorf("missing module path in %s", file)
		}
		dir := path.Dir(filepath.ToSlash(file))
		mods[dir] = struct{ Path string }{Path: manifest.Module.Path}
	}
	root, ok := mods["."]
	if !ok {
		return nil, fmt.Errorf("missing root go.mod")
	}
	for dir, mod := range mods {
		if dir != "." && mod.Path != root.Path+"/"+dir {
			return nil, fmt.Errorf("module path mismatch for %s: got %s, want %s/%s", dir, mod.Path, root.Path, dir)
		}
	}
	return mods, nil
}

func check() error {
	mods, err := discoverModules()
	if err != nil {
		return err
	}
	cmd := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "*.go")
	cmd.Stderr = os.Stderr
	files, err := cmd.Output()
	if err != nil {
		return err
	}
	for _, file := range strings.Split(string(files), "\x00") {
		if file == "" || strings.HasSuffix(file, "_test.go") {
			continue
		}
		if _, err := os.Lstat(file); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		owner := mods.owner(filepath.ToSlash(file), false)
		src := token.NewFileSet()
		f, err := parser.ParseFile(src, file, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range f.Imports {
			target, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("%s: %w", src.Position(spec.Pos()), err)
			}
			if !strings.Contains(target+"/", "/internal/") {
				continue
			}
			if dest := mods.owner(target, true); dest != "" && dest != owner {
				return fmt.Errorf("%s: %s imports cross-module internal: %s", src.Position(spec.Pos()), owner, target)
			}
		}
	}
	return nil
}

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
