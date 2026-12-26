// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Path      string
	JSON      bool
	Verbose   bool
	Help      bool
	Version   bool
	ChunkSize int
	TopCount  int
	BlockSize int
	BlockTop  int
}

func parseArgs(args []string) (*Config, error) {
	cfg := &Config{
		ChunkSize: defaultChunkSize, TopCount: defaultTopCount,
		BlockTop: defaultBlockTop,
	}
	options := true
	blockTopSet := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if options && arg == "--" {
			options = false
			continue
		}
		if !options || !strings.HasPrefix(arg, "-") {
			if cfg.Path != "" || arg == "" {
				return nil, fmt.Errorf("exactly one nonempty path may be provided")
			}
			cfg.Path = arg
			continue
		}

		name, value, hasValue := strings.Cut(arg, "=")
		switch name {
		case "--json", "--verbose", "-v", "--help", "-h", "--version":
			if hasValue {
				return nil, fmt.Errorf("%s does not take a value", name)
			}
			switch name {
			case "--json":
				cfg.JSON = true
			case "--verbose", "-v":
				cfg.Verbose = true
			case "--help", "-h":
				cfg.Help = true
			case "--version":
				cfg.Version = true
			}
		case "--chunk-size", "--top", "--block-size", "--block-top":
			if !hasValue {
				i++
				if i >= len(args) {
					return nil, fmt.Errorf("missing value for %s", name)
				}
				value = args[i]
			}
			number, err := strconv.Atoi(value)
			if err != nil || number <= 0 {
				return nil, fmt.Errorf("invalid positive integer for %s: %q", name, value)
			}
			switch name {
			case "--chunk-size":
				cfg.ChunkSize = number
			case "--top":
				cfg.TopCount = number
			case "--block-size":
				cfg.BlockSize = number
			case "--block-top":
				cfg.BlockTop = number
				blockTopSet = true
			}
		default:
			return nil, fmt.Errorf("unknown option: %q", arg)
		}
	}

	if cfg.Help || cfg.Version {
		return cfg, nil
	}
	if cfg.Path == "" {
		return nil, fmt.Errorf("path is required")
	}
	if blockTopSet && cfg.BlockSize == 0 {
		return nil, fmt.Errorf("--block-top requires --block-size")
	}

	analyzer := FileEntropyAnalyzer{
		ChunkSize: cfg.ChunkSize, TopCount: cfg.TopCount,
		BlockSize: cfg.BlockSize, BlockTop: cfg.BlockTop,
	}
	if err := analyzer.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, `entropy-inspector %s

Usage:
  entropy-inspector [options] <path>

Options:
  --json                 JSON report on stdout
  --verbose, -v          detailed report and progress on stderr
  --chunk-size N         read buffer in bytes (default %d, max %d)
  --top N                frequent bytes to show (default %d, max 256)
  --block-size N         optional block entropy in bytes (%d..%d)
  --block-top N          highest and lowest entropy blocks (default %d, max %d)
  --version              show version
  --help, -h             show help
  --                     treat remaining argument as path

Examples:
  entropy-inspector file.txt
  entropy-inspector -v binary.dat
  entropy-inspector --json --block-size 4096 image.bin
  entropy-inspector --chunk-size 65536 --top 20 document.pdf

Linux regular files only. Entropy is not proof of encryption.
`, version, defaultChunkSize, maxChunkSize, defaultTopCount,
		minBlockSize, maxBlockSize, defaultBlockTop, maxBlockTop)
}

// run separates CLI behavior from os.Exit for testability.
func run(args []string, out, errOut io.Writer) int {
	cfg, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(errOut, "input error: %v\ntry --help for usage\n", err)
		return 1
	}
	if cfg.Help {
		printHelp(out)
		return 0
	}
	if cfg.Version {
		fmt.Fprintf(out, "entropy-inspector %s\n", version)
		return 0
	}

	analyzer := &FileEntropyAnalyzer{
		ChunkSize: cfg.ChunkSize, TopCount: cfg.TopCount,
		BlockSize: cfg.BlockSize, BlockTop: cfg.BlockTop,
		Verbose: cfg.Verbose, Progress: errOut,
	}

	report, err := analyzer.Analyze(cfg.Path)
	if err != nil {
		fmt.Fprintf(errOut, "analysis error: %v\n", err)
		return 2
	}

	if cfg.JSON {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(report); err != nil {
			fmt.Fprintf(errOut, "output error: %v\n", err)
			return 3
		}
	} else {
		// Reports are bounded (at most 256 byte rows and 200 block rows).
		// Buffer them to check the final write once instead of ignoring errors.
		var text strings.Builder
		printTextReport(&text, report, cfg.Verbose)
		if _, err := io.WriteString(out, text.String()); err != nil {
			fmt.Fprintf(errOut, "output error: %v\n", err)
			return 3
		}
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
