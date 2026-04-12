package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
)

type ByteFrequency struct {
	Byte  int `json:"byte"`
	Count int `json:"count"`
}

type EntropyReport struct {
	Path           string          `json:"path"`
	Size           int64           `json:"size"`
	SHA256         string          `json:"sha256"`
	Entropy        float64         `json:"entropy"`
	PrintableRatio float64         `json:"printable_ratio"`
	NullRatio      float64         `json:"null_ratio"`
	LikelyText     bool            `json:"likely_text"`
	TopBytes       []ByteFrequency `json:"top_bytes"`
}

type FileEntropyAnalyzer struct {
	ChunkSize int
}

func NewFileEntropyAnalyzer(chunkSize int) (*FileEntropyAnalyzer, error) {
	if chunkSize <= 0 {
		return nil, errors.New("chunk_size must be positive")
	}
	return &FileEntropyAnalyzer{ChunkSize: chunkSize}, nil
}

func (a *FileEntropyAnalyzer) Analyze(path string) (*EntropyReport, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("file not found: %s", path)
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	hasher := sha256.New()
	var counts [256]int64
	var total int64
	var printable int64
	var nulls int64

	buf := make([]byte, a.ChunkSize)

	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = hasher.Write(chunk)
			total += int64(n)

			for _, b := range chunk {
				counts[int(b)]++
				if (b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13 {
					printable++
				}
				if b == 0 {
					nulls++
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, readErr
		}
	}

	entropy := shannonEntropy(counts[:], total)
	printableRatio := 0.0
	nullRatio := 0.0
	if total > 0 {
		printableRatio = float64(printable) / float64(total)
		nullRatio = float64(nulls) / float64(total)
	}

	likelyText := printableRatio >= 0.85 && nullRatio == 0.0 && entropy <= 7.5

	topBytes := makeTopBytes(counts[:], 10)

	report := &EntropyReport{
		Path:           path,
		Size:           total,
		SHA256:         fmt.Sprintf("%x", hasher.Sum(nil)),
		Entropy:        entropy,
		PrintableRatio: printableRatio,
		NullRatio:      nullRatio,
		LikelyText:     likelyText,
		TopBytes:       topBytes,
	}

	return report, nil
}

func shannonEntropy(counts []int64, total int64) float64 {
	if total <= 0 {
		return 0.0
	}

	var entropy float64
	totalFloat := float64(total)

	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / totalFloat
		entropy -= p * math.Log2(p)
	}

	return entropy
}

func makeTopBytes(counts []int64, limit int) []ByteFrequency {
	rows := make([]ByteFrequency, 0, 256)
	for i, count := range counts {
		if count > 0 {
			rows = append(rows, ByteFrequency{
				Byte:  i,
				Count: int(count),
			})
		}
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count == rows[j].Count {
			return rows[i].Byte < rows[j].Byte
		}
		return rows[i].Count > rows[j].Count
	})

	if limit > len(rows) {
		limit = len(rows)
	}

	return rows[:limit]
}

func humanBytes(value int64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	size := float64(value)
	idx := 0

	for size >= 1024.0 && idx < len(units)-1 {
		size /= 1024.0
		idx++
	}

	return fmt.Sprintf("%.2f %s", size, units[idx])
}

func printReport(report *EntropyReport) {
	fmt.Printf("path            : %s\n", report.Path)
	fmt.Printf("size            : %d (%s)\n", report.Size, humanBytes(report.Size))
	fmt.Printf("sha256          : %s\n", report.SHA256)
	fmt.Printf("entropy         : %.4f\n", report.Entropy)
	fmt.Printf("printable_ratio : %.4f\n", report.PrintableRatio)
	fmt.Printf("null_ratio      : %.4f\n", report.NullRatio)
	if report.LikelyText {
		fmt.Printf("likely_text     : yes\n")
	} else {
		fmt.Printf("likely_text     : no\n")
	}
	fmt.Printf("top_bytes       :\n")
	for _, item := range report.TopBytes {
		fmt.Printf("  0x%02x  %d\n", item.Byte, item.Count)
	}
}

type Config struct {
	Path      string
	JSON      bool
	ChunkSize int
}

func parseArgs(args []string) (*Config, error) {
	cfg := &Config{
		ChunkSize: 1024 * 1024,
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]

		switch arg {
		case "--json":
			cfg.JSON = true
		case "--chunk-size":
			i++
			if i >= len(args) {
				return nil, errors.New("missing value for --chunk-size")
			}
			var parsed int
			_, err := fmt.Sscanf(args[i], "%d", &parsed)
			if err != nil || parsed <= 0 {
				return nil, errors.New("invalid value for --chunk-size")
			}
			cfg.ChunkSize = parsed
		case "--version", "-v":
			fmt.Fprintf(os.Stderr, "entropy-inspector version 1.0.0\n")
			os.Exit(0)
		case "--help", "-h":
			printHelp()
			os.Exit(0)
		default:
			if len(arg) > 0 && arg[0] == '-' {
				return nil, fmt.Errorf("unknown flag: %s", arg)
			}
			if cfg.Path != "" {
				return nil, errors.New("only one path may be provided")
			}
			cfg.Path = arg
		}
	}

	if cfg.Path == "" {
		return nil, errors.New("path is required")
	}

	return cfg, nil
}

func printHelp() {
	fmt.Fprintln(os.Stderr, "entropy-inspector")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  entropy-inspector [--json] [--chunk-size N] <path>")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Options:")
	fmt.Fprintln(os.Stderr, "  --json            output JSON")
	fmt.Fprintln(os.Stderr, "  --chunk-size N    read chunk size in bytes")
	fmt.Fprintln(os.Stderr, "  --version, -v     show version")
	fmt.Fprintln(os.Stderr, "  --help, -h        show help")
}

func main() {
	cfg, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "input error: %v\n", err)
		os.Exit(1)
	}

	analyzer, err := NewFileEntropyAnalyzer(cfg.ChunkSize)
	if err != nil {
		fmt.Fprintf(os.Stderr, "input error: %v\n", err)
		os.Exit(1)
	}

	report, err := analyzer.Analyze(cfg.Path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "analysis error: %v\n", err)
		os.Exit(2)
	}

	if cfg.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "json error: %v\n", err)
			os.Exit(3)
		}
		return
	}

	printReport(report)
}
