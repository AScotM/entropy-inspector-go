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
	"time"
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
	MaxEntropy     float64         `json:"max_entropy"`
	EntropyRatio   float64         `json:"entropy_ratio"`
	PrintableRatio float64         `json:"printable_ratio"`
	NullRatio      float64         `json:"null_ratio"`
	LikelyText     bool            `json:"likely_text"`
	TopBytes       []ByteFrequency `json:"top_bytes"`
	ByteHistogram  map[int]int     `json:"byte_histogram,omitempty"`
	AnalysisTime   time.Duration   `json:"analysis_time_ms"`
}

type FileEntropyAnalyzer struct {
	ChunkSize int
	Verbose   bool
}

func NewFileEntropyAnalyzer(chunkSize int, verbose bool) (*FileEntropyAnalyzer, error) {
	if chunkSize <= 0 {
		return nil, errors.New("chunk_size must be positive")
	}
	return &FileEntropyAnalyzer{ChunkSize: chunkSize, Verbose: verbose}, nil
}

func (a *FileEntropyAnalyzer) Analyze(path string) (*EntropyReport, error) {
	startTime := time.Now()

	if a.Verbose {
		fmt.Fprintf(os.Stderr, "Analyzing file: %s\n", path)
		fmt.Fprintf(os.Stderr, "Chunk size: %d bytes\n", a.ChunkSize)
	}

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

	if a.Verbose {
		fmt.Fprintf(os.Stderr, "File size: %d bytes (%s)\n", info.Size(), humanBytes(info.Size()))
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
	var chunksProcessed int64

	buf := make([]byte, a.ChunkSize)

	if a.Verbose {
		fmt.Fprintf(os.Stderr, "Processing file in chunks...\n")
	}

	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = hasher.Write(chunk)
			total += int64(n)
			chunksProcessed++

			for _, b := range chunk {
				counts[int(b)]++
				if (b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13 {
					printable++
				}
				if b == 0 {
					nulls++
				}
			}

			if a.Verbose && chunksProcessed%100 == 0 {
				progress := float64(total) / float64(info.Size()) * 100
				fmt.Fprintf(os.Stderr, "Progress: %.1f%% (%d bytes)\r", progress, total)
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, readErr
		}
	}

	if a.Verbose {
		fmt.Fprintf(os.Stderr, "\nProcessing complete. Total chunks: %d\n", chunksProcessed)
	}

	entropy := shannonEntropy(counts[:], total)
	maxEntropy := math.Log2(256)
	entropyRatio := entropy / maxEntropy

	printableRatio := 0.0
	nullRatio := 0.0
	if total > 0 {
		printableRatio = float64(printable) / float64(total)
		nullRatio = float64(nulls) / float64(total)
	}

	likelyText := printableRatio >= 0.85 && nullRatio == 0.0 && entropy <= 7.5

	topBytes := makeTopBytes(counts[:], 10)

	var byteHistogram map[int]int
	if a.Verbose {
		byteHistogram = make(map[int]int)
		for i, count := range counts {
			if count > 0 {
				byteHistogram[i] = int(count)
			}
		}
	}

	analysisTime := time.Since(startTime)

	report := &EntropyReport{
		Path:           path,
		Size:           total,
		SHA256:         fmt.Sprintf("%x", hasher.Sum(nil)),
		Entropy:        entropy,
		MaxEntropy:     maxEntropy,
		EntropyRatio:   entropyRatio,
		PrintableRatio: printableRatio,
		NullRatio:      nullRatio,
		LikelyText:     likelyText,
		TopBytes:       topBytes,
		ByteHistogram:  byteHistogram,
		AnalysisTime:   analysisTime,
	}

	if a.Verbose {
		fmt.Fprintf(os.Stderr, "Analysis completed in %v\n", analysisTime)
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
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	size := float64(value)
	idx := 0

	for size >= 1024.0 && idx < len(units)-1 {
		size /= 1024.0
		idx++
	}

	return fmt.Sprintf("%.2f %s", size, units[idx])
}

func getFileType(entropy float64, printableRatio float64, nullRatio float64) string {
	if printableRatio >= 0.90 && nullRatio < 0.01 {
		if entropy < 5.0 {
			return "Highly structured text (e.g., source code, XML, JSON)"
		} else if entropy <= 7.5 {
			return "Natural language text"
		} else {
			return "Randomized text or encrypted data"
		}
	} else if nullRatio > 0.5 {
		return "Sparse binary data with many null bytes"
	} else if entropy > 7.8 {
		return "High entropy - likely compressed, encrypted, or random data"
	} else if entropy < 4.0 {
		return "Low entropy - highly repetitive binary data"
	} else {
		return "Mixed binary data"
	}
}

func printVerboseReport(report *EntropyReport) {
	fmt.Printf("ENTROPY ANALYSIS REPORT\n")
	fmt.Printf("=================================================================\n\n")

	fmt.Printf("FILE INFORMATION\n")
	fmt.Printf("-----------------------------------------------------------------\n")
	fmt.Printf("  Path               : %s\n", report.Path)
	fmt.Printf("  Size               : %d bytes (%s)\n", report.Size, humanBytes(report.Size))
	fmt.Printf("  SHA256             : %s\n", report.SHA256)
	fmt.Printf("  Analysis time      : %v\n\n", report.AnalysisTime)

	fmt.Printf("ENTROPY METRICS\n")
	fmt.Printf("-----------------------------------------------------------------\n")
	fmt.Printf("  Shannon entropy    : %.6f bits per byte\n", report.Entropy)
	fmt.Printf("  Maximum entropy    : %.6f bits per byte\n", report.MaxEntropy)
	fmt.Printf("  Entropy ratio      : %.2f%%\n", report.EntropyRatio*100)
	fmt.Printf("  Printable ratio    : %.2f%%\n", report.PrintableRatio*100)
	fmt.Printf("  Null byte ratio    : %.2f%%\n\n", report.NullRatio*100)

	fmt.Printf("CLASSIFICATION\n")
	fmt.Printf("-----------------------------------------------------------------\n")
	fmt.Printf("  Likely text        : %s\n", map[bool]string{true: "YES", false: "NO"}[report.LikelyText])
	fmt.Printf("  File type guess    : %s\n\n", getFileType(report.Entropy, report.PrintableRatio, report.NullRatio))

	fmt.Printf("TOP 10 MOST FREQUENT BYTES\n")
	fmt.Printf("-----------------------------------------------------------------\n")
	fmt.Printf("  %-8s %-12s %-10s %-8s\n", "Byte", "Hex", "Count", "Percentage")
	fmt.Printf("  %-8s %-12s %-10s %-8s\n", "----", "---", "-----", "----------")
	for i, item := range report.TopBytes {
		percentage := float64(item.Count) / float64(report.Size) * 100
		char := "."
		if item.Byte >= 32 && item.Byte <= 126 {
			char = fmt.Sprintf("'%c'", item.Byte)
		} else if item.Byte == 9 {
			char = "'\\t'"
		} else if item.Byte == 10 {
			char = "'\\n'"
		} else if item.Byte == 13 {
			char = "'\\r'"
		} else if item.Byte == 0 {
			char = "'\\0'"
		}
		fmt.Printf("  #%-2d %-8s 0x%02x     %-10d %6.2f%%\n", i+1, char, item.Byte, item.Count, percentage)
	}

	if len(report.ByteHistogram) > 0 {
		fmt.Printf("\nBYTE DISTRIBUTION STATISTICS\n")
		fmt.Printf("-----------------------------------------------------------------\n")
		
		var uniqueBytes int
		var maxCount int64
		var minCount int64 = report.Size
		for _, count := range report.ByteHistogram {
			uniqueBytes++
			if int64(count) > maxCount {
				maxCount = int64(count)
			}
			if int64(count) < minCount {
				minCount = int64(count)
			}
		}
		
		fmt.Printf("  Unique byte values : %d / 256 (%.1f%%)\n", uniqueBytes, float64(uniqueBytes)/256*100)
		fmt.Printf("  Max frequency      : %d bytes\n", maxCount)
		fmt.Printf("  Min frequency      : %d bytes\n", minCount)
		
		if minCount > 0 {
			ratio := float64(maxCount) / float64(minCount)
			fmt.Printf("  Max/Min ratio      : %.2f\n", ratio)
		}
	}

	fmt.Printf("\nINTERPRETATION\n")
	fmt.Printf("-----------------------------------------------------------------\n")
	
	if report.EntropyRatio < 0.3 {
		fmt.Printf("  Very low entropy: The file is highly repetitive.\n")
		fmt.Printf("     This could indicate:\n")
		fmt.Printf("     - Sparse or highly structured data\n")
		fmt.Printf("     - Run-length encoded data\n")
		fmt.Printf("     - Files with large repeated patterns\n")
	} else if report.EntropyRatio > 0.9 {
		fmt.Printf("  Very high entropy: The file appears random.\n")
		fmt.Printf("     This could indicate:\n")
		fmt.Printf("     - Encrypted data\n")
		fmt.Printf("     - Compressed data\n")
		fmt.Printf("     - Random or pseudo-random data\n")
	} else {
		fmt.Printf("  Moderate entropy: The file has balanced characteristics.\n")
		fmt.Printf("     This could indicate:\n")
		fmt.Printf("     - Mixed content (text + binary)\n")
		fmt.Printf("     - Partially compressed data\n")
		fmt.Printf("     - Normal binary executables\n")
	}

	fmt.Printf("\n")
}

func printSimpleReport(report *EntropyReport) {
	fmt.Printf("path            : %s\n", report.Path)
	fmt.Printf("size            : %d (%s)\n", report.Size, humanBytes(report.Size))
	fmt.Printf("sha256          : %s\n", report.SHA256)
	fmt.Printf("entropy         : %.4f bits/byte\n", report.Entropy)
	fmt.Printf("entropy_ratio   : %.2f%%\n", report.EntropyRatio*100)
	fmt.Printf("printable_ratio : %.2f%%\n", report.PrintableRatio*100)
	fmt.Printf("null_ratio      : %.2f%%\n", report.NullRatio*100)
	if report.LikelyText {
		fmt.Printf("likely_text     : yes\n")
	} else {
		fmt.Printf("likely_text     : no\n")
	}
	fmt.Printf("top_bytes       :\n")
	for _, item := range report.TopBytes {
		percentage := float64(item.Count) / float64(report.Size) * 100
		fmt.Printf("  0x%02x  %d  (%.2f%%)\n", item.Byte, item.Count, percentage)
	}
}

type Config struct {
	Path      string
	JSON      bool
	Verbose   bool
	ChunkSize int
}

func parseArgs(args []string) (*Config, error) {
	cfg := &Config{
		ChunkSize: 1024 * 1024,
		Verbose:   false,
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]

		switch arg {
		case "--json":
			cfg.JSON = true
		case "--verbose", "-v":
			cfg.Verbose = true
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
		case "--version":
			fmt.Fprintf(os.Stderr, "entropy-inspector version 2.0.0\n")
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
	fmt.Fprintln(os.Stderr, "  entropy-inspector [options] <path>")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Options:")
	fmt.Fprintln(os.Stderr, "  --json                 output JSON format")
	fmt.Fprintln(os.Stderr, "  --verbose, -v          verbose output with detailed analysis")
	fmt.Fprintln(os.Stderr, "  --chunk-size N         read chunk size in bytes (default: 1048576)")
	fmt.Fprintln(os.Stderr, "  --version              show version")
	fmt.Fprintln(os.Stderr, "  --help, -h             show this help message")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Examples:")
	fmt.Fprintln(os.Stderr, "  entropy-inspector file.txt")
	fmt.Fprintln(os.Stderr, "  entropy-inspector --json --verbose binary.dat")
	fmt.Fprintln(os.Stderr, "  entropy-inspector --chunk-size 4096 document.pdf")
}

func main() {
	cfg, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "input error: %v\n", err)
		os.Exit(1)
	}

	analyzer, err := NewFileEntropyAnalyzer(cfg.ChunkSize, cfg.Verbose)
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

	if cfg.Verbose {
		printVerboseReport(report)
	} else {
		printSimpleReport(report)
	}
}
