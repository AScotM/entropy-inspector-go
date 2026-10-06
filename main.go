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
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultChunkSize = 1024 * 1024
	maxChunkSize     = 256 * 1024 * 1024
	defaultTopCount  = 10
	version          = "3.0.0"
)

type ByteFrequency struct {
	Byte       int     `json:"byte"`
	Count      uint64  `json:"count"`
	Ratio      float64 `json:"ratio"`
	Percentage float64 `json:"percentage"`
	Display    string  `json:"display"`
}

type EntropyReport struct {
	Path             string          `json:"path"`
	Size             int64           `json:"size"`
	SHA256           string          `json:"sha256"`
	Entropy          float64         `json:"entropy"`
	MaxEntropy       float64         `json:"max_entropy"`
	EntropyRatio     float64         `json:"entropy_ratio"`
	EntropyLevel     string          `json:"entropy_level"`
	PrintableRatio   float64         `json:"printable_ratio"`
	NullRatio        float64         `json:"null_ratio"`
	UTF8Valid        bool            `json:"utf8_valid"`
	UTF8Printable    float64         `json:"utf8_printable_ratio"`
	LikelyText       bool            `json:"likely_text"`
	Classification   string          `json:"classification"`
	UniqueBytes      int             `json:"unique_bytes"`
	TopBytes         []ByteFrequency `json:"top_bytes"`
	AnalysisTimeMS   float64         `json:"analysis_time_ms"`
	ChunksProcessed  uint64          `json:"chunks_processed"`
	ConfiguredChunk  int             `json:"configured_chunk_size"`
}

type FileEntropyAnalyzer struct {
	ChunkSize int
	TopCount  int
	Verbose   bool
}

func NewFileEntropyAnalyzer(chunkSize, topCount int, verbose bool) (*FileEntropyAnalyzer, error) {
	if chunkSize <= 0 {
		return nil, errors.New("chunk size must be positive")
	}

	if chunkSize > maxChunkSize {
		return nil, fmt.Errorf(
			"chunk size exceeds maximum of %d bytes",
			maxChunkSize,
		)
	}

	if topCount <= 0 {
		return nil, errors.New("top count must be positive")
	}

	if topCount > 256 {
		return nil, errors.New("top count cannot exceed 256")
	}

	return &FileEntropyAnalyzer{
		ChunkSize: chunkSize,
		TopCount:  topCount,
		Verbose:   verbose,
	}, nil
}

func (a *FileEntropyAnalyzer) Analyze(path string) (*EntropyReport, error) {
	startTime := time.Now()

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("file not found: %s", path)
		}
		return nil, fmt.Errorf("cannot open %s: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot stat %s: %w", path, err)
	}

	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}

	if a.Verbose {
		fmt.Fprintf(os.Stderr, "Analyzing file: %s\n", path)
		fmt.Fprintf(
			os.Stderr,
			"File size: %d bytes (%s)\n",
			info.Size(),
			humanBytes(info.Size()),
		)
		fmt.Fprintf(
			os.Stderr,
			"Chunk size: %d bytes (%s)\n",
			a.ChunkSize,
			humanBytes(int64(a.ChunkSize)),
		)
	}

	hasher := sha256.New()

	var counts [256]uint64
	var total int64
	var printable int64
	var nulls int64
	var chunksProcessed uint64

	buf := make([]byte, a.ChunkSize)
	utf8Data := make([]byte, 0, minInt64(info.Size(), 16*1024*1024))

	if a.Verbose {
		fmt.Fprintln(os.Stderr, "Processing file...")
	}

	for {
		n, readErr := f.Read(buf)

		if n > 0 {
			chunk := buf[:n]

			if _, err := hasher.Write(chunk); err != nil {
				return nil, fmt.Errorf("hashing failed for %s: %w", path, err)
			}

			total += int64(n)
			chunksProcessed++

			for _, b := range chunk {
				counts[int(b)]++

				if isASCIIPrintable(b) {
					printable++
				}

				if b == 0 {
					nulls++
				}
			}

			if len(utf8Data) < cap(utf8Data) {
				remaining := cap(utf8Data) - len(utf8Data)

				if n <= remaining {
					utf8Data = append(utf8Data, chunk...)
				} else {
					utf8Data = append(utf8Data, chunk[:remaining]...)
				}
			}

			if a.Verbose && chunksProcessed%100 == 0 && info.Size() > 0 {
				progress := float64(total) / float64(info.Size()) * 100.0
				if progress > 100.0 {
					progress = 100.0
				}

				fmt.Fprintf(
					os.Stderr,
					"Progress: %6.2f%%  %s / %s\r",
					progress,
					humanBytes(total),
					humanBytes(info.Size()),
				)
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}

			return nil, fmt.Errorf("error reading %s: %w", path, readErr)
		}
	}

	if a.Verbose && chunksProcessed >= 100 {
		fmt.Fprintln(os.Stderr)
	}

	entropy := shannonEntropy(counts[:], total)
	maxEntropy := 8.0

	entropyRatio := 0.0
	if maxEntropy > 0 {
		entropyRatio = entropy / maxEntropy
	}

	printableRatio := safeRatio(printable, total)
	nullRatio := safeRatio(nulls, total)

	utf8Valid, utf8PrintableRatio := analyzeUTF8(utf8Data, total)

	likelyText := classifyLikelyText(
		total,
		printableRatio,
		nullRatio,
		utf8Valid,
		utf8PrintableRatio,
		entropy,
	)

	uniqueBytes := countUniqueBytes(counts[:])

	topBytes := makeTopBytes(
		counts[:],
		total,
		a.TopCount,
	)

	entropyLevel := getEntropyLevel(entropy)

	classification := classifyContent(
		total,
		entropy,
		printableRatio,
		nullRatio,
		utf8Valid,
		utf8PrintableRatio,
		likelyText,
		uniqueBytes,
	)

	analysisTime := time.Since(startTime)

	report := &EntropyReport{
		Path:            path,
		Size:            total,
		SHA256:          fmt.Sprintf("%x", hasher.Sum(nil)),
		Entropy:         entropy,
		MaxEntropy:      maxEntropy,
		EntropyRatio:    entropyRatio,
		EntropyLevel:    entropyLevel,
		PrintableRatio:  printableRatio,
		NullRatio:       nullRatio,
		UTF8Valid:       utf8Valid,
		UTF8Printable:   utf8PrintableRatio,
		LikelyText:      likelyText,
		Classification:  classification,
		UniqueBytes:     uniqueBytes,
		TopBytes:        topBytes,
		AnalysisTimeMS:  float64(analysisTime.Microseconds()) / 1000.0,
		ChunksProcessed: chunksProcessed,
		ConfiguredChunk: a.ChunkSize,
	}

	if a.Verbose {
		fmt.Fprintf(
			os.Stderr,
			"Analysis completed in %.3f ms\n",
			report.AnalysisTimeMS,
		)
	}

	return report, nil
}

func shannonEntropy(counts []uint64, total int64) float64 {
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

func safeRatio(value, total int64) float64 {
	if total <= 0 {
		return 0.0
	}

	return float64(value) / float64(total)
}

func isASCIIPrintable(b byte) bool {
	return (b >= 32 && b <= 126) ||
		b == '\t' ||
		b == '\n' ||
		b == '\r'
}

func analyzeUTF8(data []byte, totalSize int64) (bool, float64) {
	if totalSize == 0 {
		return true, 1.0
	}

	if len(data) == 0 {
		return false, 0.0
	}

	if !utf8.Valid(data) {
		return false, 0.0
	}

	var totalRunes int64
	var printableRunes int64

	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if size == 0 {
			break
		}

		totalRunes++

		if isPrintableRune(r) {
			printableRunes++
		}

		data = data[size:]
	}

	if totalRunes == 0 {
		return true, 1.0
	}

	return true, float64(printableRunes) / float64(totalRunes)
}

func isPrintableRune(r rune) bool {
	if r == '\t' || r == '\n' || r == '\r' {
		return true
	}

	if unicode.IsPrint(r) {
		return true
	}

	return false
}

func classifyLikelyText(
	total int64,
	printableRatio float64,
	nullRatio float64,
	utf8Valid bool,
	utf8PrintableRatio float64,
	entropy float64,
) bool {
	if total == 0 {
		return false
	}

	if nullRatio > 0.001 {
		return false
	}

	if utf8Valid && utf8PrintableRatio >= 0.90 && entropy <= 7.5 {
		return true
	}

	if printableRatio >= 0.85 && entropy <= 7.5 {
		return true
	}

	return false
}

func countUniqueBytes(counts []uint64) int {
	unique := 0

	for _, count := range counts {
		if count > 0 {
			unique++
		}
	}

	return unique
}

func makeTopBytes(
	counts []uint64,
	total int64,
	limit int,
) []ByteFrequency {
	rows := make([]ByteFrequency, 0, 256)

	for value, count := range counts {
		if count == 0 {
			continue
		}

		ratio := 0.0
		if total > 0 {
			ratio = float64(count) / float64(total)
		}

		rows = append(rows, ByteFrequency{
			Byte:       value,
			Count:      count,
			Ratio:      ratio,
			Percentage: ratio * 100.0,
			Display:    displayByte(value),
		})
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

func displayByte(value int) string {
	switch value {
	case 0:
		return "\\0"
	case 9:
		return "\\t"
	case 10:
		return "\\n"
	case 13:
		return "\\r"
	case 32:
		return "space"
	}

	if value >= 33 && value <= 126 {
		return fmt.Sprintf("%c", byte(value))
	}

	return "."
}

func getEntropyLevel(entropy float64) string {
	switch {
	case entropy < 2.0:
		return "very low"
	case entropy < 4.0:
		return "low"
	case entropy < 6.0:
		return "moderate"
	case entropy < 7.5:
		return "high"
	default:
		return "very high"
	}
}

func classifyContent(
	total int64,
	entropy float64,
	printableRatio float64,
	nullRatio float64,
	utf8Valid bool,
	utf8PrintableRatio float64,
	likelyText bool,
	uniqueBytes int,
) string {
	if total == 0 {
		return "empty file"
	}

	if likelyText {
		switch {
		case entropy < 4.0:
			return "text-like data with strong structure or repetition"
		case entropy < 6.5:
			return "text-like data"
		default:
			return "high-entropy text-like data"
		}
	}

	if nullRatio >= 0.50 {
		return "binary data with a high proportion of null bytes"
	}

	if entropy >= 7.8 && uniqueBytes >= 240 {
		return "high-entropy binary data consistent with compressed, encrypted, or random-like content"
	}

	if entropy >= 7.0 {
		return "high-entropy binary or mixed data"
	}

	if entropy < 2.0 {
		return "very low-entropy repetitive or sparse data"
	}

	if entropy < 4.0 {
		return "low-entropy structured or repetitive data"
	}

	if utf8Valid && utf8PrintableRatio >= 0.70 {
		return "mixed data containing substantial UTF-8-readable content"
	}

	if printableRatio >= 0.60 {
		return "mixed data containing substantial ASCII-readable content"
	}

	return "mixed or structured binary data"
}

func humanBytes(value int64) string {
	if value < 0 {
		return fmt.Sprintf("%d B", value)
	}

	units := []string{
		"B",
		"KiB",
		"MiB",
		"GiB",
		"TiB",
		"PiB",
		"EiB",
	}

	size := float64(value)
	index := 0

	for size >= 1024.0 && index < len(units)-1 {
		size /= 1024.0
		index++
	}

	if index == 0 {
		return fmt.Sprintf("%d %s", value, units[index])
	}

	return fmt.Sprintf("%.2f %s", size, units[index])
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}

	return "no"
}

func printSimpleReport(report *EntropyReport) {
	fmt.Printf("path             : %s\n", report.Path)
	fmt.Printf(
		"size             : %d (%s)\n",
		report.Size,
		humanBytes(report.Size),
	)
	fmt.Printf("sha256           : %s\n", report.SHA256)
	fmt.Printf("entropy          : %.4f bits/byte\n", report.Entropy)
	fmt.Printf("entropy_level    : %s\n", report.EntropyLevel)
	fmt.Printf("entropy_ratio    : %.2f%%\n", report.EntropyRatio*100.0)
	fmt.Printf("printable_ratio  : %.2f%%\n", report.PrintableRatio*100.0)
	fmt.Printf("null_ratio       : %.2f%%\n", report.NullRatio*100.0)
	fmt.Printf("utf8_valid       : %s\n", yesNo(report.UTF8Valid))
	fmt.Printf("utf8_printable   : %.2f%%\n", report.UTF8Printable*100.0)
	fmt.Printf("likely_text      : %s\n", yesNo(report.LikelyText))
	fmt.Printf("unique_bytes     : %d / 256\n", report.UniqueBytes)
	fmt.Printf("classification   : %s\n", report.Classification)
	fmt.Printf("analysis_time_ms : %.3f\n", report.AnalysisTimeMS)

	fmt.Println("top_bytes        :")

	if len(report.TopBytes) == 0 {
		fmt.Println("  none")
		return
	}

	for _, item := range report.TopBytes {
		fmt.Printf(
			"  0x%02x  %-7s  %-12d %6.2f%%\n",
			item.Byte,
			item.Display,
			item.Count,
			item.Percentage,
		)
	}
}

func printVerboseReport(report *EntropyReport) {
	fmt.Println("ENTROPY INSPECTOR")
	fmt.Println(strings.Repeat("=", 72))
	fmt.Println()

	fmt.Println("FILE")
	fmt.Println(strings.Repeat("-", 72))
	fmt.Printf("  Path             : %s\n", report.Path)
	fmt.Printf(
		"  Size             : %d bytes (%s)\n",
		report.Size,
		humanBytes(report.Size),
	)
	fmt.Printf("  SHA-256          : %s\n", report.SHA256)
	fmt.Printf("  Chunks processed : %d\n", report.ChunksProcessed)
	fmt.Printf(
		"  Chunk size       : %d bytes (%s)\n",
		report.ConfiguredChunk,
		humanBytes(int64(report.ConfiguredChunk)),
	)
	fmt.Printf("  Analysis time    : %.3f ms\n", report.AnalysisTimeMS)
	fmt.Println()

	fmt.Println("ENTROPY")
	fmt.Println(strings.Repeat("-", 72))
	fmt.Printf(
		"  Shannon entropy  : %.6f bits/byte\n",
		report.Entropy,
	)
	fmt.Printf(
		"  Maximum entropy  : %.6f bits/byte\n",
		report.MaxEntropy,
	)
	fmt.Printf(
		"  Entropy ratio    : %.2f%%\n",
		report.EntropyRatio*100.0,
	)
	fmt.Printf("  Entropy level    : %s\n", report.EntropyLevel)
	fmt.Println()

	fmt.Println("CONTENT")
	fmt.Println(strings.Repeat("-", 72))
	fmt.Printf(
		"  ASCII printable  : %.2f%%\n",
		report.PrintableRatio*100.0,
	)
	fmt.Printf(
		"  Null bytes       : %.2f%%\n",
		report.NullRatio*100.0,
	)
	fmt.Printf(
		"  Valid UTF-8      : %s\n",
		yesNo(report.UTF8Valid),
	)
	fmt.Printf(
		"  UTF-8 printable  : %.2f%%\n",
		report.UTF8Printable*100.0,
	)
	fmt.Printf(
		"  Unique bytes     : %d / 256 (%.2f%%)\n",
		report.UniqueBytes,
		float64(report.UniqueBytes)/256.0*100.0,
	)
	fmt.Printf(
		"  Likely text      : %s\n",
		yesNo(report.LikelyText),
	)
	fmt.Printf(
		"  Classification   : %s\n",
		report.Classification,
	)
	fmt.Println()

	fmt.Printf("TOP %d BYTES\n", len(report.TopBytes))
	fmt.Println(strings.Repeat("-", 72))
	fmt.Printf(
		"  %-5s %-8s %-10s %14s %11s\n",
		"Rank",
		"Byte",
		"Display",
		"Count",
		"Percentage",
	)
	fmt.Printf(
		"  %-5s %-8s %-10s %14s %11s\n",
		"----",
		"----",
		"-------",
		"-----",
		"----------",
	)

	if len(report.TopBytes) == 0 {
		fmt.Println("  no byte data")
	} else {
		for i, item := range report.TopBytes {
			fmt.Printf(
				"  %-5d 0x%02x     %-10s %14d %10.2f%%\n",
				i+1,
				item.Byte,
				item.Display,
				item.Count,
				item.Percentage,
			)
		}
	}

	fmt.Println()
	fmt.Println("INTERPRETATION")
	fmt.Println(strings.Repeat("-", 72))
	printInterpretation(report)
	fmt.Println()
}

func printInterpretation(report *EntropyReport) {
	if report.Size == 0 {
		fmt.Println("  The file is empty and contains no byte distribution to analyze.")
		return
	}

	if report.LikelyText {
		fmt.Println("  The byte distribution is consistent with text-like content.")

		if report.UTF8Valid {
			fmt.Println("  The inspected text sample is valid UTF-8.")
		}

		if report.Entropy >= 6.5 {
			fmt.Println("  The text-like content has relatively high entropy.")
		} else if report.Entropy < 4.0 {
			fmt.Println("  The content shows substantial structure or repetition.")
		}

		return
	}

	if report.NullRatio >= 0.50 {
		fmt.Println("  Null bytes dominate a large portion of the file.")
		fmt.Println("  This is consistent with sparse or strongly structured binary data.")
		return
	}

	if report.Entropy >= 7.8 {
		fmt.Println("  The file has a near-uniform byte distribution.")
		fmt.Println("  Compression, encryption, or random-like data are possible explanations.")
		fmt.Println("  Entropy alone cannot reliably distinguish between those cases.")
		return
	}

	if report.Entropy < 2.0 {
		fmt.Println("  The file has very low entropy and strong byte repetition.")
		fmt.Println("  Sparse data, repeated patterns, or simple structured data are possible.")
		return
	}

	if report.Entropy < 4.0 {
		fmt.Println("  The file has relatively low entropy.")
		fmt.Println("  Its byte distribution suggests substantial structure or repetition.")
		return
	}

	fmt.Println("  The file has a mixed byte distribution.")
	fmt.Println("  Its entropy alone does not identify a specific encoding or file type.")
}

type Config struct {
	Path      string
	JSON      bool
	Verbose   bool
	ChunkSize int
	TopCount  int
}

func parseArgs(args []string) (*Config, error) {
	cfg := &Config{
		ChunkSize: defaultChunkSize,
		TopCount:  defaultTopCount,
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

			value, err := parsePositiveInt(args[i], "--chunk-size")
			if err != nil {
				return nil, err
			}

			if value > maxChunkSize {
				return nil, fmt.Errorf(
					"--chunk-size cannot exceed %d bytes",
					maxChunkSize,
				)
			}

			cfg.ChunkSize = value

		case "--top":
			i++

			if i >= len(args) {
				return nil, errors.New("missing value for --top")
			}

			value, err := parsePositiveInt(args[i], "--top")
			if err != nil {
				return nil, err
			}

			if value > 256 {
				return nil, errors.New("--top cannot exceed 256")
			}

			cfg.TopCount = value

		case "--version":
			fmt.Printf("entropy-inspector %s\n", version)
			os.Exit(0)

		case "--help", "-h":
			printHelp()
			os.Exit(0)

		default:
			if strings.HasPrefix(arg, "-") {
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

	if cfg.JSON && cfg.Verbose {
		return nil, errors.New("--json and --verbose cannot be used together")
	}

	return cfg, nil
}

func parsePositiveInt(value, option string) (int, error) {
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("invalid value for %s: %s", option, value)
	}

	return parsed, nil
}

func printHelp() {
	fmt.Println("entropy-inspector")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  entropy-inspector [options] <path>")
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  --json                 output JSON")
	fmt.Println("  --verbose, -v          show detailed analysis")
	fmt.Printf(
		"  --chunk-size N         read chunk size in bytes (default: %d)\n",
		defaultChunkSize,
	)
	fmt.Printf(
		"  --top N                number of frequent bytes to show (default: %d)\n",
		defaultTopCount,
	)
	fmt.Println("  --version              show version")
	fmt.Println("  --help, -h             show help")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  entropy-inspector file.txt")
	fmt.Println("  entropy-inspector -v file.txt")
	fmt.Println("  entropy-inspector --top 20 binary.dat")
	fmt.Println("  entropy-inspector --json document.pdf")
	fmt.Println("  entropy-inspector --chunk-size 4194304 image.bin")
}

func minInt64(value int64, maximum int) int {
	if value <= 0 {
		return 0
	}

	if value > int64(maximum) {
		return maximum
	}

	return int(value)
}

func main() {
	cfg, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "input error: %v\n", err)
		fmt.Fprintf(os.Stderr, "try --help for usage\n")
		os.Exit(1)
	}

	analyzer, err := NewFileEntropyAnalyzer(
		cfg.ChunkSize,
		cfg.TopCount,
		cfg.Verbose,
	)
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
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)

		if err := encoder.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "json error: %v\n", err)
			os.Exit(3)
		}

		return
	}

	if cfg.Verbose {
		printVerboseReport(report)
		return
	}

	printSimpleReport(report)
}
