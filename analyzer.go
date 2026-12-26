// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"time"
	"unicode"
)

const (
	defaultChunkSize = 1024 * 1024
	maxChunkSize     = 256 * 1024 * 1024
	defaultTopCount  = 10
	minBlockSize     = 256
	maxBlockSize     = 256 * 1024 * 1024
	defaultBlockTop  = 10
	maxBlockTop      = 100
	version          = "4.0.0"
)

type ByteFrequency struct {
	Byte       int     `json:"byte"`
	Count      uint64  `json:"count"`
	Ratio      float64 `json:"ratio"`
	Percentage float64 `json:"percentage"`
	Display    string  `json:"display"`
}

type EntropyReport struct {
	Path            string          `json:"path"`
	Size            int64           `json:"size"`
	SHA256          string          `json:"sha256"`
	Entropy         float64         `json:"entropy"`
	MaxEntropy      float64         `json:"max_entropy"`
	EntropyRatio    float64         `json:"entropy_ratio"`
	EntropyLevel    string          `json:"entropy_level"`
	PrintableRatio  float64         `json:"printable_ratio"`
	NullRatio       float64         `json:"null_ratio"`
	UTF8Valid       bool            `json:"utf8_valid"`
	UTF8Printable   float64         `json:"utf8_printable_ratio"`
	LikelyText      bool            `json:"likely_text"`
	Classification  string          `json:"classification"`
	UniqueBytes     int             `json:"unique_bytes"`
	TopBytes        []ByteFrequency `json:"top_bytes"`
	AnalysisTimeMS  float64         `json:"analysis_time_ms"`
	ChunksProcessed uint64          `json:"chunks_processed"`
	ConfiguredChunk int             `json:"configured_chunk_size"`
	Blocks          *BlockSummary   `json:"blocks,omitempty"`
}

type FileEntropyAnalyzer struct {
	ChunkSize int
	TopCount  int
	BlockSize int
	BlockTop  int
	Verbose   bool
	Progress  io.Writer
}

func NewFileEntropyAnalyzer(chunkSize, topCount int, verbose bool) (*FileEntropyAnalyzer, error) {
	a := &FileEntropyAnalyzer{
		ChunkSize: chunkSize, TopCount: topCount, Verbose: verbose,
		BlockTop: defaultBlockTop, Progress: os.Stderr,
	}
	if err := a.validate(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *FileEntropyAnalyzer) validate() error {
	if a.ChunkSize < 1 || a.ChunkSize > maxChunkSize {
		return fmt.Errorf("chunk size must be between 1 and %d bytes", maxChunkSize)
	}
	if a.TopCount < 1 || a.TopCount > 256 {
		return fmt.Errorf("top count must be between 1 and 256")
	}
	if a.BlockSize != 0 && (a.BlockSize < minBlockSize || a.BlockSize > maxBlockSize) {
		return fmt.Errorf("block size must be between %d and %d bytes", minBlockSize, maxBlockSize)
	}
	if a.BlockSize != 0 && (a.BlockTop < 1 || a.BlockTop > maxBlockTop) {
		return fmt.Errorf("block top must be between 1 and %d", maxBlockTop)
	}
	return nil
}

func (a *FileEntropyAnalyzer) Analyze(path string) (*EntropyReport, error) {
	if err := a.validate(); err != nil {
		return nil, err
	}

	start := time.Now()
	f, initial, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	progress := a.Progress
	if progress == nil {
		progress = io.Discard
	}
	if a.Verbose {
		fmt.Fprintf(progress, "Analyzing %q (%s), chunk size %s\n",
			path, humanBytes(initial.Size()), humanBytes(int64(a.ChunkSize)))
	}

	// Read exactly the initially observed size; a growing file cannot cause
	// an unbounded scan. A final byte probe and metadata check detect changes.
	report, err := a.analyzeReader(f, initial.Size(), progress)
	if err != nil {
		return nil, fmt.Errorf("reading %q: %w", path, err)
	}

	if err := verifyFileStable(f, path, initial); err != nil {
		return nil, err
	}

	report.Path = path
	report.AnalysisTimeMS = float64(time.Since(start)) / float64(time.Millisecond)
	if a.Verbose {
		fmt.Fprintf(progress, "Analysis completed in %.3f ms\n", report.AnalysisTimeMS)
	}
	return report, nil
}

func (a *FileEntropyAnalyzer) analyzeReader(reader io.Reader, expectedSize int64, progress io.Writer) (*EntropyReport, error) {
	if expectedSize < 0 {
		return nil, fmt.Errorf("negative file size")
	}
	if progress == nil {
		progress = io.Discard
	}

	hasher := sha256.New()
	var counts [256]uint64
	var total, printable, nulls int64
	var chunks uint64
	utf8State := newUTF8Scanner()

	var blocks *blockAnalyzer
	if a.BlockSize > 0 {
		blocks = newBlockAnalyzer(a.BlockSize, a.BlockTop)
	}

	// Small files need only a small buffer. A zero-byte file needs none.
	bufferSize := a.ChunkSize
	if expectedSize < int64(bufferSize) {
		bufferSize = int(expectedSize)
	}
	buffer := make([]byte, bufferSize)
	lastProgress := time.Now()

	for total < expectedSize {
		readSize := len(buffer)
		remaining := expectedSize - total
		if remaining < int64(readSize) {
			readSize = int(remaining)
		}

		n, readErr := io.ReadFull(reader, buffer[:readSize])
		if readErr != nil {
			return nil, fmt.Errorf("file ended early or read failed: %w", readErr)
		}

		chunk := buffer[:n]
		// hash.Hash.Write is specified never to return an error.
		_, _ = hasher.Write(chunk)
		total += int64(n)
		chunks++

		for _, b := range chunk {
			counts[b]++
		}

		utf8State.Write(chunk)
		if blocks != nil {
			blocks.Write(chunk)
		}

		if a.Verbose && time.Since(lastProgress) >= time.Second {
			fmt.Fprintf(progress, "Progress: %6.2f%%  %s / %s\n",
				100*safeRatio(total, expectedSize), humanBytes(total), humanBytes(expectedSize))
			lastProgress = time.Now()
		}
	}

	// Checking for more bytes also refuses procfs-style zero-size inputs
	// that actually contain generated data.
	var probe [1]byte
	n, probeErr := io.ReadFull(reader, probe[:])
	if n != 0 {
		return nil, fmt.Errorf("file contains more bytes than its initial size")
	}
	if probeErr != io.EOF {
		return nil, fmt.Errorf("could not verify end of file: %w", probeErr)
	}

	for value, count := range counts {
		if isASCIIPrintable(byte(value)) {
			printable += int64(count)
		}
	}
	nulls = int64(counts[0])

	entropy := shannonEntropy(counts[:], total)
	printableRatio := safeRatio(printable, total)
	nullRatio := safeRatio(nulls, total)
	validUTF8, utf8Printable := utf8State.Result()
	likelyText := classifyLikelyText(total, printableRatio, nullRatio, validUTF8, utf8Printable, entropy)
	unique := countUniqueBytes(counts[:])

	report := &EntropyReport{
		Size: total, SHA256: fmt.Sprintf("%x", hasher.Sum(nil)),
		Entropy: entropy, MaxEntropy: 8, EntropyRatio: entropy / 8,
		EntropyLevel: getEntropyLevel(entropy),
		PrintableRatio: printableRatio, NullRatio: nullRatio,
		UTF8Valid: validUTF8, UTF8Printable: utf8Printable,
		LikelyText: likelyText, UniqueBytes: unique,
		Classification: classifyContent(total, entropy, printableRatio,
			nullRatio, validUTF8, utf8Printable, likelyText, unique),
		TopBytes: makeTopBytes(counts[:], total, a.TopCount),
		ChunksProcessed: chunks, ConfiguredChunk: a.ChunkSize,
	}

	if blocks != nil {
		report.Blocks = blocks.Finish()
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

	return math.Max(0, math.Min(8, entropy))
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

