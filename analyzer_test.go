// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"
)

func testAnalyzer(t *testing.T, chunkSize int) *FileEntropyAnalyzer {
	t.Helper()
	a, err := NewFileEntropyAnalyzer(chunkSize, 256, false)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func makeFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sample.dat")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKnownEntropy(t *testing.T) {
	uniform := make([]byte, 256)
	for i := range uniform {
		uniform[i] = byte(i)
	}

	tests := []struct {
		name      string
		data      []byte
		entropy   float64
		unique    int
		nullRatio float64
	}{
		{"empty", nil, 0, 0, 0},
		{"constant", bytes.Repeat([]byte{0}, 512), 0, 1, 1},
		{"balanced", []byte("ABABABAB"), 1, 2, 0},
		{"uniform", uniform, 8, 256, 1.0 / 256},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			a := testAnalyzer(t, 7)
			report, err := a.Analyze(makeFile(t, test.data))
			if err != nil {
				t.Fatal(err)
			}
			if math.Abs(report.Entropy-test.entropy) > 1e-12 ||
				report.UniqueBytes != test.unique || report.NullRatio != test.nullRatio {
				t.Fatalf("unexpected report: %+v", report)
			}
			hash := sha256.Sum256(test.data)
			if report.SHA256 != hex.EncodeToString(hash[:]) ||
				report.Size != int64(len(test.data)) {
				t.Fatal("size or SHA-256 mismatch")
			}
			if report.TopBytes == nil || len(report.TopBytes) != test.unique {
				t.Fatal("unexpected top byte count")
			}
		})
	}
}

func TestUTF8AcrossEveryChunkBoundary(t *testing.T) {
	cases := [][]byte{
		nil,
		[]byte("Vilnius, Lietuva: ąčęėįšųūž\n🌱"),
		[]byte("A\uFFFDZ"),
		[]byte("A\x00Z"),
		{0xf0, 0x9f, 0x8c}, // truncated four-byte rune
		{0xc0, 0xaf},       // invalid overlong form
		{0xed, 0xa0, 0x80}, // UTF-16 surrogate
		{'A', 0xe2, 'B'},
		{0xff, 'A'},
	}
	for i, data := range cases {
		for size := 1; size <= 9; size++ {
			scanner := newUTF8Scanner()
			for offset := 0; offset < len(data); offset += size {
				end := offset + size
				if end > len(data) {
					end = len(data)
				}
				scanner.Write(data[offset:end])
			}
			valid, ratio := scanner.Result()
			if valid != utf8.Valid(data) {
				t.Fatalf("case %d, chunk %d: invalid result %v", i, size, valid)
			}
			if !valid {
				if ratio != 0 {
					t.Fatalf("invalid UTF-8 must have printable ratio 0")
				}
				continue
			}
			runes := []rune(string(data))
			want := 1.0
			if len(runes) != 0 {
				printable := 0
				for _, r := range runes {
					if isPrintableRune(r) {
						printable++
					}
				}
				want = float64(printable) / float64(len(runes))
			}
			if ratio != want {
				t.Fatalf("case %d, chunk %d: ratio %f, want %f", i, size, ratio, want)
			}
		}
	}
}

func TestUTF8BeyondOldSampleLimit(t *testing.T) {
	const oldLimit = 16 * 1024 * 1024
	a := testAnalyzer(t, 64*1024)
	invalid := append(bytes.Repeat([]byte{'A'}, oldLimit), 0xff)
	report, err := a.Analyze(makeFile(t, invalid))
	if err != nil {
		t.Fatal(err)
	}
	if report.UTF8Valid {
		t.Fatal("invalid byte beyond old sample limit was missed")
	}

	valid := append(bytes.Repeat([]byte{'A'}, oldLimit-1), []byte("ė")...)
	report, err = a.Analyze(makeFile(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	if !report.UTF8Valid || report.UTF8Printable != 1 {
		t.Fatal("valid multibyte rune crossing old sample boundary was rejected")
	}
}

func TestBlocksIndependentOfChunkSize(t *testing.T) {
	data := make([]byte, 2*256+11)
	for i := 0; i < 256; i++ {
		data[256+i] = byte(i)
	}
	for i := 512; i < len(data); i++ {
		data[i] = 'B'
	}
	path := makeFile(t, data)
	var baseline *BlockSummary

	for _, chunkSize := range []int{1, 13, 256, 301, 1024} {
		a := testAnalyzer(t, chunkSize)
		a.BlockSize = 256
		a.BlockTop = 2
		report, err := a.Analyze(path)
		if err != nil {
			t.Fatal(err)
		}
		b := report.Blocks
		if b.Count != 3 || b.PartialSize != 11 ||
			b.MinEntropy != 0 || b.MaxEntropy != 8 ||
			math.Abs(b.MeanEntropy-8.0/3) > 1e-12 {
			t.Fatalf("unexpected block summary: %+v", b)
		}
		if len(b.Highest) != 2 || b.Highest[0].Offset != 256 ||
			b.Highest[0].Size != 256 || b.Highest[1].Offset != 0 ||
			len(b.Lowest) != 2 || b.Lowest[0].Offset != 0 ||
			b.Lowest[1].Offset != 512 || b.Lowest[1].Size != 11 {
			t.Fatalf("unexpected block rankings: %+v", b)
		}
		if baseline != nil && !reflect.DeepEqual(baseline, b) {
			t.Fatalf("block results differ for I/O chunk size %d", chunkSize)
		}
		baseline = b
	}
}

func TestEmptyBlockReport(t *testing.T) {
	a := testAnalyzer(t, 32)
	a.BlockSize = 256
	report, err := a.Analyze(makeFile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	b := report.Blocks
	if b.Count != 0 || b.PartialSize != 0 || b.MeanEntropy != 0 ||
		b.Highest == nil || b.Lowest == nil ||
		len(b.Highest) != 0 || len(b.Lowest) != 0 {
		t.Fatalf("empty block report: %+v", b)
	}
}

func TestBoundedBlockRanking(t *testing.T) {
	b := newBlockAnalyzer(256, 3)
	for i := 0; i < 500; i++ {
		b.Write(make([]byte, 256))
	}
	s := b.Finish()
	if s.Count != 500 || len(s.Highest) != 3 || len(s.Lowest) != 3 {
		t.Fatal("block lists are not bounded")
	}
	for i := 0; i < 3; i++ {
		if s.Lowest[i].Offset != int64(i*256) || s.Highest[i].Offset != int64(i*256) {
			t.Fatal("ties must preserve earliest offset")
		}
	}
}

func TestReadSizeMismatch(t *testing.T) {
	a := testAnalyzer(t, 4)
	for _, size := range []int64{0, 2, 4} {
		_, err := a.analyzeReader(strings.NewReader("abc"), size, io.Discard)
		if err == nil {
			t.Fatalf("expected size mismatch for size %d", size)
		}
	}
}

func TestRejectFIFOAndDirectory(t *testing.T) {
	a := testAnalyzer(t, 1024)
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Skipf("cannot create FIFO: %v", err)
	}
	for _, path := range []string{dir, fifo} {
		if _, err := a.Analyze(path); err == nil {
			t.Fatalf("expected rejection of non-regular file %s", path)
		}
	}
}

func TestFileChangedOrReplaced(t *testing.T) {
	t.Run("changed-size", func(t *testing.T) {
		path := makeFile(t, []byte("sample"))
		f, before, err := openRegularFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := os.WriteFile(path, []byte("different size"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := verifyFileStable(f, path, before); err == nil {
			t.Fatal("modified file was accepted")
		}
	})
	t.Run("replaced-path", func(t *testing.T) {
		path := makeFile(t, []byte("sample"))
		f, before, err := openRegularFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		replacement := filepath.Join(filepath.Dir(path), "replacement")
		if err := os.WriteFile(replacement, []byte("sample"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacement, path); err != nil {
			t.Fatal(err)
		}
		if err := verifyFileStable(f, path, before); err == nil {
			t.Fatal("replacement inode was accepted")
		}
	})
}

func TestCLI(t *testing.T) {
	path := makeFile(t, []byte("test\n"))
	var out, diagnostics bytes.Buffer
	code := run([]string{path, "--json", "--verbose", "--block-size=256"}, &out, &diagnostics)
	if code != 0 {
		t.Fatalf("code %d: %s", code, diagnostics.String())
	}
	var report EntropyReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if report.Blocks == nil || report.Size != 5 || !report.UTF8Valid {
		t.Fatalf("unexpected report %+v", report)
	}
	if diagnostics.Len() == 0 {
		t.Fatal("expected verbose progress on stderr")
	}

	cfg, err := parseArgs([]string{"--", "-filename"})
	if err != nil || cfg.Path != "-filename" {
		t.Fatal("end-of-options marker not honored")
	}
	for _, args := range [][]string{
		{"--chunk-size", "0", path}, {"--top", "257", path},
		{"--block-size", "255", path}, {"--block-top", "2", path},
		{"--block-size", "256", "--block-top", "101", path},
		{"--json=yes", path}, {"--unknown", path}, {path, path},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("accepted invalid arguments: %v", args)
		}
	}
}

func FuzzUTF8Agreement(f *testing.F) {
	f.Add([]byte("ąčęė🌱"), uint8(1))
	f.Add([]byte{0xe2, 0x82}, uint8(1))
	f.Add([]byte{0xef, 0xbf, 0xbd}, uint8(3))
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		s := newUTF8Scanner()
		size := int(chunk) + 1
		for offset := 0; offset < len(data); {
			end := offset + size
			if end > len(data) {
				end = len(data)
			}
			s.Write(data[offset:end])
			offset = end
		}
		valid, ratio := s.Result()
		if ratio < 0 || ratio > 1 || (!valid && ratio != 0) {
			t.Fatalf("invalid ratio: valid=%v ratio=%f", valid, ratio)
		}
		if valid != utf8.Valid(data) {
			t.Fatal("streaming validator disagrees with utf8.Valid")
		}
	})
}
