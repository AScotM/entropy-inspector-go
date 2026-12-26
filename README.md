# Entropy Inspector Go 4.0.0

A dependency-free Linux command-line forensic inspection utility.

Entropy Inspector reads a regular file once and computes SHA-256, Shannon
entropy, byte-frequency statistics, ASCII printability, complete UTF-8
validity, and heuristic content classification. Optional block analysis
can locate regions with markedly different byte distributions.

It does not modify the inspected file.

## Build

Go 1.27 on Linux, using only the Go standard library.

```bash
go version
go build -o entropy-inspector .
./entropy-inspector --version
```

The source is split into plain, editable Go files; build the package with
`go build .` rather than compiling only main.go.

Optional Fedora installation:

```bash
sudo dnf install golang
sudo install -m 0755 entropy-inspector /usr/local/bin/entropy-inspector
```

## Usage

```bash
./entropy-inspector /path/to/file
./entropy-inspector -v /path/to/file
./entropy-inspector --json /path/to/file
./entropy-inspector --top 20 --chunk-size 65536 /path/to/file
./entropy-inspector --block-size 4096 --block-top 10 /path/to/file
./entropy-inspector --json --verbose --block-size 1048576 /path/to/file
```

Use `--` before a filename beginning with a hyphen.

| Option | Meaning |
| --- | --- |
| `--json` | Structured JSON report on stdout. |
| `--verbose`, `-v` | Detailed text report and periodic progress on stderr; compatible with JSON. |
| `--chunk-size N` | Read buffer, in bytes; 1–268435456 (default 1048576). |
| `--top N` | Number of most frequent bytes: 1–256 (default 10). |
| `--block-size N` | Enable block entropy using fixed byte ranges; 256–268435456 bytes. |
| `--block-top N` | Number of highest and lowest entropy blocks to retain; 1–100 (default 10). |
| `--version` | Show version. |
| `--help`, `-h` | Show help. |

Flags can be placed before or after the path; numeric options also support
the `--option=value` syntax. One path is accepted per invocation.

Exit codes: 0 success, 1 invalid input, 2 analysis failed, 3 report output
failed. Diagnostics go to stderr. On analysis failure, no partial report is
returned.

## Metrics

Shannon entropy of a byte distribution is

```text
H = -sum(p(b) * log2(p(b)))
```

where p(b) is the observed frequency of byte b. A constant byte sequence has
zero bits per byte; a uniform distribution across all 256 byte values has
eight bits per byte. Empty input reports zero entropy with no byte rows.
The entropy ratio is H / 8, not an estimate of compression efficiency or
cryptographic randomness.

UTF-8 validation covers the entire scanned file, even multi-byte characters
spanning read-buffer boundaries. Printable UTF-8 ratio counts printable
Unicode runes plus tabs and line breaks. It is zero for invalid UTF-8 and
one (by convention) for empty valid input. The ASCII printable ratio counts
ASCII printable bytes plus tabs and line breaks over all bytes.

Content classifications are heuristics. High entropy is consistent with
compression, encryption, or random-like content, but does not prove any of
them. Zero bytes do not prove physical filesystem sparsity. Analyze formats
and other evidence separately.

### Block inspection

Block boundaries begin at offset zero and do not depend on the I/O buffer
size. The final short block, if any, is included and its actual length is
reported. A small or partial block may have a lower attainable empirical
entropy than a full block, so compare lengths as well as entropy.

The report includes the block count, partial block size, minimum/maximum
entropy, arithmetic mean of block entropies (not weighted by length), and
bounded highest/lowest lists. Rows have decimal byte offsets, actual sizes,
and entropy in bits per byte. Equal entropy values are ordered by earliest
offset. This is a fixed-block summary, not a sliding-window or every-block
export.

The original global report fields are preserved. When blocks are enabled,
a new `blocks` JSON object is included.

## File stability and resource use

- Inputs must be Linux regular files. Directories, FIFOs, sockets and device
  files are rejected before normal opening; the nonblocking open flag also
  protects ordinary FIFO replacement races.
- The scanner reads the initially observed size and verifies EOF. It compares
  file identity, size, mode, modification time and Linux change time before
  and after, including the path's final identity.
- These checks detect many concurrent changes but do not constitute an
  atomic filesystem snapshot. Use a read-only snapshot or offline image for
  evidence where consistency is required. Do not inspect untrusted,
  concurrently modified paths with elevated privileges.
- Special virtual files (such as procfs files with zero reported size but
  generated content) are not supported. The nonblocking flag does not
  guarantee a timeout for ordinary file I/O or remote filesystems.
- Memory is proportional to the configured read buffer (default 1 MiB),
  constant byte-frequency histograms, at most three pending UTF-8 bytes and
  the bounded block rankings. The prior 16 MiB UTF-8 sample allocation is gone.
- All computation is local. No libraries outside the standard library,
  network requests, telemetry, database, or daemon.

## Source layout

```text
main.go           CLI parsing and dispatch
analyzer.go       Streaming statistics and classification
utf8.go           Incremental UTF-8 validator
blocks.go         Bounded fixed-block entropy analysis
file_linux.go     Safe Linux file opening and metadata checks
report.go         Text output
analyzer_test.go  Regression tests and UTF-8 fuzz test
go.mod            Go 1.27 module
Makefile          Build, test, vet and format targets
LICENSE           GNU GPLv3
```

## Testing

```bash
gofmt -w *.go
go test ./...
go vet ./...
go test -fuzz=FuzzUTF8Agreement -fuzztime=15s
go build -o entropy-inspector .
```

Tests cover known entropy distributions, SHA-256, UTF-8 chunk boundaries
and the former 16 MiB limit, partial blocks, chunk independence, bounded
rankings, FIFO refusal, size mismatches, path replacement and CLI/JSON.
The fuzz target compares incremental validity with the standard library.

The development environment used to prepare this release did not contain
a Go compiler. Compilation, gofmt, tests and vet must therefore be run
locally before deployment.

## License

GNU General Public License version 3 or later. See LICENSE.
