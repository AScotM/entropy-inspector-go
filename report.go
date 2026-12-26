// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"fmt"
	"io"
)

func printTextReport(w io.Writer, r *EntropyReport, verbose bool) {
	if verbose {
		fmt.Fprintln(w, "ENTROPY INSPECTOR")
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "path             : %q\n", r.Path)
	fmt.Fprintf(w, "size             : %d (%s)\n", r.Size, humanBytes(r.Size))
	fmt.Fprintf(w, "sha256           : %s\n", r.SHA256)
	fmt.Fprintf(w, "entropy          : %.6f bits/byte\n", r.Entropy)
	fmt.Fprintf(w, "entropy_level    : %s\n", r.EntropyLevel)
	fmt.Fprintf(w, "entropy_ratio    : %.2f%%\n", r.EntropyRatio*100)
	fmt.Fprintf(w, "printable_ratio  : %.2f%%\n", r.PrintableRatio*100)
	fmt.Fprintf(w, "null_ratio       : %.2f%%\n", r.NullRatio*100)
	fmt.Fprintf(w, "utf8_valid       : %s\n", yesNo(r.UTF8Valid))
	fmt.Fprintf(w, "utf8_printable   : %.2f%%\n", r.UTF8Printable*100)
	fmt.Fprintf(w, "likely_text      : %s\n", yesNo(r.LikelyText))
	fmt.Fprintf(w, "unique_bytes     : %d / 256\n", r.UniqueBytes)
	fmt.Fprintf(w, "classification   : %s\n", r.Classification)
	fmt.Fprintf(w, "analysis_time_ms : %.3f\n", r.AnalysisTimeMS)

	if verbose {
		fmt.Fprintf(w, "max_entropy      : %.6f bits/byte\n", r.MaxEntropy)
		fmt.Fprintf(w, "chunks_processed : %d\n", r.ChunksProcessed)
		fmt.Fprintf(w, "chunk_size       : %d (%s)\n", r.ConfiguredChunk,
			humanBytes(int64(r.ConfiguredChunk)))
	}

	fmt.Fprintln(w, "top_bytes        :")
	if len(r.TopBytes) == 0 {
		fmt.Fprintln(w, "  none")
	}
	for _, row := range r.TopBytes {
		fmt.Fprintf(w, "  0x%02x  %-7s  %-12d %6.2f%%\n",
			row.Byte, row.Display, row.Count, row.Percentage)
	}

	if r.Blocks != nil {
		printBlocks(w, r.Blocks)
	}

	if verbose {
		fmt.Fprintln(w, "\nINTERPRETATION")
		if r.Size == 0 {
			fmt.Fprintln(w, "  Empty file: no byte distribution to analyze.")
		} else {
			fmt.Fprintf(w, "  %s.\n", r.Classification)
			if r.UTF8Valid {
				fmt.Fprintln(w, "  The entire scanned file is valid UTF-8.")
			} else {
				fmt.Fprintln(w, "  The scanned file contains invalid or incomplete UTF-8.")
			}
			fmt.Fprintln(w, "  Entropy describes byte frequencies, not file format or cryptographic randomness.")
		}
	}
}

func printBlocks(w io.Writer, summary *BlockSummary) {
	fmt.Fprintln(w, "\nBLOCK ENTROPY")
	fmt.Fprintf(w, "  block size     : %d bytes\n", summary.BlockSize)
	fmt.Fprintf(w, "  blocks         : %d\n", summary.Count)
	fmt.Fprintf(w, "  final partial  : %d bytes\n", summary.PartialSize)
	if summary.Count == 0 {
		fmt.Fprintln(w, "  No blocks to analyze.")
		return
	}
	fmt.Fprintf(w, "  mean entropy   : %.6f bits/byte (per-block mean)\n", summary.MeanEntropy)
	fmt.Fprintf(w, "  min entropy    : %.6f bits/byte\n", summary.MinEntropy)
	fmt.Fprintf(w, "  max entropy    : %.6f bits/byte\n", summary.MaxEntropy)
	printBlockRows(w, "Highest entropy blocks", summary.Highest)
	printBlockRows(w, "Lowest entropy blocks", summary.Lowest)
}

func printBlockRows(w io.Writer, label string, rows []BlockEntropy) {
	fmt.Fprintf(w, "\n  %s\n", label)
	fmt.Fprintf(w, "  %-16s %12s %12s\n", "OFFSET (BYTES)", "SIZE", "BITS/BYTE")
	for _, row := range rows {
		fmt.Fprintf(w, "  %-16d %12d %12.6f\n", row.Offset, row.Size, row.Entropy)
	}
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

