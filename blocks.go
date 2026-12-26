// SPDX-License-Identifier: GPL-3.0-or-later
package main

import "sort"

type BlockEntropy struct {
	Offset  int64   `json:"offset"`
	Size    int     `json:"size"`
	Entropy float64 `json:"entropy"`
}

type BlockSummary struct {
	BlockSize   int            `json:"block_size"`
	Count       int64          `json:"count"`
	PartialSize int            `json:"partial_size"`
	MeanEntropy float64        `json:"mean_entropy"`
	MinEntropy  float64        `json:"min_entropy"`
	MaxEntropy  float64        `json:"max_entropy"`
	Highest     []BlockEntropy `json:"highest"`
	Lowest      []BlockEntropy `json:"lowest"`
}

// Only one histogram and bounded top/bottom lists are retained, regardless of
// the number of blocks. Block boundaries are independent of I/O chunk size.
type blockAnalyzer struct {
	size       int
	limit      int
	counts     [256]uint64
	used       int
	offset     int64
	summary    BlockSummary
	finished   bool
}

func newBlockAnalyzer(size, limit int) *blockAnalyzer {
	return &blockAnalyzer{
		size: size, limit: limit,
		summary: BlockSummary{
			BlockSize: size,
			Highest: make([]BlockEntropy, 0, limit),
			Lowest:  make([]BlockEntropy, 0, limit),
		},
	}
}

func (b *blockAnalyzer) Write(data []byte) {
	if b.finished {
		return
	}
	for len(data) > 0 {
		n := b.size - b.used
		if len(data) < n {
			n = len(data)
		}
		for _, value := range data[:n] {
			b.counts[value]++
		}
		b.used += n
		data = data[n:]
		if b.used == b.size {
			b.flush()
		}
	}
}

func (b *blockAnalyzer) flush() {
	if b.used == 0 {
		return
	}
	row := BlockEntropy{
		Offset: b.offset, Size: b.used,
		Entropy: shannonEntropy(b.counts[:], int64(b.used)),
	}

	s := &b.summary
	s.Count++
	// Running arithmetic mean of per-block entropy (not byte-weighted).
	s.MeanEntropy += (row.Entropy - s.MeanEntropy) / float64(s.Count)
	if s.Count == 1 || row.Entropy < s.MinEntropy {
		s.MinEntropy = row.Entropy
	}
	if s.Count == 1 || row.Entropy > s.MaxEntropy {
		s.MaxEntropy = row.Entropy
	}

	s.Highest = retainBlock(s.Highest, row, b.limit, true)
	s.Lowest = retainBlock(s.Lowest, row, b.limit, false)
	b.offset += int64(b.used)
	b.used = 0
	b.counts = [256]uint64{}
}

func retainBlock(rows []BlockEntropy, row BlockEntropy, limit int, descending bool) []BlockEntropy {
	better := func(a, b BlockEntropy) bool {
		if a.Entropy == b.Entropy {
			return a.Offset < b.Offset
		}
		if descending {
			return a.Entropy > b.Entropy
		}
		return a.Entropy < b.Entropy
	}
	index := sort.Search(len(rows), func(i int) bool { return better(row, rows[i]) })
	if index >= limit {
		return rows
	}
	if len(rows) < limit {
		rows = append(rows, BlockEntropy{})
	}
	copy(rows[index+1:], rows[index:])
	rows[index] = row
	return rows
}

func (b *blockAnalyzer) Finish() *BlockSummary {
	if !b.finished {
		b.summary.PartialSize = b.used
		b.flush()
		b.finished = true
	}
	return &b.summary
}
