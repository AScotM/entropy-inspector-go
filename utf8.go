// SPDX-License-Identifier: GPL-3.0-or-later
package main

import "unicode/utf8"

// utf8Scanner validates all bytes and carries only an incomplete rune across
// chunks (up to three bytes). Once invalid, no further decoding is necessary.
type utf8Scanner struct {
	valid     bool
	tail      [utf8.UTFMax]byte
	tailLen   int
	runes     int64
	printable int64
}

func newUTF8Scanner() *utf8Scanner {
	return &utf8Scanner{valid: true}
}

func (s *utf8Scanner) addRune(r rune, size int) bool {
	// U+FFFD encoded as three bytes is valid. A size-one RuneError is not.
	if r == utf8.RuneError && size == 1 {
		s.valid = false
		return false
	}
	s.runes++
	if isPrintableRune(r) {
		s.printable++
	}
	return true
}

func (s *utf8Scanner) Write(data []byte) {
	if !s.valid {
		return
	}

	if s.tailLen > 0 {
		for len(data) > 0 && !utf8.FullRune(s.tail[:s.tailLen]) {
			s.tail[s.tailLen] = data[0]
			s.tailLen++
			data = data[1:]
		}
		if !utf8.FullRune(s.tail[:s.tailLen]) {
			return
		}
		r, size := utf8.DecodeRune(s.tail[:s.tailLen])
		s.tailLen = 0
		if !s.addRune(r, size) {
			return
		}
	}

	for len(data) > 0 {
		// Fast path for ASCII; use the same printability rule as before.
		if data[0] < utf8.RuneSelf {
			s.runes++
			if isASCIIPrintable(data[0]) {
				s.printable++
			}
			data = data[1:]
			continue
		}

		if !utf8.FullRune(data) {
			s.tailLen = copy(s.tail[:], data)
			return
		}
		r, size := utf8.DecodeRune(data)
		if !s.addRune(r, size) {
			return
		}
		data = data[size:]
	}
}

func (s *utf8Scanner) Result() (bool, float64) {
	if !s.valid || s.tailLen != 0 {
		return false, 0
	}
	if s.runes == 0 {
		return true, 1
	}
	return true, safeRatio(s.printable, s.runes)
}
