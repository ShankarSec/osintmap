package domain

import (
	"errors"
	"strings"
)

// Punycode (RFC 3492), implemented here so the project needs no
// third-party modules and cross-compiles cleanly.
const (
	base        = 36
	tmin        = 1
	tmax        = 26
	skew        = 38
	damp        = 700
	initialBias = 72
	initialN    = 128
)

func adapt(delta, numpoints int, first bool) int {
	if first {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / numpoints
	k := 0
	for delta > ((base-tmin)*tmax)/2 {
		delta /= base - tmin
		k += base
	}
	return k + (base-tmin+1)*delta/(delta+skew)
}

func digit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func threshold(k, bias int) int {
	t := k - bias
	if t < tmin {
		return tmin
	}
	if t > tmax {
		return tmax
	}
	return t
}

func punyEncode(input string) string {
	runes := []rune(input)
	var out []byte
	for _, r := range runes {
		if r < 128 {
			out = append(out, byte(r))
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}
	n, delta, bias := initialN, 0, initialBias
	for h < len(runes) {
		m := int(^uint(0) >> 1)
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		delta += (m - n) * (h + 1)
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := threshold(k, bias)
					if q < t {
						break
					}
					out = append(out, digit(t+(q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out = append(out, digit(q))
				bias = adapt(delta, h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return string(out)
}

func punyDecode(s string) (string, error) {
	var out []rune
	encoded := s
	if b := strings.LastIndexByte(s, '-'); b >= 0 {
		for i := 0; i < b; i++ {
			if s[i] >= 128 {
				return "", errors.New("punycode: non-basic code point in basic part")
			}
			out = append(out, rune(s[i]))
		}
		encoded = s[b+1:]
	}
	n, i, bias := initialN, 0, initialBias
	for pos := 0; pos < len(encoded); {
		oldi, w := i, 1
		for k := base; ; k += base {
			if pos >= len(encoded) {
				return "", errors.New("punycode: truncated input")
			}
			c := encoded[pos]
			pos++
			var d int
			switch {
			case c >= 'a' && c <= 'z':
				d = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				d = int(c - 'A')
			case c >= '0' && c <= '9':
				d = int(c-'0') + 26
			default:
				return "", errors.New("punycode: invalid digit")
			}
			i += d * w
			t := threshold(k, bias)
			if d < t {
				break
			}
			w *= base - t
		}
		l := len(out) + 1
		bias = adapt(i-oldi, l, oldi == 0)
		n += i / l
		i %= l
		out = append(out, 0)
		copy(out[i+1:], out[i:])
		out[i] = rune(n)
		i++
	}
	return string(out), nil
}
