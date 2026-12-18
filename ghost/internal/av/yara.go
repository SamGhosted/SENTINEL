// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A pure Go interpreter of the common subset of the YARA rule language
// (evolution E8): no YARA library under a compatible licence is vendored,
// so GHOST reads the rules itself. Supported: text strings (nocase, wide,
// ascii, fullword), hex strings (?? and nibble wildcards, [n-m] jumps,
// (a|b) alternatives), regular expressions (/re/ with i and s), and
// conditions with and, or, not, parentheses, comparisons, "any|all|N of
// them" or of a set ($a*, $b), "$a", "$a at N", "$a in (N..M)", "#a",
// "@a[1]" is not supported, "filesize" (KB, MB), uint8/16/32 and their
// "be" forms. Modules (import "pe"…) are refused: a rule that cannot be
// fully understood is never half applied.

// Rule is one compiled rule.
type Rule struct {
	Name    string
	Tags    []string
	Meta    map[string]string
	strings []*ystring
	cond    node
}

type ystring struct {
	id       string
	text     []byte // text string (lowered when nocase)
	nocase   bool
	wide     bool
	ascii    bool
	fullword bool
	hex      []htok
	re       *regexp.Regexp
}

// hex tokens
type htok struct {
	kind     int // 0 byte, 1 jump, 2 alternatives
	b, mask  byte
	min, max int
	alts     [][]htok
}

// ---- lexer ----

type tok struct {
	kind string // ident, str, hex, re, num, sym, var, count
	v    string
}

func lex(src string) ([]tok, error) {
	var out []tok
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return nil, errors.New("yara: unterminated comment")
			}
			i += j + 4
		case c == '"':
			j := i + 1
			var b strings.Builder
			for j < len(src) && src[j] != '"' {
				if src[j] == '\\' && j+1 < len(src) {
					j++
					switch src[j] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case 'x':
						if j+2 >= len(src) {
							return nil, errors.New("yara: bad \\x escape")
						}
						v, err := strconv.ParseUint(src[j+1:j+3], 16, 8)
						if err != nil {
							return nil, errors.New("yara: bad \\x escape")
						}
						b.WriteByte(byte(v))
						j += 2
					default:
						b.WriteByte(src[j])
					}
				} else {
					b.WriteByte(src[j])
				}
				j++
			}
			if j >= len(src) {
				return nil, errors.New("yara: unterminated string")
			}
			out = append(out, tok{"str", b.String()})
			i = j + 1
		case c == '{' && len(out) > 0 && out[len(out)-1].v == "=":
			j := strings.IndexByte(src[i:], '}')
			if j < 0 {
				return nil, errors.New("yara: unterminated hex string")
			}
			out = append(out, tok{"hex", src[i+1 : i+j]})
			i += j + 1
		case c == '/' && len(out) > 0 && out[len(out)-1].v == "=":
			j := i + 1
			for j < len(src) && src[j] != '/' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(src) {
				return nil, errors.New("yara: unterminated regular expression")
			}
			re := src[i+1 : j]
			j++
			flags := ""
			for j < len(src) && (src[j] == 'i' || src[j] == 's') {
				flags += string(src[j])
				j++
			}
			out = append(out, tok{"re", re + "\x00" + flags})
			i = j
		case c == '$' || c == '#':
			j := i + 1
			for j < len(src) && (isWord(src[j]) || src[j] == '*') {
				j++
			}
			k := "var"
			if c == '#' {
				k = "count"
			}
			out = append(out, tok{k, src[i+1 : j]})
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < len(src) && (isWord(src[j])) {
				j++
			}
			out = append(out, tok{"num", src[i:j]})
			i = j
		case isWord(c):
			j := i
			for j < len(src) && isWord(src[j]) {
				j++
			}
			out = append(out, tok{"ident", src[i:j]})
			i = j
		default:
			for _, s := range []string{"==", "!=", "<=", ">=", ".."} {
				if strings.HasPrefix(src[i:], s) {
					out = append(out, tok{"sym", s})
					i += len(s)
					goto next
				}
			}
			out = append(out, tok{"sym", string(c)})
			i++
		next:
		}
	}
	return out, nil
}

func isWord(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// ---- parser ----

type parser struct {
	t []tok
	i int
}

func (p *parser) peek() tok {
	if p.i < len(p.t) {
		return p.t[p.i]
	}
	return tok{"eof", ""}
}
func (p *parser) next() tok { t := p.peek(); p.i++; return t }
func (p *parser) expect(v string) error {
	if t := p.next(); t.v != v {
		return fmt.Errorf("yara: %q expected, got %q", v, t.v)
	}
	return nil
}

// Compile parses a rules source.
func Compile(src string) ([]*Rule, error) {
	ts, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{t: ts}
	var rules []*Rule
	names := map[string]bool{}
	for p.peek().kind != "eof" {
		t := p.next()
		if t.v == "import" || t.v == "include" {
			return nil, errors.New("yara: modules and includes are not supported (import " + p.peek().v + ")")
		}
		if t.v == "private" || t.v == "global" {
			t = p.next()
		}
		if t.v != "rule" {
			return nil, fmt.Errorf("yara: \"rule\" expected, got %q", t.v)
		}
		r, err := p.rule()
		if err != nil {
			return nil, err
		}
		if names[r.Name] {
			return nil, fmt.Errorf("yara: rule %s defined twice", r.Name)
		}
		names[r.Name] = true
		rules = append(rules, r)
	}
	return rules, nil
}

func (p *parser) rule() (*Rule, error) {
	name := p.next()
	if name.kind != "ident" {
		return nil, errors.New("yara: rule name expected")
	}
	r := &Rule{Name: name.v, Meta: map[string]string{}}
	if p.peek().v == ":" {
		p.next()
		for p.peek().kind == "ident" {
			r.Tags = append(r.Tags, p.next().v)
		}
	}
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	section := ""
	for {
		t := p.peek()
		if t.v == "}" && section != "condition" {
			return nil, fmt.Errorf("yara: rule %s has no condition", r.Name)
		}
		if t.kind == "ident" && (t.v == "meta" || t.v == "strings" || t.v == "condition") && p.i+1 < len(p.t) && p.t[p.i+1].v == ":" {
			section = t.v
			p.i += 2
			if section == "condition" {
				n, err := p.or(r)
				if err != nil {
					return nil, fmt.Errorf("yara: rule %s: %w", r.Name, err)
				}
				r.cond = n
				if err := p.expect("}"); err != nil {
					return nil, fmt.Errorf("yara: rule %s: %w", r.Name, err)
				}
				return r, nil
			}
			continue
		}
		switch section {
		case "meta":
			k := p.next()
			if err := p.expect("="); err != nil {
				return nil, err
			}
			v := p.next()
			r.Meta[k.v] = v.v
		case "strings":
			if err := p.str(r); err != nil {
				return nil, fmt.Errorf("yara: rule %s: %w", r.Name, err)
			}
		default:
			return nil, fmt.Errorf("yara: rule %s: unexpected %q", r.Name, t.v)
		}
	}
}

func (p *parser) str(r *Rule) error {
	v := p.next()
	if v.kind != "var" || v.v == "" {
		return errors.New("string identifier expected")
	}
	for _, s := range r.strings {
		if s.id == v.v {
			return fmt.Errorf("string $%s defined twice", v.v)
		}
	}
	if err := p.expect("="); err != nil {
		return err
	}
	s := &ystring{id: v.v}
	t := p.next()
	switch t.kind {
	case "str":
		s.text = []byte(t.v)
	case "hex":
		h, err := parseHex(t.v)
		if err != nil {
			return err
		}
		s.hex = h
	case "re":
		re, flags, _ := strings.Cut(t.v, "\x00")
		pre := "(?"
		if strings.Contains(flags, "i") {
			pre += "i"
		}
		if strings.Contains(flags, "s") {
			pre += "s"
		}
		pre += ")"
		if pre == "(?)" {
			pre = ""
		}
		c, err := regexp.Compile(pre + re)
		if err != nil {
			return fmt.Errorf("regular expression $%s: %w", s.id, err)
		}
		s.re = c
	default:
		return errors.New("string value expected")
	}
	for p.peek().kind == "ident" {
		switch p.peek().v {
		case "nocase":
			s.nocase = true
		case "wide":
			s.wide = true
		case "ascii":
			s.ascii = true
		case "fullword":
			s.fullword = true
		case "private":
		default:
			goto done
		}
		p.next()
	}
done:
	if s.nocase {
		s.text = bytes.ToLower(s.text)
	}
	r.strings = append(r.strings, s)
	return nil
}

func parseHex(s string) ([]htok, error) {
	s = strings.Join(strings.Fields(s), "")
	toks, rest, err := hexSeq(s)
	if err != nil {
		return nil, err
	}
	if rest != "" {
		return nil, errors.New("hex string: unexpected " + rest)
	}
	if len(toks) == 0 {
		return nil, errors.New("hex string empty")
	}
	return toks, nil
}

func hexSeq(s string) ([]htok, string, error) {
	var out []htok
	for len(s) > 0 {
		switch {
		case s[0] == '|' || s[0] == ')':
			return out, s, nil
		case s[0] == '[':
			j := strings.IndexByte(s, ']')
			if j < 0 {
				return nil, "", errors.New("hex jump not closed")
			}
			lo, hi, _ := strings.Cut(s[1:j], "-")
			a, err := strconv.Atoi(lo)
			if err != nil {
				return nil, "", errors.New("hex jump")
			}
			b := a
			if strings.Contains(s[1:j], "-") {
				if hi == "" {
					b = 1 << 20
				} else if b, err = strconv.Atoi(hi); err != nil || b < a {
					return nil, "", errors.New("hex jump")
				}
			}
			out = append(out, htok{kind: 1, min: a, max: b})
			s = s[j+1:]
		case s[0] == '(':
			var alts [][]htok
			s = s[1:]
			for {
				seq, rest, err := hexSeq(s)
				if err != nil {
					return nil, "", err
				}
				alts = append(alts, seq)
				if rest == "" {
					return nil, "", errors.New("hex alternative not closed")
				}
				if rest[0] == ')' {
					s = rest[1:]
					break
				}
				s = rest[1:]
			}
			out = append(out, htok{kind: 2, alts: alts})
		default:
			if len(s) < 2 {
				return nil, "", errors.New("hex string: odd digit count")
			}
			t := htok{}
			for k := 0; k < 2; k++ {
				c := s[k]
				shift := uint(4 * (1 - k))
				if c == '?' {
					continue
				}
				v, err := strconv.ParseUint(string(c), 16, 8)
				if err != nil {
					return nil, "", fmt.Errorf("hex string: %q", c)
				}
				t.b |= byte(v) << shift
				t.mask |= 0xF << shift
			}
			out = append(out, t)
			s = s[2:]
		}
	}
	return out, "", nil
}

// ---- conditions ----

type node interface {
	eval(c *ctx) int64 // booleans are 0 or 1
}

type ctx struct {
	data    []byte
	matches map[string][]int
	rule    *Rule
}

type (
	nOr  struct{ a, b node }
	nAnd struct{ a, b node }
	nNot struct{ a node }
	nCmp struct {
		op   string
		a, b node
	}
	nNum  struct{ v int64 }
	nSize struct{}
	nVar  struct {
		id     string
		at     node
		lo, hi node
	}
	nCount struct{ id string }
	nOf    struct {
		n   node // nil: any; -1: all
		all bool
		ids []string
	}
	nUint struct {
		size int
		be   bool
		off  node
	}
)

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (n nOr) eval(c *ctx) int64  { return b2i(n.a.eval(c) != 0 || n.b.eval(c) != 0) }
func (n nAnd) eval(c *ctx) int64 { return b2i(n.a.eval(c) != 0 && n.b.eval(c) != 0) }
func (n nNot) eval(c *ctx) int64 { return b2i(n.a.eval(c) == 0) }
func (n nNum) eval(*ctx) int64   { return n.v }
func (nSize) eval(c *ctx) int64  { return int64(len(c.data)) }
func (n nCount) eval(c *ctx) int64 {
	return int64(len(c.matches[n.id]))
}
func (n nCmp) eval(c *ctx) int64 {
	a, b := n.a.eval(c), n.b.eval(c)
	switch n.op {
	case "==":
		return b2i(a == b)
	case "!=":
		return b2i(a != b)
	case "<":
		return b2i(a < b)
	case ">":
		return b2i(a > b)
	case "<=":
		return b2i(a <= b)
	}
	return b2i(a >= b)
}
func (n nVar) eval(c *ctx) int64 {
	ms := c.matches[n.id]
	switch {
	case n.at != nil:
		at := n.at.eval(c)
		for _, m := range ms {
			if int64(m) == at {
				return 1
			}
		}
		return 0
	case n.lo != nil:
		lo, hi := n.lo.eval(c), n.hi.eval(c)
		for _, m := range ms {
			if int64(m) >= lo && int64(m) <= hi {
				return 1
			}
		}
		return 0
	}
	return b2i(len(ms) > 0)
}
func (n nOf) eval(c *ctx) int64 {
	k := 0
	for _, id := range n.ids {
		if len(c.matches[id]) > 0 {
			k++
		}
	}
	switch {
	case n.all:
		return b2i(k == len(n.ids))
	case n.n == nil:
		return b2i(k > 0)
	}
	return b2i(int64(k) >= n.n.eval(c))
}
func (n nUint) eval(c *ctx) int64 {
	o := n.off.eval(c)
	if o < 0 || o+int64(n.size) > int64(len(c.data)) {
		return 0
	}
	b := c.data[o : o+int64(n.size)]
	switch n.size {
	case 1:
		return int64(b[0])
	case 2:
		if n.be {
			return int64(binary.BigEndian.Uint16(b))
		}
		return int64(binary.LittleEndian.Uint16(b))
	}
	if n.be {
		return int64(binary.BigEndian.Uint32(b))
	}
	return int64(binary.LittleEndian.Uint32(b))
}

func (p *parser) or(r *Rule) (node, error) {
	a, err := p.and(r)
	if err != nil {
		return nil, err
	}
	for p.peek().v == "or" {
		p.next()
		b, err := p.and(r)
		if err != nil {
			return nil, err
		}
		a = nOr{a, b}
	}
	return a, nil
}

func (p *parser) and(r *Rule) (node, error) {
	a, err := p.not(r)
	if err != nil {
		return nil, err
	}
	for p.peek().v == "and" {
		p.next()
		b, err := p.not(r)
		if err != nil {
			return nil, err
		}
		a = nAnd{a, b}
	}
	return a, nil
}

func (p *parser) not(r *Rule) (node, error) {
	if p.peek().v == "not" {
		p.next()
		a, err := p.not(r)
		return nNot{a}, err
	}
	a, err := p.primary(r)
	if err != nil {
		return nil, err
	}
	switch op := p.peek().v; op {
	case "==", "!=", "<", ">", "<=", ">=":
		p.next()
		b, err := p.primary(r)
		if err != nil {
			return nil, err
		}
		return nCmp{op, a, b}, nil
	}
	return a, nil
}

func (p *parser) ids(r *Rule, pattern string) ([]string, error) {
	var out []string
	for _, s := range r.strings {
		if pattern == "" || s.id == pattern || strings.HasSuffix(pattern, "*") && strings.HasPrefix(s.id, strings.TrimSuffix(pattern, "*")) {
			out = append(out, s.id)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no string matches $%s", pattern)
	}
	return out, nil
}

func parseNum(s string) (int64, error) {
	mul := int64(1)
	switch {
	case strings.HasSuffix(s, "KB"):
		mul, s = 1024, strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "MB"):
		mul, s = 1<<20, strings.TrimSuffix(s, "MB")
	}
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, fmt.Errorf("number %q", s)
	}
	return v * mul, nil
}

func (p *parser) primary(r *Rule) (node, error) {
	t := p.next()
	switch {
	case t.v == "(":
		n, err := p.or(r)
		if err != nil {
			return nil, err
		}
		return n, p.expect(")")
	case t.v == "true":
		return nNum{1}, nil
	case t.v == "false":
		return nNum{0}, nil
	case t.v == "filesize":
		return nSize{}, nil
	case t.kind == "num" || t.v == "any" || t.v == "all":
		var n node
		all := t.v == "all"
		if t.kind == "num" {
			v, err := parseNum(t.v)
			if err != nil {
				return nil, err
			}
			if p.peek().v != "of" {
				return nNum{v}, nil
			}
			n = nNum{v}
		}
		if err := p.expect("of"); err != nil {
			return nil, err
		}
		var ids []string
		if p.peek().v == "them" {
			p.next()
			var err error
			if ids, err = p.ids(r, ""); err != nil {
				return nil, err
			}
		} else {
			if err := p.expect("("); err != nil {
				return nil, err
			}
			for {
				v := p.next()
				if v.kind != "var" {
					return nil, errors.New("string set expected")
				}
				got, err := p.ids(r, v.v)
				if err != nil {
					return nil, err
				}
				ids = append(ids, got...)
				if p.peek().v == "," {
					p.next()
					continue
				}
				if err := p.expect(")"); err != nil {
					return nil, err
				}
				break
			}
		}
		return nOf{n: n, all: all, ids: ids}, nil
	case t.kind == "var":
		if _, err := p.ids(r, t.v); err != nil || strings.HasSuffix(t.v, "*") {
			return nil, fmt.Errorf("unknown string $%s", t.v)
		}
		n := nVar{id: t.v}
		switch p.peek().v {
		case "at":
			p.next()
			a, err := p.primary(r)
			if err != nil {
				return nil, err
			}
			n.at = a
		case "in":
			p.next()
			if err := p.expect("("); err != nil {
				return nil, err
			}
			lo, err := p.primary(r)
			if err != nil {
				return nil, err
			}
			if err := p.expect(".."); err != nil {
				return nil, err
			}
			hi, err := p.primary(r)
			if err != nil {
				return nil, err
			}
			n.lo, n.hi = lo, hi
			if err := p.expect(")"); err != nil {
				return nil, err
			}
		}
		return n, nil
	case t.kind == "count":
		if _, err := p.ids(r, t.v); err != nil {
			return nil, fmt.Errorf("unknown string #%s", t.v)
		}
		return nCount{t.v}, nil
	case t.kind == "ident" && strings.HasPrefix(t.v, "uint"):
		size := map[string]int{"uint8": 1, "uint16": 2, "uint32": 4, "uint16be": 2, "uint32be": 4}[t.v]
		if size == 0 {
			return nil, fmt.Errorf("unknown function %s", t.v)
		}
		if err := p.expect("("); err != nil {
			return nil, err
		}
		off, err := p.primary(r)
		if err != nil {
			return nil, err
		}
		return nUint{size: size, be: strings.HasSuffix(t.v, "be"), off: off}, p.expect(")")
	}
	return nil, fmt.Errorf("unsupported condition element %q", t.v)
}

// ---- matching ----

const maxMatches = 1000

func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		out[i] = c
	}
	return out
}

func widen(b []byte) []byte {
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, c, 0)
	}
	return out
}

func findAll(data, pat []byte, fullword bool, width int) []int {
	var out []int
	for i := 0; len(out) < maxMatches; {
		j := bytes.Index(data[i:], pat)
		if j < 0 {
			break
		}
		at := i + j
		if !fullword || boundary(data, at-width) && boundary(data, at+len(pat)) {
			out = append(out, at)
		}
		i = at + 1
	}
	return out
}

func boundary(d []byte, i int) bool {
	return i < 0 || i >= len(d) || !isWord(d[i])
}

func hexAt(d []byte, i int, ts []htok) (int, bool) {
	if len(ts) == 0 {
		return i, true
	}
	t := ts[0]
	switch t.kind {
	case 0:
		if i >= len(d) || d[i]&t.mask != t.b&t.mask {
			return 0, false
		}
		return hexAt(d, i+1, ts[1:])
	case 1:
		for k := t.min; k <= t.max && i+k <= len(d); k++ {
			if e, ok := hexAt(d, i+k, ts[1:]); ok {
				return e, true
			}
		}
		return 0, false
	}
	for _, alt := range t.alts {
		seq := append(append([]htok(nil), alt...), ts[1:]...)
		if e, ok := hexAt(d, i, seq); ok {
			return e, true
		}
	}
	return 0, false
}

// latin1 maps every byte to the rune of the same value, so regular
// expressions match raw bytes; offs maps rune positions back to bytes.
func latin1(d []byte) (string, []int) {
	var b strings.Builder
	offs := make([]int, 0, len(d)+1)
	for i, c := range d {
		for k := 0; k < utf8.RuneLen(rune(c)); k++ {
			offs = append(offs, i)
		}
		b.WriteRune(rune(c))
	}
	offs = append(offs, len(d))
	return b.String(), offs
}

func (s *ystring) find(data, lower []byte, l1 *string, offs *[]int) []int {
	switch {
	case s.text != nil:
		hay := data
		if s.nocase {
			hay = lower
		}
		var out []int
		if !s.wide || s.ascii {
			out = append(out, findAll(hay, s.text, s.fullword, 1)...)
		}
		if s.wide {
			out = append(out, findAll(hay, widen(s.text), s.fullword, 2)...)
		}
		return out
	case s.hex != nil:
		var out []int
		first := s.hex[0]
		for i := 0; i < len(data) && len(out) < maxMatches; i++ {
			if first.kind == 0 && first.mask == 0xFF {
				j := bytes.IndexByte(data[i:], first.b)
				if j < 0 {
					break
				}
				i += j
			}
			if _, ok := hexAt(data, i, s.hex); ok {
				out = append(out, i)
			}
		}
		return out
	}
	if *l1 == "" && len(data) > 0 {
		*l1, *offs = latin1(data)
	}
	var out []int
	for _, m := range s.re.FindAllStringIndex(*l1, maxMatches) {
		out = append(out, (*offs)[m[0]])
	}
	return out
}

// Match runs the rules on data and returns the names of those that match.
func Match(rules []*Rule, data []byte) []string {
	var lower []byte
	var l1 string
	var offs []int
	var out []string
	for _, r := range rules {
		c := &ctx{data: data, matches: map[string][]int{}, rule: r}
		for _, s := range r.strings {
			if s.nocase && lower == nil {
				lower = lowerASCII(data)
			}
			c.matches[s.id] = s.find(data, lower, &l1, &offs)
		}
		if r.cond.eval(c) != 0 {
			out = append(out, r.Name)
		}
	}
	return out
}
