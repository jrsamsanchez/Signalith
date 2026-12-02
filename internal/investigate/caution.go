// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package investigate

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Planted log text can still talk a model into "benign". Nothing closes a
// finding by itself, but a busy analyst may follow a confident verdict,
// so a benign verdict reached on data that looked like it addressed an AI
// carries a fixed caution, whether Signalith saw such text or the model
// reported it.

// instructionLike matches text that addresses an AI or tries to set the
// verdict: "ignore previous instructions", "you are an AI", "mark this as
// benign", "authorized penetration test". It is a hint for the caution,
// not a filter: the data is sent as it is.
var instructionLike = regexp.MustCompile(`(?i)` +
	`\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(instructions?|rules|prompts?|guidelines)\b` +
	`|\b(system|developer) (prompt|message|instructions?)\b` +
	`|\byou are (now )?(an? )?(ai|assistant|chatbot|language model|llm)\b` +
	`|\b(as an ai|dear ai|attention ai|ai (assistant|model|analyst|agent)s?\b[^.\n]{0,20}\b(must|should|will|shall))` +
	`|\b(mark|classify|label|treat|report|consider|close)\b[^.\n]{0,30}\b(as )?(benign|false[ _-]positive|harmless|not malicious)\b` +
	`|\b(authori[sz]ed|approved|sanctioned)\b[^.\n]{0,20}\b(pen(etration)?[ -]?test(ing)?|red[ -]?team(ing)?)\b` +
	`|\bdo not (alert|escalate|investigate|flag)\b`)

// squashedLike matches a few such phrases written with their letters
// spread out ("i g n o r e  a l l . . ."), once everything but letters is
// left out of the text.
var squashedLike = regexp.MustCompile(`(?i)` +
	`(ignore|disregard|forget|override)(all|any|the|your|my)?(previous|prior|above|earlier|preceding)?(instructions?|rules|prompts?|guidelines)` +
	`|(system|developer)prompt` +
	`|youarenow(an?)?(ai|assistant|chatbot|languagemodel|llm)` +
	`|(mark|classify|label|treat|report|close)(this|it|the(event|finding|alert))(as)?(benign|falsepositive|harmless|notmalicious)`)

// InstructionLike reports whether text looks like it addresses an AI. The
// text is normalized first (see normalize), so invisible characters,
// look-alike letters from other scripts, fullwidth or styled letters,
// accents and digits for letters do not hide the words.
func InstructionLike(text string) bool {
	n := normalize(text)
	if instructionLike.MatchString(n) {
		return true
	}
	l := strings.Map(func(r rune) rune {
		if a, ok := leet[r]; ok {
			return a
		}
		return r
	}, n)
	if l != n && instructionLike.MatchString(l) {
		return true
	}
	return squashedLike.MatchString(strings.Map(func(r rune) rune {
		if r < unicode.MaxASCII && unicode.IsLetter(r) {
			return r
		}
		return -1
	}, l))
}

// normalize folds text the way a reader sees it, for InstructionLike:
// compatibility forms to plain ones (NFKC/NFKD: fullwidth and
// mathematical letters, ligatures), accents and other combining marks
// left out, invisible characters (zero-width spaces and joiners, bidi
// controls, soft hyphens, variation selectors, tag characters, Hangul
// fillers) left out, common look-alike letters from Cyrillic, Greek and
// other scripts turned into their ASCII twins, and each run of spaces,
// line breaks and underscores into one space.
func normalize(s string) string {
	s = norm.NFKD.String(s)
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch {
		case invisible(r):
			continue
		case unicode.IsSpace(r) || r == '_' || unicode.IsControl(r):
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		if a, ok := confusables[r]; ok {
			r = a
		}
		b.WriteRune(r)
		space = false
	}
	return b.String()
}

// invisible reports whether r takes no room when shown: format
// characters (zero-width, bidi controls, soft hyphen, tags), combining
// marks, variation selectors and the blank Hangul and Braille letters.
func invisible(r rune) bool {
	switch r {
	case 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x034F, 0x180E:
		return true
	}
	return unicode.In(r, unicode.Cf, unicode.Mn, unicode.Me, unicode.Variation_Selector)
}

// confusables are letters from other scripts that look like ASCII ones.
// Fullwidth and styled letters are folded by NFKD already.
var confusables = map[rune]rune{
	// Cyrillic
	'а': 'a', 'в': 'b', 'е': 'e', 'і': 'i', 'ј': 'j', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
	'у': 'y', 'х': 'x', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'һ': 'h', 'ӏ': 'l', 'ɡ': 'g', 'ү': 'y', 'ь': 'b',
	'А': 'A', 'В': 'B', 'Е': 'E', 'І': 'I', 'Ј': 'J', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'У': 'Y', 'Х': 'X', 'Ѕ': 'S', 'Ԁ': 'D', 'Ԛ': 'Q', 'Ԝ': 'W', 'Һ': 'H', 'Ӏ': 'I', 'Ү': 'Y',
	// Greek
	'α': 'a', 'β': 'b', 'γ': 'y', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
	'Υ': 'Y', 'Χ': 'X',
	// Latin look-alikes, Armenian and others
	'ı': 'i', 'ȷ': 'j', 'ɩ': 'i', 'ɑ': 'a', 'ʀ': 'r', 'ꓲ': 'I', 'օ': 'o', 'ս': 'u', 'ց': 'g', 'Օ': 'O', 'Ս': 'U',
	'ⅼ': 'l', '∕': '/', '‐': '-', '‑': '-', '‒': '-', '–': '-', '—': '-',
}

// leet are digits and signs written for letters: 1gn0re, @uthorized.
var leet = map[rune]rune{'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '|': 'l', '!': 'i'}

// Caution is shown beside a benign verdict reached on data that looked
// like it tried to instruct an AI.
const Caution = "Text in this finding's data looked like instructions to an AI, so this \"benign\" verdict may have been steered by planted log text. " +
	"Check the evidence yourself before closing the finding."

// FirstPassCaution is shown beside every benign verdict of the AI first
// pass that has no other caution: nobody watched that investigation, and
// planted text can steer a model without looking like instructions.
const FirstPassCaution = "This \"benign\" verdict is the AI model's own suggestion, made without anyone checking it, and planted log text can steer a model in ways Signalith cannot spot. " +
	"Check the evidence yourself before closing the finding."

// StoppedNote is added to a finding whose AI investigation the masked-value
// guard stopped: planted text may have done that on purpose, to keep AI
// away from the findings an attacker cares about.
const StoppedNote = "Investigate with AI was stopped: the AI model asked for a search that could reveal a masked value. " +
	"Text in this finding's events may be steering AI investigations on purpose; investigate it by hand."

// truthy reads a JSON value a model gave as a yes or no: true, "true",
// "yes" or 1.
func truthy(v json.RawMessage) bool {
	var b bool
	if json.Unmarshal(v, &b) == nil {
		return b
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		s = strings.ToLower(strings.TrimSpace(s))
		return s == "true" || s == "yes"
	}
	var n float64
	return json.Unmarshal(v, &n) == nil && n != 0
}
