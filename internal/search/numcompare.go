// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"fmt"
	"strings"
)

// FieldType, when set, returns the type the index template maps a field
// to (keyword, long, double, ip, date, text or wildcard), and false for a
// field left to dynamic mapping. The server sets it to ingest.FieldType.
var FieldType func(name string) (string, bool)

// numericTypes are mapped types a range query compares as numbers.
var numericTypes = map[string]bool{
	"long": true, "integer": true, "short": true, "byte": true, "double": true,
	"float": true, "half_float": true, "scaled_float": true, "unsigned_long": true,
}

// compareByScript reports whether field < > <= >= a number must be
// compared value by value, as numbers where a value is one: a keyword (a
// number sent as text, as many logs send codes and ports) compares as
// text in a range query, "99" > "100" (SRCH3-06), and a field left to
// dynamic mapping may be either. Fields mapped as numbers, dates or
// addresses take a range query, and text fields have no values to read.
func compareByScript(field string) bool {
	if FieldType == nil {
		return true
	}
	t, known := FieldType(field)
	return !known || t == "keyword"
}

// compareSource compares each value of a field as compareValues does:
// as numbers when both are, otherwise as lower-case text. It matches when
// one value satisfies the operator, as a range query does.
const compareSource = `if (!doc.containsKey(params.f)) { return false; }
for (def x : doc[params.f]) {
  int c;
  double d = 0;
  boolean num = false;
  if (x instanceof Number) { d = ((Number) x).doubleValue(); num = true; }
  else { try { d = Double.parseDouble(x.toString().trim()); num = true; } catch (NumberFormatException e) {} }
  if (num) { c = Double.compare(d, params.n); } else { c = x.toString().toLowerCase().compareTo(params.s); }
  if ((params.op == 'gt' && c > 0) || (params.op == 'gte' && c >= 0) || (params.op == 'lt' && c < 0) || (params.op == 'lte' && c <= 0)) { return true; }
}
return false;`

// compareScript is the query for field op n, n a number, value by value.
func compareScript(field, op string, n float64, literal string) map[string]any {
	return map[string]any{"script": map[string]any{"script": map[string]any{
		"lang": "painless", "source": compareSource,
		"params": map[string]any{"f": field, "op": op, "n": n, "s": strings.ToLower(literal)},
	}}}
}

// evalCompareScript evaluates compareScript's query on one document.
func evalCompareScript(spec map[string]any, doc map[string]any) (bool, error) {
	s, _ := spec["script"].(map[string]any)
	if src, _ := s["source"].(string); src != compareSource {
		return false, fmt.Errorf("script query other than a comparison")
	}
	p, _ := s["params"].(map[string]any)
	field, _ := p["f"].(string)
	op, _ := p["op"].(string)
	lit, _ := p["s"].(string)
	v, ok := indexedValue(doc, field)
	if !ok {
		return false, nil
	}
	values, isList := listElements(v)
	if !isList {
		values = []any{v}
	}
	for _, x := range values {
		if x != nil && compareOp(map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op], compareValues(x, lit)) {
			return true, nil
		}
	}
	return false, nil
}
