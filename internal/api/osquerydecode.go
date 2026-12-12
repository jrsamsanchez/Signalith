// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/jrsamsanchez/signalith/internal/endpoint"
)

// osquery sends its node key inside the JSON body of the requests that
// carry results, so those routes must read the body before they know who
// sent it. Reading it is charged to the receive budget, but building it
// into Go values can take far more memory than its bytes. So the key is
// read first with a decode that builds nothing else (osqueryKey), and the
// rest is built only for a host whose key is valid, and only up to the
// limits below (DATA-01).

const (
	// osqueryMaxLines is the most log lines one request may carry;
	// osquery sends at most logger_tls_max_lines (1,024 by default).
	osqueryMaxLines = 50000
	// osqueryMaxIDs is the most live query answers one request may
	// carry; more are ignored, as answers to queries never sent are.
	osqueryMaxIDs = 256
	// osqueryMaxColumns is the most columns kept of one row of a live
	// query's answer.
	osqueryMaxColumns = 500
	// osqueryMaxRows is the most rows kept of all the answers in one
	// request.
	osqueryMaxRows = 10000
)

// errOsqueryTooBig is a request past the limits above.
var errOsqueryTooBig = errors.New("the request carries more than osquery sends at once")

// osqueryKey returns the node key in body, without building any of the
// body's other members: json.Unmarshal only scans the members a struct
// has no field for.
func osqueryKey(body []byte) (string, error) {
	var k struct {
		NodeKey string `json:"node_key"`
	}
	err := json.Unmarshal(body, &k)
	return k.NodeKey, err
}

// osqueryLogRequest is the body of a log request.
type osqueryLogRequest struct {
	LogType string
	Data    []json.RawMessage
}

// decodeOsqueryLog builds a log request of an authenticated host, up to
// osqueryMaxLines lines.
func decodeOsqueryLog(body []byte) (*osqueryLogRequest, error) {
	req := &osqueryLogRequest{}
	dec := json.NewDecoder(bytes.NewReader(body))
	err := walkObject(dec, func(key string) error {
		switch key {
		case "log_type":
			return dec.Decode(&req.LogType)
		case "data":
			return walkArray(dec, func() error {
				if len(req.Data) >= osqueryMaxLines {
					return errOsqueryTooBig
				}
				var line json.RawMessage
				if err := dec.Decode(&line); err != nil {
					return err
				}
				req.Data = append(req.Data, line)
				return nil
			})
		}
		return skipValue(dec)
	})
	return req, err
}

// osqueryWriteRequest is the body of a distributed write request.
type osqueryWriteRequest struct {
	Queries map[string][]map[string]string
	// Cut marks the answers some of whose rows or columns were left out.
	Cut      map[string]bool
	Statuses map[string]json.Number
	Messages map[string]string
}

// decodeOsqueryWrite builds a distributed write request of an
// authenticated host, keeping at most osqueryMaxIDs answers, the rows of
// each the endpoint store keeps, osqueryMaxRows rows in all, and
// osqueryMaxColumns columns of a row.
func decodeOsqueryWrite(body []byte) (*osqueryWriteRequest, error) {
	req := &osqueryWriteRequest{Queries: map[string][]map[string]string{}, Cut: map[string]bool{}, Statuses: map[string]json.Number{}, Messages: map[string]string{}}
	dec := json.NewDecoder(bytes.NewReader(body))
	// ids counts the answers kept across the three members, and total
	// the rows kept of all of them.
	ids := map[string]bool{}
	total := 0
	keep := func(id string) bool {
		if len(id) > 64 {
			return false
		}
		if !ids[id] && len(ids) >= osqueryMaxIDs {
			return false
		}
		ids[id] = true
		return true
	}
	err := walkObject(dec, func(key string) error {
		switch key {
		case "queries":
			return walkObject(dec, func(id string) error {
				if !keep(id) {
					return skipValue(dec)
				}
				rows := req.Queries[id]
				err := walkArray(dec, func() error {
					if len(rows) >= endpoint.MaxResultRows || total >= osqueryMaxRows {
						req.Cut[id] = true
						return skipValue(dec)
					}
					row, cut, err := decodeOsqueryRow(dec)
					if err == nil {
						rows = append(rows, row)
						total++
					}
					if cut {
						req.Cut[id] = true
					}
					return err
				})
				req.Queries[id] = rows
				return err
			})
		case "statuses":
			return walkObject(dec, func(id string) error {
				if !keep(id) {
					return skipValue(dec)
				}
				var n json.Number
				err := dec.Decode(&n)
				req.Statuses[id] = n
				return err
			})
		case "messages":
			return walkObject(dec, func(id string) error {
				if !keep(id) {
					return skipValue(dec)
				}
				var m string
				err := dec.Decode(&m)
				req.Messages[id] = m
				return err
			})
		}
		return skipValue(dec)
	})
	return req, err
}

// decodeOsqueryRow builds one row of a live query's answer, keeping
// osqueryMaxColumns of its columns.
func decodeOsqueryRow(dec *json.Decoder) (map[string]string, bool, error) {
	row := map[string]string{}
	cut := false
	err := walkObject(dec, func(col string) error {
		if len(row) >= osqueryMaxColumns {
			cut = true
			return skipValue(dec)
		}
		var v string
		err := dec.Decode(&v)
		row[col] = v
		return err
	})
	return row, cut, err
}

// walkObject reads the JSON object dec is at, calling member with each
// key while dec is at its value; member must read the value.
func walkObject(dec *json.Decoder, member func(key string) error) error {
	if null, err := open(dec, '{'); null || err != nil {
		return err
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := t.(string)
		if !ok {
			return fmt.Errorf("expected a member name, got %v", t)
		}
		if err := member(key); err != nil {
			return err
		}
	}
	return expectDelim(dec, '}')
}

// walkArray reads the JSON array dec is at, calling elem while dec is at
// each element; elem must read it.
func walkArray(dec *json.Decoder, elem func() error) error {
	if null, err := open(dec, '['); null || err != nil {
		return err
	}
	for dec.More() {
		if err := elem(); err != nil {
			return err
		}
	}
	return expectDelim(dec, ']')
}

// open reads the start of an object or array, or a null in its place.
func open(dec *json.Decoder, want json.Delim) (null bool, err error) {
	t, err := dec.Token()
	if err == io.EOF {
		return false, io.ErrUnexpectedEOF
	}
	if err != nil || t == nil {
		return t == nil && err == nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != want {
		return false, fmt.Errorf("expected %q, got %v", want, t)
	}
	return false, nil
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	t, err := dec.Token()
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != want {
		return fmt.Errorf("expected %q, got %v", want, t)
	}
	return nil
}

// skipValue reads past the value dec is at. The decoder holds its bytes,
// which are already in memory, but builds nothing from them.
func skipValue(dec *json.Decoder) error {
	var skip json.RawMessage
	return dec.Decode(&skip)
}
