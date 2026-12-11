package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
)

// decodeStrict decodes exactly one JSON value into v with the closed-schema
// semantics of the Rust models: unknown, duplicate, differently cased, and
// missing required keys all fail, and a required key may not be null.
// encoding/json alone accepts each of those.
func decodeStrict(body []byte, v any) error {
	if err := checkObject(body, reflect.TypeOf(v).Elem()); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// checkObject walks raw alongside t, which is the Go type it decodes into.
func checkObject(raw json.RawMessage, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		return checkStruct(raw, t)
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return err
		}
		for _, item := range items {
			if err := checkObject(item, t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkStruct(raw json.RawMessage, t reflect.Type) error {
	keys, err := objectKeys(raw)
	if err != nil {
		return err
	}
	fields := map[string]reflect.StructField{}
	for index := range t.NumField() {
		field := t.Field(index)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		fields[name] = field
		value, present := keys[name]
		if options != "omitempty" && (!present || string(value) == "null") {
			return errors.New("missing required field")
		}
	}
	for name, value := range keys {
		field, known := fields[name]
		if !known {
			return errors.New("unknown field")
		}
		if string(value) != "null" {
			if err := checkObject(value, field.Type); err != nil {
				return err
			}
		}
	}
	return nil
}

// objectKeys returns an object's members by exact key, failing on
// duplicates.
func objectKeys(raw json.RawMessage) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	keys := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, _ := token.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		if _, duplicate := keys[key]; duplicate {
			return nil, errors.New("duplicate field")
		}
		keys[key] = value
	}
	return keys, nil
}
