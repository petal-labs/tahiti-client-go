package computer

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
)

var errInvalidInput = errors.New("invalid input")

// inputs reads one invocation's model-supplied arguments under a closed
// schema: any key the action does not declare fails, so identity, sandbox,
// scope, and environment fields can never be smuggled in.
type inputs map[string]any

func (in inputs) closed(allowed ...string) error {
	for key := range in {
		if !slices.Contains(allowed, key) {
			return errInvalidInput
		}
	}
	return nil
}

func (in inputs) text(key string, required bool) (*string, error) {
	value, present := in[key]
	if !present {
		if required {
			return nil, errInvalidInput
		}
		return nil, nil
	}
	text, ok := value.(string)
	if !ok {
		return nil, errInvalidInput
	}
	return &text, nil
}

func (in inputs) flag(key string) (*bool, error) {
	value, present := in[key]
	if !present {
		return nil, nil
	}
	flag, ok := value.(bool)
	if !ok {
		return nil, errInvalidInput
	}
	return &flag, nil
}

func (in inputs) number(key string) (*uint64, error) {
	value, present := in[key]
	if !present {
		return nil, nil
	}
	number, ok := whole(value)
	if !ok || number < 0 {
		return nil, errInvalidInput
	}
	unsigned := uint64(number)
	return &unsigned, nil
}

func (in inputs) list(key string) ([]string, error) {
	values, ok := stringList(in[key])
	if !ok {
		return nil, errInvalidInput
	}
	return values, nil
}

// whole accepts the integral number shapes JSON decoding and Go callers
// produce.
func whole(value any) (int64, bool) {
	switch number := value.(type) {
	case int:
		return int64(number), true
	case int64:
		return number, true
	case uint32:
		return int64(number), true
	case float64:
		if number != math.Trunc(number) || number < math.MinInt64 || number > math.MaxInt64 {
			return 0, false
		}
		return int64(number), true
	case json.Number:
		parsed, err := number.Int64()
		return parsed, err == nil
	}
	return 0, false
}

func stringList(raw any) ([]string, bool) {
	switch values := raw.(type) {
	case []string:
		return slices.Clone(values), true
	case []any:
		list := make([]string, 0, len(values))
		for _, value := range values {
			text, ok := value.(string)
			if !ok {
				return nil, false
			}
			list = append(list, text)
		}
		return list, true
	}
	return nil, false
}

func validIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, char := range []byte(value) {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

// validPath is a workspace-relative path of normal components, the
// protocol's rule; the client and the guest enforce it again.
func validPath(value string) bool {
	if len(value) == 0 || len(value) > 1024 {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." || len(component) > 255 ||
			strings.ContainsRune(component, 0) {
			return false
		}
	}
	return true
}
