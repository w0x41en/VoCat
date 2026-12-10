package store

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestMissingConcatParts(t *testing.T) {
	for _, test := range []struct {
		name  string
		extra string
		total int
		want  []int
	}{
		{
			// The 2026-10-09 Smart message: only the tail ever arrived.
			name:  "tail only",
			extra: `{"concat":{"reference":165,"sequence":2,"total":2},"concat_complete":false,"concat_parts":{"2":"tSmartApp"}}`,
			total: 2,
			want:  []int{1},
		},
		{
			name:  "middle parts missing",
			extra: `{"concat":{"reference":7,"sequence":5,"total":5},"concat_complete":false,"concat_parts":{"1":"a","5":"e"}}`,
			total: 5,
			want:  []int{2, 3, 4},
		},
		{
			name:  "complete",
			extra: `{"concat":{"reference":7,"sequence":2,"total":2},"concat_complete":true,"concat_parts":{"1":"a","2":"b"}}`,
			total: 2,
		},
		{name: "plain message", extra: `{"encoding":"gsm7_pdu"}`, total: 1},
		{name: "malformed extra", extra: `not json`, total: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := MissingConcatParts(json.RawMessage(test.extra), test.total); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("MissingConcatParts() = %v, want %v", got, test.want)
			}
		})
	}
}
