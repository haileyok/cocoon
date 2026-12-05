package server

import (
	"encoding/json"
	"testing"
)

// TestRepoWriteInputsReadValidate reads the validate flag from the field the lexicon names.
func TestRepoWriteInputsReadValidate(t *testing.T) {
	body := []byte(`{"validate":false}`)
	for name, v := range map[string]any{
		"createRecord": &ComAtprotoRepoCreateRecordInput{},
		"putRecord":    &ComAtprotoRepoPutRecordInput{},
		"applyWrites":  &ComAtprotoRepoApplyWritesInput{},
	} {
		if err := json.Unmarshal(body, v); err != nil {
			t.Fatal(err)
		}
		var got *bool
		switch in := v.(type) {
		case *ComAtprotoRepoCreateRecordInput:
			got = in.Validate
		case *ComAtprotoRepoPutRecordInput:
			got = in.Validate
		case *ComAtprotoRepoApplyWritesInput:
			got = in.Validate
		}
		if got == nil || *got {
			t.Fatalf("%s: validate = %v, want false", name, got)
		}
	}
}
