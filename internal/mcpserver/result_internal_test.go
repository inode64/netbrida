package mcpserver

import (
	"encoding/json"
	"testing"
)

func TestEveryResultHasAJSONObject(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		err                error
		name, output, want string
	}{
		{
			name: "the object of the function", output: "{\n  \"serial\": 12345678901234567890\n}\n", err: nil,
			want: `{"serial":12345678901234567890}`,
		},
		{name: "text", output: "up 3 days\n", err: nil, want: `{"text":"up 3 days\n"}`},
		{name: "a list", output: "[1]\n", err: nil, want: `{"text":"[1]\n"}`},
		{name: "null", output: "null", err: nil, want: `{"text":"null"}`},
		{name: "two objects", output: "{\"a\":1}\n{}", err: nil, want: `{"text":"{\"a\":1}\n{}"}`},
		{name: "a failure", output: "", err: ErrArguments, want: `{"error":"invalid arguments","text":""}`},
		{
			name: "an object and a failure", output: `{"alerts":2}`, err: ErrArguments,
			want: `{"alerts":2,"error":"invalid arguments"}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			answer := result(test.output, test.err)

			got, err := json.Marshal(answer.StructuredContent)
			if err != nil || string(got) != test.want {
				t.Errorf("structured content = %s, %v; want %s", got, err, test.want)
			}

			if len(answer.Content) != 1 || answer.IsError != (test.err != nil) {
				t.Errorf("content %v, error %t; want the text too", answer.Content, answer.IsError)
			}
		})
	}
}
