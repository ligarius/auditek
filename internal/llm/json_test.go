package llm

import "testing"

func TestExtractJSON(t *testing.T) {
	type payload struct {
		Done bool `json:"done"`
		Note string `json:"note"`
	}
	cases := []struct {
		name string
		raw  string
		ok   bool
	}{
		{"plano", `{"done":true,"note":"x"}`, true},
		{"fence", "Aquí tienes:\n```json\n{\"done\":true,\"note\":\"x\"}\n```\n", true},
		{"prosa alrededor", `Claro, aquí va {"done":false,"note":"y"} espero sirva`, true},
		{"llaves en string", `{"done":true,"note":"usa {llaves} y \\\"comillas\\\""}`, true},
		{"sin objeto", "no hay json aquí", false},
		{"sin cerrar", `{"done":true`, false},
		{"inválido", `{"done":tru}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p payload
			err := ExtractJSON(tc.raw, &p)
			if tc.ok && err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("se esperaba error, got %+v", p)
			}
		})
	}
}

func TestUnmarshalStrict(t *testing.T) {
	type args struct {
		URL string `json:"url"`
	}
	var a args
	if err := UnmarshalStrict([]byte(`{"url":"http://x"}`), &a); err != nil {
		t.Fatal(err)
	}
	if err := UnmarshalStrict([]byte(`{"url":"http://x","extra":1}`), &a); err == nil {
		t.Fatal("campo desconocido aceptado")
	}
}
