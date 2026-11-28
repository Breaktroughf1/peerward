package jcs

import (
	"errors"
	"math"
	"testing"
)

// Vectors from RFC 8785 and the ECMAScript number formatting rules.
func TestFormatNumber(t *testing.T) {
	cases := []struct {
		in   float64
		want string
	}{
		{0, "0"},
		{math.Copysign(0, -1), "0"},
		{1, "1"},
		{-1, "-1"},
		{4.5, "4.5"},
		{0.002, "0.002"},
		{0.000001, "0.000001"},
		{1e-7, "1e-7"},
		{1e-27, "1e-27"},
		{1e20, "100000000000000000000"},
		{1e21, "1e+21"},
		{1e30, "1e+30"},
		{333333333.33333329, "333333333.3333333"},
		{9007199254740992, "9007199254740992"},
		{295147905179352830000, "295147905179352830000"},
		{-1.7976931348623157e+308, "-1.7976931348623157e+308"},
		{5e-324, "5e-324"},
		{123.456, "123.456"},
		{-0.5, "-0.5"},
	}
	for _, c := range cases {
		got, err := FormatNumber(c.in)
		if err != nil {
			t.Fatalf("FormatNumber(%v): %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("FormatNumber(%v) = %q, want %q", c.in, got, c.want)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := FormatNumber(bad); err == nil {
			t.Errorf("FormatNumber(%v) should fail", bad)
		}
	}
}

// RFC 8785 section 3.2.4 example.
func TestTransformRFCExample(t *testing.T) {
	in := `{
  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}`
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`
	got, err := Transform([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// RFC 8785 section 3.2.3: sorting is by UTF-16 code units, which puts the
// surrogate pair for U+1F600 before U+FB33.
func TestSortUTF16(t *testing.T) {
	in := `{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`
	want := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\uFB33\":\"Hebrew Letter Dalet With Dagesh\"}"
	got, err := Transform([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestRejectsDuplicateKeys(t *testing.T) {
	for _, in := range []string{
		`{"a":1,"a":2}`,
		`{"a":1,"\u0061":2}`, // same key after unescaping
		`{"x":{"b":true,"b":false}}`,
	} {
		_, err := Parse([]byte(in))
		var dup *DuplicateKeyError
		if !errors.As(err, &dup) {
			t.Errorf("Parse(%s): want DuplicateKeyError, got %v", in, err)
		}
	}
}

func TestRejectsBadInput(t *testing.T) {
	for _, in := range []string{
		"\xff\xfe{}",
		`{"a":1} {"b":2}`,
		`{"a":`,
		`{"a":1e400}`,
		``,
	} {
		if _, err := Transform([]byte(in)); err == nil {
			t.Errorf("Transform(%q) should fail", in)
		}
	}
}

func TestDepthLimit(t *testing.T) {
	deep := make([]byte, 0, 2*(MaxDepth+10))
	for i := 0; i < MaxDepth+5; i++ {
		deep = append(deep, '[')
	}
	for i := 0; i < MaxDepth+5; i++ {
		deep = append(deep, ']')
	}
	if _, err := Parse(deep); err == nil {
		t.Error("expected depth error")
	}
}

// Fields at their default value must survive canonicalisation. Dropping them
// (as a protobuf projection does) is the a2a-python #1278 class of bug.
func TestPreservesDefaultValues(t *testing.T) {
	in := `{"capabilities":{"streaming":false,"pushNotifications":false},"skills":[],"description":""}`
	want := `{"capabilities":{"pushNotifications":false,"streaming":false},"description":"","skills":[]}`
	got, err := Transform([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("got %s want %s", got, want)
	}
}

func FuzzTransformIdempotent(f *testing.F) {
	f.Add([]byte(`{"b":[1,2.5,"x"],"a":{"c":null}}`))
	f.Add([]byte(`[1e30,-0,"\u0000"]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		once, err := Transform(data)
		if err != nil {
			return
		}
		twice, err := Transform(once)
		if err != nil {
			t.Fatalf("canonical output does not re-parse: %v\n%s", err, once)
		}
		if string(once) != string(twice) {
			t.Fatalf("not idempotent:\n%s\n%s", once, twice)
		}
	})
}
