package x_forwarded_for_hop_counter_utils

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseXForwardedForBasic(t *testing.T) {
	got, err := ParseXForwardedFor("203.0.113.7, 198.51.100.4, 192.0.2.9")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"203.0.113.7", "198.51.100.4", "192.0.2.9"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseXForwardedForTrimsWhitespace(t *testing.T) {
	got, err := ParseXForwardedFor("  203.0.113.7 ,\t198.51.100.4  ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"203.0.113.7", "198.51.100.4"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseXForwardedForSkipsEmptyElements(t *testing.T) {
	got, err := ParseXForwardedFor("203.0.113.7,,198.51.100.4,,")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"203.0.113.7", "198.51.100.4"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseXForwardedForSkipsNonIPs(t *testing.T) {
	// The header is unauthenticated; a malformed element should be dropped,
	// not make the whole request unparseable.
	got, err := ParseXForwardedFor("203.0.113.7, not-an-ip, 198.51.100.4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"203.0.113.7", "198.51.100.4"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseXForwardedForIPv6(t *testing.T) {
	got, err := ParseXForwardedFor("2001:db8::1, 2001:db8::2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"2001:db8::1", "2001:db8::2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseXForwardedForEmpty(t *testing.T) {
	for _, input := range []string{"", "   ", ",", ", ,"} {
		_, err := ParseXForwardedFor(input)
		if !errors.Is(err, ErrEmptyHeader) {
			t.Fatalf("input %q: got err %v, want ErrEmptyHeader", input, err)
		}
	}
}

func TestClientIPFromHopsZero(t *testing.T) {
	ips := []string{"203.0.113.7", "198.51.100.4", "192.0.2.9"}
	got, err := ClientIPFromHops(ips, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "192.0.2.9" {
		t.Fatalf("got %q, want %q", got, "192.0.2.9")
	}
}

func TestClientIPFromHopsOne(t *testing.T) {
	ips := []string{"203.0.113.7", "198.51.100.4", "192.0.2.9"}
	got, err := ClientIPFromHops(ips, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "198.51.100.4" {
		t.Fatalf("got %q, want %q", got, "198.51.100.4")
	}
}

func TestClientIPFromHopsTwo(t *testing.T) {
	ips := []string{"203.0.113.7", "198.51.100.4", "192.0.2.9"}
	got, err := ClientIPFromHops(ips, 2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "203.0.113.7" {
		t.Fatalf("got %q, want %q", got, "203.0.113.7")
	}
}

func TestClientIPFromHopsExceedsLength(t *testing.T) {
	// Trusting more hops than the header contains cannot reach further left
	// than the client; the leftmost address is the safe answer.
	ips := []string{"203.0.113.7", "198.51.100.4"}
	got, err := ClientIPFromHops(ips, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "203.0.113.7" {
		t.Fatalf("got %q, want %q", got, "203.0.113.7")
	}
}

func TestClientIPFromHopsNegative(t *testing.T) {
	// Negative hop counts are treated as zero.
	ips := []string{"203.0.113.7", "198.51.100.4"}
	got, err := ClientIPFromHops(ips, -3)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "198.51.100.4" {
		t.Fatalf("got %q, want %q", got, "198.51.100.4")
	}
}

func TestClientIPFromHopsEmpty(t *testing.T) {
	_, err := ClientIPFromHops(nil, 0)
	if !errors.Is(err, ErrEmptyHeader) {
		t.Fatalf("got err %v, want ErrEmptyHeader", err)
	}
}

func TestParseThenCount(t *testing.T) {
	// End-to-end: parse a realistic header and resolve the client with one
	// trusted proxy hop.
	ips, err := ParseXForwardedFor("203.0.113.7, 198.51.100.4")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	got, err := ClientIPFromHops(ips, 1)
	if err != nil {
		t.Fatalf("unexpected hop error: %v", err)
	}
	if got != "203.0.113.7" {
		t.Fatalf("got %q, want %q", got, "203.0.113.7")
	}
}
