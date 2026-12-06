package conntrack

import (
	"testing"
	"unsafe"
)

func TestFromIPv4(t *testing.T) {
	key := Key4{
		DestAddr:   [4]byte{10, 244, 3, 54},
		SourceAddr: [4]byte{10, 244, 1, 87},
		DestPort:   [2]byte{0x1f, 0x90},
		SourcePort: [2]byte{0xb8, 0xbe},
		NextHeader: 6,
	}
	entry := Entry{Bytes: 1076343, Packets: 644}

	got := FromIPv4(key, entry).String()
	want := "flow direction=egress src=10.244.3.54:47294 dst=10.244.1.87:8080 protocol=6 bytes=1076343 packets=644"
	if got != want {
		t.Fatalf("flow string mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestCiliumMapABISizes(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{name: "IPv4 key", got: unsafe.Sizeof(Key4{}), want: 14},
		{name: "IPv6 key", got: unsafe.Sizeof(Key6{}), want: 38},
		{name: "entry value", got: unsafe.Sizeof(Entry{}), want: 56},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("ABI size = %d, want %d", tt.got, tt.want)
			}
		})
	}
}

func TestFlowDirection(t *testing.T) {
	tests := []struct {
		name  string
		flags uint8
		want  string
	}{
		{name: "egress", want: "egress"},
		{name: "ingress", flags: TupleFlagIn, want: "ingress"},
		{name: "service", flags: TupleFlagService, want: "service"},
		{name: "related ingress", flags: TupleFlagIn | TupleFlagRelated, want: "ingress"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := direction(tt.flags); got != tt.want {
				t.Fatalf("direction(%d) = %q, want %q", tt.flags, got, tt.want)
			}
		})
	}
}

func TestFromIPv6(t *testing.T) {
	key := Key6{
		DestAddr:   [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		SourceAddr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
		DestPort:   [2]byte{0, 80},
		SourcePort: [2]byte{0x12, 0x34},
		NextHeader: 17,
		Flags:      TupleFlagIn,
	}

	flow := FromIPv6(key, Entry{Bytes: 100, Packets: 2})
	if got, want := flow.String(), "flow direction=ingress src=[2001:db8::1]:4660 dst=[2001:db8::2]:80 protocol=17 bytes=100 packets=2"; got != want {
		t.Fatalf("flow string mismatch:\n got: %s\nwant: %s", got, want)
	}
}
