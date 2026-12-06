package conntrack

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	TupleFlagIn      = 1
	TupleFlagRelated = 2
	TupleFlagService = 4
)

type Key4 struct {
	DestAddr   [4]byte
	SourceAddr [4]byte
	DestPort   [2]byte
	SourcePort [2]byte
	NextHeader uint8
	Flags      uint8
}

type Key6 struct {
	DestAddr   [16]byte
	SourceAddr [16]byte
	DestPort   [2]byte
	SourcePort [2]byte
	NextHeader uint8
	Flags      uint8
}

type Entry struct {
	Union0           [2]uint64
	Packets          uint64
	Bytes            uint64
	Lifetime         uint32
	Flags            uint16
	RevNAT           uint16
	NatPort          uint16
	TxFlagsSeen      uint8
	RxFlagsSeen      uint8
	SourceSecurityID uint32
	LastTxReport     uint32
	LastRxReport     uint32
}

type Flow struct {
	Direction string
	Source    netip.AddrPort
	Dest      netip.AddrPort
	Protocol  uint8
	Bytes     uint64
	Packets   uint64
}

func FromIPv4(key Key4, entry Entry) Flow {
	return Flow{
		Direction: direction(key.Flags),
		Source: netip.AddrPortFrom(
			netip.AddrFrom4(key.DestAddr),
			binary.BigEndian.Uint16(key.SourcePort[:]),
		),
		Dest: netip.AddrPortFrom(
			netip.AddrFrom4(key.SourceAddr),
			binary.BigEndian.Uint16(key.DestPort[:]),
		),
		Protocol: key.NextHeader,
		Bytes:    entry.Bytes,
		Packets:  entry.Packets,
	}
}

func FromIPv6(key Key6, entry Entry) Flow {
	return Flow{
		Direction: direction(key.Flags),
		Source: netip.AddrPortFrom(
			netip.AddrFrom16(key.DestAddr),
			binary.BigEndian.Uint16(key.SourcePort[:]),
		),
		Dest: netip.AddrPortFrom(
			netip.AddrFrom16(key.SourceAddr),
			binary.BigEndian.Uint16(key.DestPort[:]),
		),
		Protocol: key.NextHeader,
		Bytes:    entry.Bytes,
		Packets:  entry.Packets,
	}
}

func (flow Flow) String() string {
	return fmt.Sprintf(
		"flow direction=%s src=%s dst=%s protocol=%d bytes=%d packets=%d",
		flow.Direction, flow.Source, flow.Dest, flow.Protocol, flow.Bytes, flow.Packets,
	)
}

func direction(flags uint8) string {
	if flags&TupleFlagService != 0 {
		return "service"
	}
	if flags&TupleFlagIn != 0 {
		return "ingress"
	}
	return "egress"
}
