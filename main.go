package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cilium/ebpf"

	"github.com/armando/cilium-conntrack-parser/internal/conntrack"
)

type pinnedMap struct {
	name string
	ipv6 bool
	path string
}

func main() {
	mapDir := flag.String("map-dir", "/sys/fs/bpf/tc/globals", "directory containing pinned Cilium conntrack maps")
	interval := flag.Duration("interval", time.Second, "interval between map scans")
	flag.Parse()

	if *interval <= 0 {
		fmt.Fprintln(os.Stderr, "error: interval must be greater than zero")
		os.Exit(2)
	}

	maps := []pinnedMap{
		{name: "cilium_ct4_global", path: filepath.Join(*mapDir, "cilium_ct4_global")},
		{name: "cilium_ct_any4_global", path: filepath.Join(*mapDir, "cilium_ct_any4_global")},
		{name: "cilium_ct6_global", ipv6: true, path: filepath.Join(*mapDir, "cilium_ct6_global")},
		{name: "cilium_ct_any6_global", ipv6: true, path: filepath.Join(*mapDir, "cilium_ct_any6_global")},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, maps, *interval); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, maps []pinnedMap, interval time.Duration) error {
	readers := make([]mapReader, 0, len(maps))
	for _, pinned := range maps {
		m, err := ebpf.LoadPinnedMap(pinned.path, nil)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			closeReaders(readers)
			return fmt.Errorf("open pinned map %s: %w", pinned.path, err)
		}

		info, err := m.Info()
		if err != nil {
			m.Close()
			closeReaders(readers)
			return fmt.Errorf("read map info for %s: %w", pinned.path, err)
		}
		expectedKeySize := uint32(14)
		if pinned.ipv6 {
			expectedKeySize = 38
		}
		if info.KeySize != expectedKeySize || info.ValueSize != 56 {
			m.Close()
			closeReaders(readers)
			return fmt.Errorf(
				"map %s has unexpected key/value sizes %d/%d (expected %d/56)",
				pinned.path, info.KeySize, info.ValueSize, expectedKeySize,
			)
		}

		readers = append(readers, mapReader{
			name:   pinned.name,
			ipv6:   pinned.ipv6,
			mapRef: m,
			seen:   make(map[string]struct{}),
		})
	}
	defer closeReaders(readers)

	if len(readers) == 0 {
		return fmt.Errorf("no Cilium conntrack maps found in %s", filepath.Dir(maps[0].path))
	}

	log.Printf("watching %d Cilium conntrack maps", len(readers))
	if err := scanAll(readers); err != nil {
		return err
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := scanAll(readers); err != nil {
				return err
			}
		}
	}
}

type mapReader struct {
	name    string
	ipv6    bool
	mapRef  *ebpf.Map
	seen    map[string]struct{}
	started bool
}

func scanAll(readers []mapReader) error {
	for i := range readers {
		entryCount, err := readers[i].scan()
		if err != nil {
			return fmt.Errorf("scan map %s: %w", readers[i].name, err)
		}
		if !readers[i].started {
			log.Printf("conntrack map=%s entries=%d", readers[i].name, entryCount)
			readers[i].started = true
		}
	}
	return nil
}

func (reader *mapReader) scan() (int, error) {
	nextSeen := make(map[string]struct{})
	iter := reader.mapRef.Iterate()
	entryCount := 0

	if reader.ipv6 {
		var key conntrack.Key6
		var value conntrack.Entry
		for iter.Next(&key, &value) {
			id := string(key.DestAddr[:]) + string(key.SourceAddr[:]) +
				string(key.DestPort[:]) + string(key.SourcePort[:]) +
				string([]byte{key.NextHeader, key.Flags})
			if isNewEntry(reader.seen, id) {
				fmt.Println(conntrack.FromIPv6(key, value))
			}
			nextSeen[id] = struct{}{}
			entryCount++
		}
	} else {
		var key conntrack.Key4
		var value conntrack.Entry
		for iter.Next(&key, &value) {
			id := string(key.DestAddr[:]) + string(key.SourceAddr[:]) +
				string(key.DestPort[:]) + string(key.SourcePort[:]) +
				string([]byte{key.NextHeader, key.Flags})
			if isNewEntry(reader.seen, id) {
				fmt.Println(conntrack.FromIPv4(key, value))
			}
			nextSeen[id] = struct{}{}
			entryCount++
		}
	}

	if err := iter.Err(); err != nil {
		return 0, err
	}
	reader.seen = nextSeen
	return entryCount, nil
}

func isNewEntry(seen map[string]struct{}, id string) bool {
	_, exists := seen[id]
	return !exists
}

func closeReaders(readers []mapReader) {
	for _, reader := range readers {
		if err := reader.mapRef.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "error: close map %s: %v\n", reader.name, err)
		}
	}
}
