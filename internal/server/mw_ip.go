package server

import (
	"net/netip"

	"github.com/google/uuid"
)

func parseIP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return a, err
	}
	return a.Unmap(), nil
}

func parsePrefix(s string) (netip.Prefix, error) { return netip.ParsePrefix(s) }

func prefixContains(p netip.Prefix, a netip.Addr) bool { return p.Contains(a) }

func parseUUID(s string) uuid.UUID {
	id, _ := uuid.Parse(s)
	return id
}
