package tlsregistry

import (
	"slices"
	"strings"
	"sync"
)

// maxNameLen bounds name lookups. The longest registered name is well under
// this; longer input is rejected before any allocation.
const maxNameLen = 96

// suiteIndex holds the lookup maps over the generated table. Values are
// indexes into suites, so callers only ever receive copies.
type suiteIndex struct {
	byID      map[SuiteID]int
	byName    map[string]int // upper-cased IANA name
	byOpenSSL map[string]int // upper-cased current and legacy OpenSSL names
	byGnuTLS  map[string]int // upper-cased GnuTLS name
}

var suiteIdx = sync.OnceValue(func() *suiteIndex {
	ix := &suiteIndex{
		byID:      make(map[SuiteID]int, len(suites)),
		byName:    make(map[string]int, len(suites)),
		byOpenSSL: make(map[string]int, len(suites)),
		byGnuTLS:  make(map[string]int, len(suites)),
	}
	for i, s := range suites {
		ix.byID[s.ID] = i
		ix.byName[strings.ToUpper(s.Name)] = i
		for _, n := range []string{s.OpenSSL, s.OpenSSLLegacy} {
			if n != "" {
				ix.byOpenSSL[strings.ToUpper(n)] = i
			}
		}
		if s.GnuTLS != "" {
			ix.byGnuTLS[strings.ToUpper(s.GnuTLS)] = i
		}
	}
	return ix
})

// lookupName finds name in m, ignoring ASCII case. Registered names are
// printable ASCII, so anything else is rejected outright: this stops
// Unicode lookalikes (such as "ſ", which upper-cases to "S") from matching.
func lookupName(m map[string]int, name string) (int, bool) {
	if name == "" || len(name) > maxNameLen {
		return 0, false
	}
	for i := range len(name) {
		if name[i] < 0x21 || name[i] > 0x7e {
			return 0, false
		}
	}
	i, ok := m[strings.ToUpper(name)]
	return i, ok
}

func suiteAt(i int, ok bool) (Suite, bool) {
	if !ok {
		return Suite{}, false
	}
	return suites[i], true
}

// LookupSuite returns the suite with the given wire value.
func LookupSuite(id SuiteID) (Suite, bool) {
	i, ok := suiteIdx().byID[id]
	return suiteAt(i, ok)
}

// SuiteByName returns the suite with the given IANA name, ignoring case.
func SuiteByName(name string) (Suite, bool) {
	return suiteAt(lookupName(suiteIdx().byName, name))
}

// SuiteByOpenSSLName returns the suite with the given OpenSSL name, current
// or legacy (pre-1.1.0), ignoring case.
func SuiteByOpenSSLName(name string) (Suite, bool) {
	return suiteAt(lookupName(suiteIdx().byOpenSSL, name))
}

// SuiteByGnuTLSName returns the suite with the given GnuTLS name, ignoring
// case.
func SuiteByGnuTLSName(name string) (Suite, bool) {
	return suiteAt(lookupName(suiteIdx().byGnuTLS, name))
}

// Suites returns every known cipher suite, ordered by ID. The returned slice
// is a copy and may be modified freely.
func Suites() []Suite {
	return slices.Clone(suites[:])
}

type groupIndex struct {
	byID   map[GroupID]int
	byName map[string]int
}

var groupIdx = sync.OnceValue(func() *groupIndex {
	ix := &groupIndex{
		byID:   make(map[GroupID]int, len(groups)),
		byName: make(map[string]int, len(groups)),
	}
	for i, g := range groups {
		ix.byID[g.ID] = i
		ix.byName[strings.ToUpper(g.Name)] = i
	}
	return ix
})

func groupAt(i int, ok bool) (Group, bool) {
	if !ok {
		return Group{}, false
	}
	return groups[i], true
}

// LookupGroup returns the supported group with the given value.
func LookupGroup(id GroupID) (Group, bool) {
	i, ok := groupIdx().byID[id]
	return groupAt(i, ok)
}

// GroupByName returns the supported group with the given IANA name, ignoring
// case.
func GroupByName(name string) (Group, bool) {
	return groupAt(lookupName(groupIdx().byName, name))
}

// Groups returns every known supported group, ordered by ID. The returned
// slice is a copy and may be modified freely.
func Groups() []Group {
	return slices.Clone(groups[:])
}
