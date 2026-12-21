package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

func plural(n int, singular, multiple string) string {
	if n == 1 {
		return singular
	}
	return multiple
}

func nonemptyStrings(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}

func loginHint(comment string) string {
	name := agentCommentUser(comment)
	if name == "" || strings.HasPrefix(name, "SHA256:") || strings.ContainsAny(name, "/:<>'\"`;|&(){}[]!?*=") || strings.IndexFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return ""
	}
	return displayIdentity(name)
}

func findingHints(key accessibleUser) []string {
	values := append([]string(nil), key.LoginHints...)
	for _, comment := range key.Comments {
		values = append(values, loginHint(comment))
	}
	if len(key.Comments) == 0 && key.Name != key.Fingerprint {
		values = append(values, loginHint(key.Name))
	}
	return uniqueStrings(values)
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	for _, value := range values {
		if value != "" {
			seen[value] = true
		}
	}
	var out []string
	for value := range seen {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func findingPIDs(key accessibleUser) []uint32 {
	if len(key.PIDs) != 0 {
		return key.PIDs
	}
	return []uint32{key.PID}
}

func mergeFinding(byFingerprint map[string]accessibleUser, key accessibleUser) {
	previous, exists := byFingerprint[key.Fingerprint]
	if !exists {
		previous = key
	}
	pids := map[uint32]bool{}
	for _, pid := range append(append([]uint32(nil), findingPIDs(previous)...), findingPIDs(key)...) {
		pids[pid] = true
	}
	previous.PIDs = nil
	for pid := range pids {
		previous.PIDs = append(previous.PIDs, pid)
	}
	sort.Slice(previous.PIDs, func(i, j int) bool { return previous.PIDs[i] < previous.PIDs[j] })
	previous.PID = previous.PIDs[0]
	hints := uniqueStrings(append(findingHints(previous), findingHints(key)...))
	previous.Comments = uniqueStrings(append(append([]string(nil), previous.Comments...), key.Comments...))
	previous.LoginHints = hints
	if len(previous.LoginHints) != 0 {
		previous.Name = previous.LoginHints[0]
	} else {
		previous.Name = previous.Fingerprint
	}
	byFingerprint[key.Fingerprint] = previous
}

func uniqueFindings(keys []accessibleUser) []accessibleUser {
	byFingerprint := map[string]accessibleUser{}
	for _, key := range keys {
		mergeFinding(byFingerprint, key)
	}
	return sortedUsers(byFingerprint)
}

func findingComments(keys []accessibleUser) []string {
	var comments []string
	for _, key := range keys {
		comments = append(comments, key.Comments...)
	}
	return uniqueStrings(comments)
}

type accessGroup struct {
	PIDs       []uint32
	KeyNumbers []int
}

func keyCatalogue(keys []accessibleUser) []accessibleUser {
	keys = uniqueFindings(keys)
	sort.Slice(keys, func(i, j int) bool { return keys[i].Fingerprint < keys[j].Fingerprint })
	return keys
}

func accessGroups(catalogue []accessibleUser) []accessGroup {
	byPID := map[uint32][]int{}
	for i, key := range catalogue {
		for _, pid := range findingPIDs(key) {
			byPID[pid] = append(byPID[pid], i+1)
		}
	}
	pids := make([]uint32, 0, len(byPID))
	for pid := range byPID {
		pids = append(pids, pid)
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	indexes := map[string]int{}
	var groups []accessGroup
	for _, pid := range pids {
		set := fmt.Sprint(byPID[pid])
		if i, ok := indexes[set]; ok {
			groups[i].PIDs = append(groups[i].PIDs, pid)
			continue
		}
		indexes[set] = len(groups)
		groups = append(groups, accessGroup{PIDs: []uint32{pid}, KeyNumbers: byPID[pid]})
	}
	return groups
}

func formatPIDs(pids []uint32) string {
	limit := len(pids)
	if limit > 12 {
		limit = 12
	}
	values := make([]string, limit)
	for i, pid := range pids[:limit] {
		values[i] = strconv.FormatUint(uint64(pid), 10)
	}
	text := strings.Join(values, ", ")
	if limit < len(pids) {
		text += fmt.Sprintf(" ... (+%d more; see --json)", len(pids)-limit)
	}
	return text
}

func joinPIDs(pids []uint32) string {
	values := make([]string, len(pids))
	for i, pid := range pids {
		values[i] = strconv.FormatUint(uint64(pid), 10)
	}
	return strings.Join(values, ",")
}

// Prefer the PID covering the most uncovered keys, then discard any selected
// PID whose keys are entirely covered by the others.
func coveringPIDs(keys []accessibleUser) []uint32 {
	catalogue := keyCatalogue(keys)
	groups := accessGroups(catalogue)
	remaining := map[int]bool{}
	for i := range catalogue {
		remaining[i+1] = true
	}
	var selected []accessGroup
	for len(remaining) > 0 {
		best, count := -1, 0
		for i, group := range groups {
			n := 0
			for _, key := range group.KeyNumbers {
				if remaining[key] {
					n++
				}
			}
			if n > count {
				best, count = i, n
			}
		}
		if best < 0 {
			break
		}
		group := groups[best]
		selected = append(selected, group)
		for _, key := range group.KeyNumbers {
			delete(remaining, key)
		}
	}
	counts := map[int]int{}
	for _, group := range selected {
		for _, key := range group.KeyNumbers {
			counts[key]++
		}
	}
	var pids []uint32
	for i := len(selected) - 1; i >= 0; i-- {
		group := selected[i]
		needed := false
		for _, key := range group.KeyNumbers {
			if counts[key] == 1 {
				needed = true
				break
			}
		}
		if needed {
			pids = append(pids, group.PIDs[0])
		} else {
			for _, key := range group.KeyNumbers {
				counts[key]--
			}
		}
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	return pids
}
