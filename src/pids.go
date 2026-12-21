package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const maxSelectedPIDs = 1000000

type pidInterval struct{ first, last uint32 }

func parsePIDNumber(value string) (uint32, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, fmt.Errorf("empty PID")
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("PID %q is not a decimal integer", value)
		}
	}
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("PID %q must be between 1 and 4294967295", value)
	}
	return uint32(n), nil
}

func parsePIDs(value string) ([]uint32, error) {
	var ranges []pidInterval
	for _, part := range strings.Split(value, ",") {
		firstText, lastText, isRange := strings.Cut(strings.TrimSpace(part), "-")
		first, err := parsePIDNumber(firstText)
		if err != nil {
			return nil, fmt.Errorf("invalid --pids: %w", err)
		}
		last := first
		if isRange {
			last, err = parsePIDNumber(lastText)
			if err != nil {
				return nil, fmt.Errorf("invalid --pids: %w", err)
			}
			if last < first {
				return nil, fmt.Errorf("invalid --pids: range %q is reversed", part)
			}
		}
		ranges = append(ranges, pidInterval{first, last})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].first == ranges[j].first {
			return ranges[i].last < ranges[j].last
		}
		return ranges[i].first < ranges[j].first
	})
	var merged []pidInterval
	for _, r := range ranges {
		if len(merged) > 0 && uint64(r.first) <= uint64(merged[len(merged)-1].last)+1 {
			if r.last > merged[len(merged)-1].last {
				merged[len(merged)-1].last = r.last
			}
		} else {
			merged = append(merged, r)
		}
	}
	var count uint64
	for _, r := range merged {
		count += uint64(r.last) - uint64(r.first) + 1
	}
	if count > maxSelectedPIDs {
		return nil, fmt.Errorf("--pids selects %d PIDs; select at most %d per invocation", count, maxSelectedPIDs)
	}
	pids := make([]uint32, 0, int(count))
	for _, r := range merged {
		for pid := uint64(r.first); pid <= uint64(r.last); pid++ {
			pids = append(pids, uint32(pid))
		}
	}
	return pids, nil
}

func steppedPIDs(first, last, step uint32) []uint32 {
	var pids []uint32
	for pid := uint64(first); pid <= uint64(last); pid += uint64(step) {
		pids = append(pids, uint32(pid))
	}
	return pids
}

func pidSelectionLabel(pids []uint32) string {
	if len(pids) == 1 {
		return fmt.Sprintf("PID %d", pids[0])
	}
	var groups []string
	for i := 0; i < len(pids); {
		end := i + 1
		if end < len(pids) {
			step := uint64(pids[end]) - uint64(pids[i])
			if step == 1 || step == 4 {
				end++
				for end < len(pids) && uint64(pids[end])-uint64(pids[end-1]) == step {
					end++
				}
			}
		}
		if end-i > 1 {
			groups = append(groups, fmt.Sprintf("%d through %d", pids[i], pids[end-1]))
		} else {
			groups = append(groups, strconv.FormatUint(uint64(pids[i]), 10))
		}
		i = end
	}
	return "PIDs " + strings.Join(groups, ", ")
}
