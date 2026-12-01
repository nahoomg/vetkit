package sandbox

import "strings"

// UnifiedDiff returns the changed lines between a and b ("+added",
// "-removed"), at most max lines.
func UnifiedDiff(a, b []byte, max int) string {
	al := splitLines(string(a))
	bl := splitLines(string(b))
	if len(al)*len(bl) > 4_000_000 {
		return ""
	}
	// Longest common subsequence table.
	n, m := len(al), len(bl)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			switch {
			case al[i] == bl[j]:
				lcs[i][j] = lcs[i+1][j+1] + 1
			case lcs[i+1][j] >= lcs[i][j+1]:
				lcs[i][j] = lcs[i+1][j]
			default:
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && al[i] == bl[j]:
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			out = append(out, "+"+bl[j])
			j++
		default:
			out = append(out, "-"+al[i])
			i++
		}
	}
	if len(out) > max {
		out = append(out[:max], "…")
	}
	return strings.Join(out, "\n")
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}
