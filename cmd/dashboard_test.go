package cmd

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestDashboardWidths(t *testing.T) {
	nodes := []localNode{{id: 12, state: "Ready"}, {id: 15, state: "Starting"}, {id: 18, state: "Inactive"}, {id: 22, state: "Ready"}, {id: 2147483647, state: "Invalid configuration"}}
	for _, width := range []int{32, 40, 55, 56, 72, 77, 78, 80, 96} {
		d := dashboard{width: width, height: 40}
		plain, _, _ := d.render(nodes, true, "https://panel.example.com/"+strings.Repeat("x", 100)+"\033", 0)
		for _, line := range strings.Split(plain, "\n") {
			if len(line) > width {
				t.Errorf("%d: line too wide: %q", width, line)
			}
		}
		for i := 1; i <= 13; i++ {
			if strings.Count(plain, fmt.Sprintf("[%2d]", i)) != 1 {
				t.Errorf("missing or duplicate key %d", i)
			}
		}
		if !strings.Contains(plain, "2/5 ready") || strings.Contains(plain, "\033") {
			t.Fatal(plain)
		}
		d.color = true
		styled, _, _ := d.render(nodes, true, "https://panel.example.com/"+strings.Repeat("x", 100)+"\033", 0)
		if styled == plain || regexp.MustCompile("\x1b\\[[0-9;]+m").ReplaceAllString(styled, "") != plain {
			t.Fatal("color changed layout")
		}
	}
}

func TestDashboardPaging(t *testing.T) {
	d := dashboard{width: 80, height: 24}
	nodes := make([]localNode, 53)
	for i := range nodes {
		nodes[i] = localNode{id: i + 1, state: "Ready"}
	}
	var all strings.Builder
	for i := 0; ; i++ {
		screen, page, pages := d.render(nodes, true, "https://example.org", i)
		if page != i || pages < 2 || strings.Count(screen, "\n") >= d.height {
			t.Fatal(screen)
		}
		all.WriteString(screen)
		if i+1 == pages {
			break
		}
	}
	for i := range nodes {
		if strings.Count(all.String(), fmt.Sprintf("#%d ", i+1)) != 1 {
			t.Fatal("node missing or repeated", i+1)
		}
	}
	screen, page, pages := d.render(nil, false, "Not configured", 6)
	if page != 0 || pages != 1 || !strings.Contains(screen, "configure panel.") {
		t.Fatal(screen)
	}
}
