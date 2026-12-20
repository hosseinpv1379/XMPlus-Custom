package cmd

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

type dashboard struct {
	width, height      int
	color, interactive bool
}

func terminalDashboard() dashboard {
	d := dashboard{width: 72, height: 24}
	size, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ)
	if err == nil {
		if size.Col > 0 {
			d.width = min(96, int(size.Col))
		}
		if size.Row > 0 {
			d.height = int(size.Row)
		}
		term := os.Getenv("TERM")
		d.interactive = term != "" && term != "dumb"
		_, plain := os.LookupEnv("NO_COLOR")
		d.color = d.interactive && !plain
	}
	return d
}

func (d dashboard) paint(code, text string) string {
	if !d.color {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

func (d dashboard) state(s string) string {
	code := "33"
	switch s {
	case "Ready", "Running":
		code = "1;32"
	case "Invalid configuration", "Inactive", "Invalid config":
		code = "1;31"
	}
	return d.paint(code, s)
}

func (d dashboard) key(k string) string { return d.paint("1;36", fmt.Sprintf("[%2s]", k)) }
func (d dashboard) rule() string        { return d.paint("2", strings.Repeat("-", d.width)) }

func (d dashboard) actions() string {
	groups := []struct {
		title  string
		first  int
		labels []string
	}{
		{"CONFIGURATION", 1, []string{"Configure panel", "Add nodes", "Manage nodes", "View configuration"}},
		{"SERVICE", 5, []string{"Start service", "Stop service", "Restart service", "Service status", "Recent logs"}},
		{"MAINTENANCE", 10, []string{"Update backend", "Update GeoIP & GeoSite", "Back up configuration", "Advanced tools"}},
	}
	var out strings.Builder
	if d.width >= 78 {
		col := (d.width - 28) / 2
		for i, g := range groups {
			if i == 2 {
				out.WriteString(d.paint("1", g.title))
			} else {
				out.WriteString(d.paint("1", fmt.Sprintf("%-*s", col, g.title)))
			}
		}
		out.WriteByte('\n')
		for row := 0; row < 5; row++ {
			for i, g := range groups {
				if row >= len(g.labels) {
					if i < 2 {
						out.WriteString(strings.Repeat(" ", col))
					}
					continue
				}
				label := g.labels[row]
				if i < 2 {
					label = fmt.Sprintf("%-*s", col-5, label)
				}
				fmt.Fprintf(&out, "%s %s", d.key(fmt.Sprint(g.first+row)), label)
			}
			out.WriteByte('\n')
		}
	} else {
		for _, g := range groups {
			fmt.Fprintln(&out, d.paint("1", g.title))
			for j, label := range g.labels {
				fmt.Fprintf(&out, "%s %s", d.key(fmt.Sprint(g.first+j)), label)
				if d.width >= 56 && j%2 == 0 && j+1 < len(g.labels) {
					out.WriteString(strings.Repeat(" ", d.width/2-5-len(label)))
				} else {
					out.WriteByte('\n')
				}
			}
		}
	}
	return out.String()
}

// Keep the menu visible on short terminals. Every node remains reachable.
func (d dashboard) render(nodes []localNode, active bool, panel string, page int) (string, int, int) {
	var out strings.Builder
	title := d.paint("1;36", "XMPlus") + "  " + d.paint("1", "Node manager")
	if d.width >= len(version)+23 {
		fmt.Fprintf(&out, "%s%*s%s\n", title, d.width-20-len(version), "", d.paint("2", version))
	} else {
		fmt.Fprintln(&out, title)
		fmt.Fprintln(&out, d.paint("2", version))
	}
	fmt.Fprintln(&out, d.rule())
	ready := 0
	for _, n := range nodes {
		if n.state == "Ready" {
			ready++
		}
	}
	service := "Inactive"
	if active {
		service = "Running"
	}
	fmt.Fprintf(&out, "Service  %s", d.state(service))
	if d.width >= 52 {
		out.WriteString("     ")
	} else {
		out.WriteByte('\n')
	}
	fmt.Fprintf(&out, "Nodes  %d/%d ready", ready, len(nodes))
	if d.width >= 68 && len(nodes) > 0 {
		filled := ready * 16 / len(nodes)
		fmt.Fprintf(&out, "  %s%s", d.paint("32", strings.Repeat("#", filled)), d.paint("2", strings.Repeat("-", 16-filled)))
	}
	out.WriteByte('\n')
	// Do not allow terminal control characters from the panel configuration.
	panel = strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '?'
		}
		return r
	}, panel)
	if len(panel) > d.width-9 && d.width > 12 {
		panel = panel[:d.width-12] + "..."
	}
	fmt.Fprintln(&out, "Panel    "+panel)
	fmt.Fprintln(&out, d.rule())
	actions := d.actions()
	cols := max(1, d.width/36)
	rows := max(1, min(6, d.height-strings.Count(out.String(), "\n")-strings.Count(actions, "\n")-8))
	size := cols * rows
	pages := max(1, (len(nodes)+size-1)/size)
	page = max(0, min(page, pages-1))
	start := page * size
	end := min(len(nodes), start+size)
	if len(nodes) == 0 {
		if panel == "Not configured" || panel == "Invalid settings" {
			fmt.Fprintln(&out, "Select [1] to configure panel.")
		} else {
			fmt.Fprintln(&out, "Select [2] to add nodes.")
		}
	} else {
		fmt.Fprint(&out, d.paint("1", "LOCAL NODES"))
		if pages > 1 {
			fmt.Fprintf(&out, "  %d/%d", page+1, pages)
		}
		out.WriteByte('\n')
		for j, n := range nodes[start:end] {
			label := fmt.Sprintf("#%-10d  ", n.id)
			if d.width < 35 {
				label = fmt.Sprintf("#%d ", n.id)
			}
			state := n.state
			if len(label)+len(state) > d.width {
				switch state {
				case "Invalid configuration":
					state = "Invalid config"
				case "Legacy or unmanaged":
					state = "Unmanaged"
				}
			}
			out.WriteString(label + d.state(state))
			if (j+1)%cols == 0 || start+j+1 == end {
				out.WriteByte('\n')
			} else {
				out.WriteString(strings.Repeat(" ", d.width/cols-len(label)-len(n.state)))
			}
		}
		if pages > 1 {
			fmt.Fprintln(&out, d.key("p")+" Previous  "+d.key("n")+" Next")
		}
	}
	fmt.Fprintln(&out, d.rule())
	out.WriteString(actions)
	fmt.Fprintln(&out, d.rule())
	fmt.Fprintln(&out, d.key("r")+" Refresh    "+d.key("0")+" Exit")
	return out.String(), page, pages
}
