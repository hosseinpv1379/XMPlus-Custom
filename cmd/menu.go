package cmd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/XMPlusDev/XMPlus/api"

	"github.com/spf13/cobra"
)

const nodeHome = "/etc/XMPlus"
const sharedBinary = "/usr/local/bin/XMPlus"

func init() {
	rootCmd.AddCommand(&cobra.Command{Use: "menu", Short: "Manage local XMPlus nodes and services", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error { return terminalMenu() }})
	rootCmd.AddCommand(&cobra.Command{Use: "nodes", Short: "List local node IDs and status", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(c *cobra.Command, _ []string) error {
		_, err := showNodes(nodeHome, c.OutOrStdout())
		return err
	}})
}

// Create the lowercase entry point on upgrades too. Never replace an existing file.
func linkMenu(binary string) error {
	link := filepath.Join(filepath.Dir(binary), "xmplus")
	if err := os.Symlink(binary, link); err != nil {
		if target, e := os.Readlink(link); e == nil && target == binary {
			return nil
		}
		return err
	}
	return nil
}

type localNode struct {
	id     int
	origin string
	shared bool
	state  string
}

func regular(path string) bool {
	st, e := os.Lstat(path)
	return e == nil && st.Mode().IsRegular()
}

func serviceActive() bool {
	// Foreground supervisors serve the same management operations as systemd.
	if f, err := os.Open(nodeHome + "/.supervisor.lock"); err == nil {
		busy := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) == syscall.EWOULDBLOCK
		f.Close()
		if busy {
			return true
		}
	}
	return exec.Command("systemctl", "is-active", "--quiet", "XMPlus.service").Run() == nil
}

func readNodes(home string, active bool) ([]localNode, error) {
	dirs, err := os.ReadDir(home)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var nodes []localNode
	for _, d := range dirs {
		id, e := strconv.ParseInt(d.Name(), 10, 32)
		if e != nil || id < 1 || !d.IsDir() || strconv.FormatInt(id, 10) != d.Name() {
			continue
		}
		folder := filepath.Join(home, d.Name())
		has := func(file string) bool { return regular(filepath.Join(folder, file)) }
		n := localNode{id: int(id), state: "Invalid configuration"}
		var doc struct {
			Nodes []struct {
				ApiConfig struct {
					NodeID                          int
					ApiHost, ApiKey, RegistrationID string
				}
			}
		}
		if has("config.yml") {
			data, e := os.ReadFile(filepath.Join(folder, "config.yml"))
			if e == nil && json.Unmarshal(data, &doc) == nil && len(doc.Nodes) == 1 {
				a := doc.Nodes[0].ApiConfig
				token, ok := strings.CutPrefix(a.ApiKey, "xm3_")
				if a.ApiKey == "" && api.Reference(a.RegistrationID) {
					token, ok = a.RegistrationID[4:], true
				}
				if _, e := newSetup(a.ApiHost, d.Name(), token); ok && e == nil && a.NodeID == n.id {
					n.origin = a.ApiHost
					n.state = "Legacy or unmanaged"
					if has(".shared") {
						n.shared = true
						n.state = "Inactive"
						if active && has(".running") {
							n.state = "Starting"
							if has(".ready") {
								n.state = "Ready"
							}
						}
					}
				}
			}
		}
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].id < nodes[j].id })
	return nodes, nil
}

func showNodes(home string, out io.Writer) ([]localNode, error) {
	nodes, err := readNodes(home, home != nodeHome || serviceActive())
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(out, "\nLocal nodes\nID         Status")
	for _, n := range nodes {
		fmt.Fprintf(out, "%-10d %s\n", n.id, n.state)
	}
	if len(nodes) == 0 {
		fmt.Fprintln(out, "No local nodes found.")
	}
	return nodes, nil
}

func localCommand(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

func manageLocal(origin, id, mode, panelKey string) error {
	lock, e := os.OpenFile(nodeHome+"/.fleet.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("fleet operation in progress, retry shortly")
	}
	if (mode == "restart" || mode == "remove") && !serviceActive() {
		return errors.New("start the shared service first")
	}
	s, err := panelSetup(origin, id)
	if err != nil {
		return err
	}
	s.shared = true
	switch mode {
	case "restart":
		return worker("restart", s.id)
	case "auto":
		if !serviceActive() {
			if err := systemctl("enable", "--now", "XMPlus.service"); err != nil {
				return err
			}
		}
		s.token, err = s.enrollment(panelKey)
		if err != nil {
			return err
		}
		return s.install()
	case "remove":
		lock, err := os.OpenFile(filepath.Join(s.dir, ".apply.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			return err
		}
		node, err := registration(s.dir)
		if err != nil {
			return err
		}
		key := node["ApiConfig"].(map[string]any)["RegistrationID"].(string)
		s.token = api.Binding(key)
		return s.detach()
	}
	return errors.New("unknown node operation")
}

func menuAction(choice string, nodes []localNode, ask func(string) string) error {
	switch choice {
	case "1":
		return maintenance("configure", ask)
	case "2":
		ids := ask("Unassigned node IDs (comma or space separated): ")
		if ask("Add these nodes to this VPS? [y/N] ") != "y" {
			return nil
		}
		return addNodes([]string{ids}, enrollNode)
	case "3":
		action := ask("1 Restart node   2 Remove from VPS   0 Back: ")
		if action == "0" {
			return nil
		}
		if action != "1" && action != "2" {
			return errors.New("unknown action")
		}
		id := ask("Node ID: ")
		for _, n := range nodes {
			if strconv.Itoa(n.id) != id {
				continue
			}
			if !n.shared {
				return errors.New("select a managed node")
			}
			if action == "1" {
				return manageLocal(n.origin, id, "restart", "")
			}
			if ask("Enter the node ID again to confirm removal: ") != id {
				return errors.New("removal cancelled")
			}
			if err := manageLocal(n.origin, id, "remove", ""); err != nil {
				return err
			}
			return syncHost(nodeHome)
		}
		return errors.New("unknown local node")
	case "4":
		showConfiguration(nodes)
		return nil
	case "5", "6", "7":
		op := map[string]string{"5": "start", "6": "stop", "7": "restart"}[choice]
		if op != "stop" && !regular(nodeHome+"/.panel.json") {
			return errors.New("configure the panel first")
		}
		if op != "start" && ask(op+" ALL nodes? [y/N] ") != "y" {
			return nil
		}
		return localCommand("systemctl", op, "XMPlus.service")
	case "8":
		return localCommand("systemctl", "--no-pager", "status", "XMPlus.service")
	case "9":
		return localCommand("journalctl", "--no-pager", "-u", "XMPlus.service", "-n", "50")
	case "10":
		if ask("Update backend and restart active nodes? [y/N] ") != "y" {
			return nil
		}
		if err := maintenance("update", ask); err != nil {
			return err
		}
		return syscall.Exec(sharedBinary, []string{sharedBinary, "menu"}, os.Environ())
	case "11":
		return maintenance("geo", ask)
	case "12":
		return maintenance("backup", ask)
	case "13":
		tool := ask("1 X25519   2 VLESS keys   3 WARP   4 Help   0 Back: ")
		if tool == "0" {
			return nil
		}
		sub := map[string]string{"1": "x25519", "2": "vlessenc", "3": "warp", "4": "--help"}[tool]
		if sub == "" {
			return errors.New("unknown tool")
		}
		if sub == "warp" && ask("Register a new WARP account? [y/N] ") != "y" {
			return nil
		}
		return localCommand(sharedBinary, sub)
	case "r":
		return nil
	default:
		return errors.New("unknown selection")
	}
}

func terminalMenu() error {
	if os.Geteuid() != 0 {
		return errors.New("run sudo xmplus to manage this host")
	}
	tty, e := os.Open("/dev/tty")
	if e != nil {
		return errors.New("an interactive terminal is required; use xmplus nodes for a list")
	}
	defer tty.Close()
	scan := bufio.NewScanner(tty)
	ask := func(prompt string) string {
		fmt.Print(prompt)
		if !scan.Scan() {
			return ""
		}
		return strings.TrimSpace(scan.Text())
	}
	page := 0
	redraw := false
	for {
		d := terminalDashboard()
		active := serviceActive()
		nodes, err := readNodes(nodeHome, active)
		if err != nil {
			return err
		}
		view, current, pages := d.render(nodes, active, panelStatus(), page)
		if redraw && d.interactive {
			fmt.Print("\033[2J\033[H")
		} else {
			fmt.Println()
		}
		fmt.Print(view)
		choice := strings.ToLower(ask(d.paint("1;36", "Select > ")))
		if choice == "" || choice == "0" {
			return scan.Err()
		}
		page = current
		redraw = true
		if choice == "r" {
			continue
		}
		if pages > 1 && (choice == "n" || choice == "p") {
			if choice == "n" {
				page = (page + 1) % pages
			} else {
				page = (page + pages - 1) % pages
			}
			continue
		}
		redraw = false
		if err := menuAction(choice, nodes, ask); err != nil {
			fmt.Fprintln(os.Stderr, d.paint("1;31", "Operation failed:"), err)
		}
	}
}
