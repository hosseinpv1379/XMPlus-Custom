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
	return exec.Command("systemctl", "is-active", "--quiet", "XMPlus.service").Run() == nil
}

func showNodes(home string, out io.Writer) ([]localNode, error) {
	active := home != nodeHome || serviceActive()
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
					NodeID          int
					ApiHost, ApiKey string
				}
			}
		}
		if has("config.yml") {
			data, e := os.ReadFile(filepath.Join(folder, "config.yml"))
			if e == nil && json.Unmarshal(data, &doc) == nil && len(doc.Nodes) == 1 {
				api := doc.Nodes[0].ApiConfig
				token, ok := strings.CutPrefix(api.ApiKey, "xm3_")
				if _, e := newSetup(api.ApiHost, d.Name(), token); ok && e == nil && api.NodeID == n.id {
					n.origin = api.ApiHost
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
	if mode == "restart" {
		return localCommand("/usr/bin/python3", "-I", nodeHome+"/host.py", "worker", "restart", id)
	}
	token := ""
	if mode == "auto" {
		s, err := panelSetup(origin, id)
		if err != nil {
			return err
		}
		token, err = s.enrollment(panelKey)
		if err != nil {
			return err
		}
	}
	c := exec.Command("/usr/bin/python3", "-I", nodeHome+"/host.py", origin, id, mode)
	c.Stdin = strings.NewReader(token + "\n")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

func menuAction(choice string, nodes []localNode, ask func(string) string) error {
	switch choice {
	case "1":
		id := ask("Unassigned panel node ID: ")
		if ask("Add this node to the current VPS? [y/N] ") != "y" {
			return nil
		}
		return enrollNode(id)
	case "2", "3":
		id := ask("Node ID: ")
		for _, n := range nodes {
			if strconv.Itoa(n.id) != id {
				continue
			}
			if !n.shared {
				return errors.New("select a valid shared node; migrate legacy nodes from the panel first")
			}
			if choice == "3" {
				return manageLocal(n.origin, id, "restart", "")
			}
			// The installed helper requires typing the ID again and backs up the config.
			return manageLocal(n.origin, id, "remove", "")
		}
		return errors.New("unknown local node")
	case "4", "5", "6":
		op := map[string]string{"4": "start", "5": "stop", "6": "restart"}[choice]
		if choice != "4" && ask(op+" ALL nodes? [y/N] ") != "y" {
			return nil
		}
		return localCommand("systemctl", op, "XMPlus.service")
	case "7":
		return localCommand("systemctl", "--no-pager", "status", "XMPlus.service")
	case "8":
		return localCommand("journalctl", "--no-pager", "-u", "XMPlus.service", "-n", "50")
	case "9", "10", "11", "12":
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		sub := map[string]string{"9": "x25519", "10": "vlessenc", "11": "warp", "12": "--help"}[choice]
		if choice == "11" && ask("Register a new WARP account? [y/N] ") != "y" {
			return nil
		}
		return localCommand(exe, sub)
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
	for {
		showVersion()
		nodes, e := showNodes(nodeHome, os.Stdout)
		if e != nil {
			return e
		}
		fmt.Println(`
Nodes                         Shared service
 1  Add node                   4  Start all
 2  Remove node from VPS       5  Stop all
 3  Restart one node           6  Restart all
                               7  Service status
Tools                          8  Recent logs
 9  Generate X25519 keys      11  Create WARP account
10  Generate VLESS keys       12  Command help

 r  Refresh                    0  Exit`)
		choice := ask("Select: ")
		if choice == "0" || choice == "" {
			return scan.Err()
		}
		if e := menuAction(choice, nodes, ask); e != nil {
			fmt.Fprintln(os.Stderr, "Operation failed:", e)
		}
	}
}
