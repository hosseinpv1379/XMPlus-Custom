package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/XMPlusDev/XMPlus/service/controller"
)

func addNodes(args []string, add func(string) error) error {
	ids := strings.FieldsFunc(strings.Join(args, " "), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(ids) == 0 {
		return errors.New("enter at least one node ID")
	}
	seen := map[string]bool{}
	added, failed := 0, 0
	for _, id := range ids {
		if _, err := nodeNumber(id); err != nil {
			fmt.Printf("[Failed] Invalid node ID %q\n", id)
			failed++
			continue
		}
		if seen[id] {
			fmt.Println("[Skipped] Duplicate node", id)
			continue
		}
		seen[id] = true
		if err := add(id); err != nil {
			fmt.Printf("[Failed] Node %s: %v\n", id, err)
			failed++
			continue
		}
		fmt.Println("[OK] Node", id, "added")
		added++
	}
	fmt.Printf("%d added, %d failed, %d skipped\n", added, failed, len(ids)-added-failed)
	if failed > 0 {
		return errors.New("some nodes failed; successful nodes were kept")
	}
	return nil
}

func panelStatus() string {
	if !regular(nodeHome + "/.panel.json") {
		return "Not configured"
	}
	raw, err := os.ReadFile(nodeHome + "/.panel.json")
	var panel struct{ Origin, Key string }
	if err != nil || json.Unmarshal(raw, &panel) != nil || panel.Key == "" {
		return "Invalid settings"
	}
	if _, err := panelSetup(panel.Origin, "1"); err != nil {
		return "Invalid settings"
	}
	return panel.Origin
}

func maintenance(action string) error {
	lock, e := os.OpenFile(nodeHome+"/.fleet.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("fleet operation in progress")
	}
	if action == "geo" {
		if err := controller.InstallGeoDefaults(nodeHome); err != nil {
			return err
		}
		fmt.Println("Host GeoIP and GeoSite updated. Existing nodes keep their own data. Use the panel to update live nodes.")
		return nil
	}
	helper := nodeHome + "/host.py"
	data, err := os.ReadFile(helper)
	if err != nil || !strings.Contains(string(data), "def bootstrap()") {
		return errors.New("run the latest GitHub installer to upgrade the host helper")
	}
	return localCommand("/usr/bin/python3", "-I", helper, action)
}

func showConfiguration(nodes []localNode) {
	fmt.Println("Panel:", panelStatus())
	fmt.Println("Configuration:", nodeHome+"/config.yml")
	fmt.Println("Edit the YAML as root. Restart affected nodes to apply changes.")
	for _, n := range nodes {
		if n.shared {
			fmt.Printf("Node %d   %s   Nodes > ApiConfig > NodeID %d\n", n.id, n.state, n.id)
		} else {
			fmt.Printf("Node %d   %s   %s/%d/config.yml\n", n.id, n.state, nodeHome, n.id)
		}
	}
	fmt.Println("Credentials hidden. Configure protocols and listening ports in the panel.")
}
