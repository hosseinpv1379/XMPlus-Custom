package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{Use: "worker ACTION ID", Hidden: true, Args: cobra.ExactArgs(2), RunE: func(_ *cobra.Command, args []string) error {
		id, err := nodeNumber(args[1])
		if err != nil {
			return err
		}
		return worker(args[0], int(id))
	}})
}

func worker(action string, id int) error {
	return controlWorker(filepath.Join(nodeHome, strconv.Itoa(id)), action)
}

func controlWorker(dir, action string) error {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return badHostConfig
	}
	marker := filepath.Join(dir, ".shared")
	switch action {
	case "restart":
		if err := controlWorker(dir, "stop"); err != nil {
			return err
		}
		return controlWorker(dir, "start")
	case "start":
		if !regular(marker) {
			f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			f.Close()
		}
	case "stop":
		if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
			return err
		}
	case "is-active":
	case "enable":
		return nil
	default:
		return errors.New("unknown worker operation")
	}
	for deadline := time.Now().Add(180 * time.Second); time.Now().Before(deadline); time.Sleep(150 * time.Millisecond) {
		running := regular(filepath.Join(dir, ".running"))
		if (action == "stop" && !running) || (action != "stop" && running && regular(filepath.Join(dir, ".ready"))) {
			return nil
		}
	}
	return errors.New("worker timeout, check journalctl -u XMPlus")
}

func runHost(home string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return supervise(ctx, home, exe)
}

type childProcess struct {
	cmd  *exec.Cmd
	done chan error
}

func (c childProcess) stop() {
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(15 * time.Second):
		_ = c.cmd.Process.Kill()
		<-c.done
	}
}

func clearState(dir string) {
	os.Remove(filepath.Join(dir, ".ready"))
	os.Remove(filepath.Join(dir, ".running"))
}

func startChild(dir, exe string, panel panelSettings) (childProcess, error) {
	var child childProcess
	node, err := registration(dir)
	if err != nil || node["ApiConfig"].(map[string]any)["ApiHost"] != panel.Origin {
		return child, badHostConfig
	}
	clearState(dir)
	if err := os.WriteFile(filepath.Join(dir, ".running"), nil, 0600); err != nil {
		return child, err
	}
	// A concurrent stop may have removed the marker before .running appeared.
	if !regular(filepath.Join(dir, ".shared")) {
		return child, errors.New("node disabled")
	}
	cmd := exec.Command(exe, "--config", filepath.Join(dir, "config.yml"))
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, os.Stdout, os.Stderr
	cmd.Env = append(cmd.Environ(), "NOTIFY_SOCKET=", "XMPLUS_SHARED=1", "XMPLUS_ORIGIN="+panel.Origin, "XMPLUS_PANEL_KEY="+panel.Key)
	if err := cmd.Start(); err != nil {
		return child, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return childProcess{cmd, done}, nil
}

func supervise(ctx context.Context, home, exe string) error {
	lock, err := os.OpenFile(filepath.Join(home, ".supervisor.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("XMPlus is already running. Stop XMPlus.service before starting manually")
	}
	panel, err := readPanel(home)
	if err != nil {
		return err
	}
	if err = syncHost(home); err != nil {
		return err
	}
	children := map[string]childProcess{}
	retry := map[string]time.Time{}
	defer func() {
		for _, c := range children {
			_ = c.cmd.Process.Signal(syscall.SIGTERM)
		}
		for dir, c := range children {
			c.stop()
			clearState(dir)
		}
	}()
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	notified, first := false, true
	for {
		entries, err := os.ReadDir(home)
		if err != nil {
			return err
		}
		enabled := map[string]bool{}
		for _, d := range entries {
			if !d.IsDir() {
				continue
			}
			if _, err := nodeNumber(d.Name()); err != nil {
				continue
			}
			dir := filepath.Join(home, d.Name())
			if first {
				clearState(dir)
			}
			if regular(filepath.Join(dir, ".shared")) {
				enabled[dir] = true
			}
		}
		first = false
		for dir, c := range children {
			if enabled[dir] {
				select {
				case err := <-c.done:
					fmt.Fprintf(os.Stderr, "Node %s exited (%v), retrying in 3 seconds\n", filepath.Base(dir), err)
					retry[dir] = time.Now().Add(3 * time.Second)
				default:
					continue
				}
			} else {
				c.stop()
			}
			clearState(dir)
			delete(children, dir)
		}
		ready := len(enabled) == 0
		for dir := range enabled {
			if _, ok := children[dir]; ok {
				ready = ready || regular(filepath.Join(dir, ".ready"))
				continue
			}
			if time.Now().Before(retry[dir]) {
				continue
			}
			c, err := startChild(dir, exe, panel)
			if err != nil {
				clearState(dir)
				fmt.Fprintf(os.Stderr, "Cannot start node %s: %v\n", filepath.Base(dir), err)
				retry[dir] = time.Now().Add(15 * time.Second)
				continue
			}
			children[dir] = c
			delete(retry, dir)
		}
		if ready && !notified {
			if err := notifyReady(); err != nil {
				return err
			}
			notified = true
			fmt.Printf("XMPlus supervisor ready (%d enabled nodes)\n", len(enabled))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
