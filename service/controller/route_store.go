package controller

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/XMPlusDev/XMPlus/api"
)

// The commit record keeps a recovery copy for crashes between the two renames.
// It is private because outbound settings may contain credentials.
type routeRecord struct {
	Node     int             `json:"node"`
	Origin   string          `json:"origin"`
	Binding  string          `json:"binding"`
	Revision int64           `json:"revision"`
	Policy   json.RawMessage `json:"policy"`
}

const routeCommit = ".routing.json"

func (c *Controller) routeBinding() string {
	if api.Reference(c.clientInfo.Key) {
		return api.Binding(c.clientInfo.Key)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s", c.clientInfo.NodeID, c.clientInfo.APIHost, c.config.RoutingToken))))
}

func (c *Controller) routeDirectory() string {
	dir := fmt.Sprintf("/etc/XMPlus/%d", c.clientInfo.NodeID)
	wd, _ := os.Getwd()
	if wd == dir && api.Managed(c.clientInfo.Key) {
		return dir
	}
	return ""
}

func routeFiles(raw json.RawMessage) (map[string][]byte, error) {
	var doc struct{ Outbounds, Routing json.RawMessage }
	if json.Unmarshal(raw, &doc) != nil || len(doc.Outbounds) == 0 || doc.Outbounds[0] != '[' || len(doc.Routing) == 0 || doc.Routing[0] != '{' {
		return nil, errors.New("invalid routing files")
	}
	files := map[string][]byte{}
	for name, data := range map[string]json.RawMessage{"outbound.json": doc.Outbounds, "route.json": doc.Routing} {
		var b bytes.Buffer
		if err := json.Indent(&b, data, "", "  "); err != nil {
			return nil, err
		}
		b.WriteByte('\n')
		files[name] = b.Bytes()
	}
	return files, nil
}

func privateRouteFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".route-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (c *Controller) readRoutes() (routeRecord, error) {
	var rec routeRecord
	path := filepath.Join(c.panel.dir, routeCommit)
	st, err := os.Lstat(path)
	if err != nil {
		return rec, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 8<<20 {
		return rec, errors.New("invalid routing record")
	}
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &rec) != nil || rec.Revision < 0 || rec.Node != c.clientInfo.NodeID || rec.Origin != c.clientInfo.APIHost || len(rec.Binding) != 64 {
		return rec, errors.New("unrecognized routing record")
	}
	return rec, nil
}

// Never adopt unrelated files or follow links. The panel owns both files
// after reserving both names in the private node directory.
func checkRoutePair(dir string, files map[string][]byte, owned bool) error {
	for name := range files {
		st, err := os.Lstat(filepath.Join(dir, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !owned || !st.Mode().IsRegular() {
			return errors.New("routing file conflict")
		}
	}
	return nil
}
func writeRoutePair(dir string, files map[string][]byte) error {
	if err := checkRoutePair(dir, files, true); err != nil {
		return err
	}
	for name, data := range files {
		path := filepath.Join(dir, name)
		if st, err := os.Lstat(path); err == nil && st.Mode().Perm() == 0600 && st.Size() == int64(len(data)) {
			if current, e := os.ReadFile(path); e == nil && bytes.Equal(current, data) {
				continue
			}
		}
		if err := privateRouteFile(path, data); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) saveRoutes(revision int64, raw json.RawMessage) error {
	dir := c.panel.dir
	if dir == "" {
		return nil
	}
	previous, err := c.readRoutes()
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	owned := err == nil
	files, err := routeFiles(raw)
	if err != nil {
		return err
	}
	rec := routeRecord{Node: c.clientInfo.NodeID, Origin: c.clientInfo.APIHost, Binding: c.routeBinding()}
	committed := rec
	committed.Revision, committed.Policy = revision, raw
	data, err := json.Marshal(committed)
	if err != nil {
		return err
	}
	if !owned {
		// Reserve empty paths before the first rename. A retry can complete a
		// first installation interrupted before its revision was committed.
		if err = checkRoutePair(dir, files, false); err != nil {
			return err
		}
		initial, _ := json.Marshal(rec)
		if err = privateRouteFile(filepath.Join(dir, routeCommit), initial); err != nil {
			return err
		}
	}
	if err = writeRoutePair(dir, files); err == nil {
		err = privateRouteFile(filepath.Join(dir, routeCommit), data)
	}
	if err != nil && owned {
		if old, e := routeFiles(previous.Policy); e == nil {
			_ = writeRoutePair(dir, old)
		}
	}
	if err == nil {
		if f, e := os.Open(dir); e == nil {
			_ = f.Sync()
			f.Close()
		}
	}
	return err
}

func (c *Controller) restoreRoutes() error {
	if c.panel.dir == "" {
		return nil
	}
	rec, err := c.readRoutes()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if rec.Binding != c.routeBinding() {
		return errors.New("routing credential changed, waiting for panel sync")
	}
	if rec.Revision == 0 {
		return nil
	}
	files, err := routeFiles(rec.Policy)
	if err != nil {
		return err
	}
	if err = writeRoutePair(c.panel.dir, files); err != nil {
		return err
	}
	g, err := c.compileRoutes(rec.Policy)
	if err != nil {
		return err
	}
	c.publishRoutes(g, rec.Revision, false)
	return nil
}
