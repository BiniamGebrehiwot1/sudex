package db

import (
	"encoding/json"
	"errors"
	"time"
)

// Active Directory domain controllers found by host collector agents (PR4).
// The server decides what a reported RootDSE means and stores one row per
// (task, ip); see migration 0017.

// ADController is one domain controller recorded for a task.
type ADController struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	AgentID       *int64          `json:"agent_id,omitempty"`
	IP            string          `json:"ip"`
	Port          int             `json:"port"`
	Source        string          `json:"source"` // rootdse | dns-srv
	Advertised    bool            `json:"advertised"`
	DNSHostName   string          `json:"dns_host_name"`
	Domain        string          `json:"domain"`
	Forest        string          `json:"forest"`
	Site          string          `json:"site"`
	DomainLevel   *int            `json:"domain_level,omitempty"`
	ForestLevel   *int            `json:"forest_level,omitempty"`
	DCLevel       *int            `json:"dc_level,omitempty"`
	GlobalCatalog *bool           `json:"global_catalog,omitempty"`
	RootDSE       json.RawMessage `json:"root_dse"`
	FirstSeen     time.Time       `json:"first_seen"`
	LastSeen      time.Time       `json:"last_seen"`
}

const adControllerCols = `id, task_id, agent_id, ip, port, source, advertised, dns_host_name, domain,
	forest, site, domain_level, forest_level, dc_level, global_catalog, root_dse, first_seen, last_seen`

func scanADController(sc interface{ Scan(...any) error }) (ADController, error) {
	var c ADController
	var raw []byte
	if err := sc.Scan(&c.ID, &c.TaskID, &c.AgentID, &c.IP, &c.Port, &c.Source, &c.Advertised,
		&c.DNSHostName, &c.Domain, &c.Forest, &c.Site, &c.DomainLevel, &c.ForestLevel, &c.DCLevel,
		&c.GlobalCatalog, &raw, &c.FirstSeen, &c.LastSeen); err != nil {
		return ADController{}, err
	}
	c.RootDSE = json.RawMessage(raw)
	return c, nil
}

// UpsertADController records a domain controller for a task.
//
// A "rootdse" row carries the facts the DC stated about itself and replaces any
// earlier facts for that host. A "dns-srv" row only says DNS advertises the host
// as a DC: it never overwrites facts a RootDSE query already recorded, it only
// marks the host advertised and refreshes last_seen.
func (d *DB) UpsertADController(c ADController) (ADController, error) {
	if c.TaskID <= 0 || c.IP == "" {
		return ADController{}, errors.New("task id and ip are required")
	}
	if len(c.RootDSE) == 0 {
		c.RootDSE = json.RawMessage(`{}`)
	}
	var q string
	switch c.Source {
	case "rootdse":
		q = `
		INSERT INTO ad_domain_controllers (task_id, agent_id, ip, port, source, advertised, dns_host_name,
			domain, forest, site, domain_level, forest_level, dc_level, global_catalog, root_dse)
		VALUES ($1, $2, $3, $4, 'rootdse', $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (task_id, ip) DO UPDATE SET
			agent_id = EXCLUDED.agent_id, port = EXCLUDED.port, source = 'rootdse',
			advertised = ad_domain_controllers.advertised OR EXCLUDED.advertised,
			dns_host_name = EXCLUDED.dns_host_name, domain = EXCLUDED.domain, forest = EXCLUDED.forest,
			site = EXCLUDED.site, domain_level = EXCLUDED.domain_level, forest_level = EXCLUDED.forest_level,
			dc_level = EXCLUDED.dc_level, global_catalog = EXCLUDED.global_catalog,
			root_dse = EXCLUDED.root_dse, last_seen = now()
		RETURNING ` + adControllerCols
	case "dns-srv":
		c.Advertised = true
		q = `
		INSERT INTO ad_domain_controllers (task_id, agent_id, ip, port, source, advertised, dns_host_name,
			domain, forest, site, domain_level, forest_level, dc_level, global_catalog, root_dse)
		VALUES ($1, $2, $3, $4, 'dns-srv', $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (task_id, ip) DO UPDATE SET
			advertised = TRUE, last_seen = now(),
			dns_host_name = CASE WHEN ad_domain_controllers.dns_host_name = '' THEN EXCLUDED.dns_host_name
				ELSE ad_domain_controllers.dns_host_name END,
			domain = CASE WHEN ad_domain_controllers.domain = '' THEN EXCLUDED.domain
				ELSE ad_domain_controllers.domain END
		RETURNING ` + adControllerCols
	default:
		return ADController{}, errors.New("source must be rootdse or dns-srv")
	}
	return scanADController(d.QueryRow(q, c.TaskID, c.AgentID, c.IP, c.Port, c.Advertised, c.DNSHostName,
		c.Domain, c.Forest, c.Site, c.DomainLevel, c.ForestLevel, c.DCLevel, c.GlobalCatalog, []byte(c.RootDSE)))
}

// ListADControllers returns a task's domain controllers, grouped by domain and
// ordered by host name, then address.
func (d *DB) ListADControllers(taskID int64) ([]ADController, error) {
	rows, err := d.Query(`SELECT `+adControllerCols+` FROM ad_domain_controllers
		WHERE task_id = $1 ORDER BY domain, dns_host_name, ip`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ADController{}
	for rows.Next() {
		c, err := scanADController(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
