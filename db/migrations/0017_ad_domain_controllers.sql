-- Active Directory domain controllers found by host collector agents. An agent
-- that finds a directory port open on a host it was allowed to scan queries the
-- host's RootDSE anonymously; when the answer is from an AD domain controller the
-- server records it here, with the facts the RootDSE states. A DC that DNS
-- advertises for a discovered domain (_ldap._tcp.dc._msdcs.<domain>) but that the
-- agent did not query is recorded with source 'dns-srv' and no RootDSE facts.
-- Only hosts inside the task's scope are ever recorded.

CREATE TABLE IF NOT EXISTS ad_domain_controllers (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    agent_id        BIGINT REFERENCES host_agents(id) ON DELETE SET NULL, -- the agent that last reported it
    ip              TEXT NOT NULL,
    port            INTEGER NOT NULL,                  -- the directory port the facts came from
    source          TEXT NOT NULL CHECK (source IN ('rootdse','dns-srv')),
    advertised      BOOLEAN NOT NULL DEFAULT FALSE,    -- listed in the domain's DC SRV records
    dns_host_name   TEXT NOT NULL DEFAULT '',
    domain          TEXT NOT NULL DEFAULT '',          -- DNS form of defaultNamingContext
    forest          TEXT NOT NULL DEFAULT '',          -- DNS form of rootDomainNamingContext
    site            TEXT NOT NULL DEFAULT '',          -- AD site, from serverName
    domain_level    INTEGER,                           -- domainFunctionality
    forest_level    INTEGER,                           -- forestFunctionality
    dc_level        INTEGER,                           -- domainControllerFunctionality
    global_catalog  BOOLEAN,                           -- isGlobalCatalogReady
    root_dse        JSONB NOT NULL DEFAULT '{}'::jsonb, -- the RootDSE attributes as reported
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, ip)
);
CREATE INDEX IF NOT EXISTS ad_domain_controllers_task_idx ON ad_domain_controllers(task_id);
