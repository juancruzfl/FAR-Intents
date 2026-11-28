// Constants
CREATE CONSTRAINT asset_name IF NOT EXISTS FOR (a:Asset) REQUIRE a.name IS UNIQUE;
CREATE CONSTRAINT zone_name IF NOT EXISTS FOR (z:Zone) REQUIRE z.name IS UNIQUE;
CREATE CONSTRAINT account_name IF NOT EXISTS FOR (a:Account) REQUIRE a.name IS UNIQUE;
CREATE CONSTRAINT data_name IF NOT EXISTS FOR (d:Data) REQUIRE d.name IS UNIQUE;
CREATE CONSTRAINT software_id IF NOT EXISTS FOR (s:Software) REQUIRE (s.name, s.version) IS UNIQUE;
CREATE CONSTRAINT cve_id IF NOT EXISTS FOR (v:CVE) REQUIRE v.id IS UNIQUE;

// Zone creations
MERGE (:Zone {name: "BLE Range"})
MERGE (:Zone {name: "Home LAN"})
MERGE (:Zone {name: "Internet"})
MERGE (:Zone {name: "Cloud VPC"})
MERGE (:Zone {name: "Physical Access"});

// General node(s) creation
MERGE (w:Asset:Device {name: "Vitalink Wearable"}) SET w.type = "wearable", w.pairing = "just_works", w.firmware_signed = false, w.debug_port = "UART";
MERGE (a:Asset:Service {name: "Mobile App"}) SET a.type = "app", a.input_validation = "none", a.cert_pinning = false;
MERGE (r:Asset:Device {name: "Router"}) SET r.type = "router", r.remote_admin = true;
MERGE (c:Asset:Service {name: "Cloud Backend"}) SET c.type = "server", c.internet_facing = true, c.input_validation = "partial";
MERGE (d:Asset:Service {name: "Web Dashboard"}) SET d.type = "web", d.internet_facing = true;
MERGE (s:Asset:DataStore {name: "Cloud Storage"}) SET s.type = "object_storage", s.public_read = false;

MERGE (:Account {name: "Backend Admin", privilege: "admin", kind: "user"});
MERGE (:Account {name: "Router Admin", privilege: "admin", kind: "user", default_password: true});
MERGE (:Account {name: "Dashboard User", privilege: "user", kind: "user"});
MERGE (:Account {name: "Storage Role", privilege: "read_write", kind: "iam_role"});
MERGE (:Account {name: "Storage Read Key", privilege: "read", kind: "api_key"});

// Asset zones 
MATCH (z:Zone {name: "BLE Range"}), (x:Asset {name: "Vitalink Wearable"}) 
MERGE (x)-[:IN_ZONE]->(z);

MATCH (z:Zone {name: "Home LAN"}), (x:Asset) WHERE x.name IN ["Mobile App", "Router"] 
MERGE (x)-[:IN_ZONE]->(z);

MATCH (z:Zone {name: "Cloud VPC"}), (x:Asset) WHERE x.name IN ["Cloud Backend", "Web Dashboard", "Cloud Storage"]
MERGE (x)-[:IN_ZONE]->(z);

// Software specific nodes
MERGE (:Software {name: "vitalink-fw", version: "1.2.0"});
MERGE (s:Software {name: "mbedtls", version: "2.16.0"}) SET s.cpe = "cpe:2.3:a:arm:mbed_tls:2.16.0:*:*:*:*:*:*:*";
MERGE (:Software {name: "vitalink-app", version: "3.4.1"});
MERGE (s:Software {name: "openwrt", version: "19.07.0"}) SET s.cpe = "cpe:2.3:o:openwrt:openwrt:19.07.0:*:*:*:*:*:*:*";
MERGE (:Software {name: "vitalink-api", version: "2.0.0"});
MERGE (s:Software {name: "log4j", version: "2.14.1"}) SET s.cpe = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*";
MERGE (s:Software {name: "linux_kernel", version: "5.4.0"}) SET s.cpe = "cpe:2.3:o:linux:linux_kernel:5.4.0:*:*:*:*:*:*:*";
MERGE (s:Software {name: "jquery", version: "3.4.1"}) SET s.cpe = "cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*";

// Software dependacies
MATCH (x:Asset {name: "Vitalink Wearable"}), (fw:Software {name: "vitalink-fw", version: "1.2.0"}), (tls:Software {name: "mbedtls", version: "2.16.0"})
MERGE (x)-[:RUNS]->(fw)
MERGE (fw)-[:DEPENDS_ON]->(tls);

MATCH (x:Asset {name: "Mobile App"}), (sw:Software {name: "vitalink-app", version: "3.4.1"})
MERGE (x)-[:RUNS]->(sw);

MATCH (x:Asset {name: "Router"}), (sw:Software {name: "openwrt", version: "19.07.0"})
MERGE (x)-[:RUNS]->(sw);

MATCH (x:Asset {name: "Cloud Backend"}), (api:Software {name: "vitalink-api", version: "2.0.0"}), (log:Software {name: "log4j", version: "2.14.1"}), (os:Software {name: "linux_kernel", version: "5.4.0"})
MERGE (x)-[:RUNS]->(api)
MERGE (x)-[:RUNS]->(os)
MERGE (api)-[:DEPENDS_ON]->(log);

MATCH (x:Asset {name: "Web Dashboard"}), (jq:Software {name: "jquery", version: "3.4.1"})
MERGE (x)-[:DEPENDS_ON]->(jq);

// Network connections
MATCH (z:Zone {name: "BLE Range"}), (x:Asset {name: "Vitalink Wearable"})
MERGE (z)-[:CONNECTS_TO {protocol: "BLE", encrypted: false, authenticated: false}]->(x);

MATCH (z:Zone {name: "Physical Access"}), (x:Asset {name: "Vitalink Wearable"})
MERGE (z)-[:CONNECTS_TO {protocol: "UART", encrypted: false, authenticated: false}]->(x);

MATCH (a:Asset {name: "Mobile App"}), (w:Asset {name: "Vitalink Wearable"})
MERGE (a)-[:CONNECTS_TO {protocol: "BLE", encrypted: false, authenticated: false}]->(w);

MATCH (z:Zone {name: "Home LAN"}), (r:Asset {name: "Router"})
MERGE (z)-[:CONNECTS_TO {protocol: "HTTP", port: 80, encrypted: false, authenticated: true}]->(r);

MATCH (z:Zone {name: "Internet"}), (r:Asset {name: "Router"})
MERGE (z)-[:CONNECTS_TO {protocol: "HTTP", port: 8080, encrypted: false, authenticated: true}]->(r);

MATCH (a:Asset {name: "Mobile App"}), (c:Asset {name: "Cloud Backend"})
MERGE (a)-[:CONNECTS_TO {protocol: "HTTPS", port: 443, encrypted: true, authenticated: true, via: "Router"}]->(c);

MATCH (z:Zone {name: "Internet"}), (x:Asset) WHERE x.name IN ["Cloud Backend", "Web Dashboard"]
MERGE (z)-[:CONNECTS_TO {protocol: "HTTPS", port: 443, encrypted: true, authenticated: false}]->(x);

MATCH (d:Asset {name: "Web Dashboard"}), (c:Asset {name: "Cloud Backend"})
MERGE (d)-[:CONNECTS_TO {protocol: "HTTPS", port: 443, encrypted: true, authenticated: true}]->(c);

MATCH (c:Asset {name: "Cloud Backend"}), (s:Asset {name: "Cloud Storage"})
MERGE (c)-[:CONNECTS_TO {protocol: "HTTPS", port: 443, encrypted: true, authenticated: true}]->(s);

MATCH (d:Asset {name: "Web Dashboard"}), (s:Asset {name: "Cloud Storage"})
MERGE (d)-[:CONNECTS_TO {protocol: "HTTPS", port: 443, encrypted: true, authenticated: true}]->(s);

// Network traffic: inflows and outflows
MATCH (w:Asset {name: "Vitalink Wearable"}), (a:Asset {name: "Mobile App"})
MERGE (w)-[:SENDS_DATA {payload: "heart_rate", encrypted: false}]->(a);

MATCH (a:Asset {name: "Mobile App"}), (c:Asset {name: "Cloud Backend"})
MERGE (a)-[:SENDS_DATA {payload: "health_readings", role: "request", encrypted: true}]->(c)
MERGE (c)-[:SENDS_DATA {payload: "config_and_alerts", role: "response", encrypted: true}]->(a);

MATCH (c:Asset {name: "Cloud Backend"}), (s:Asset {name: "Cloud Storage"})
MERGE (c)-[:SENDS_DATA {payload: "health_records", role: "write", encrypted: true}]->(s)
MERGE (s)-[:SENDS_DATA {payload: "health_records", role: "read", encrypted: true}]->(c);

MATCH (d:Asset {name: "Web Dashboard"}), (c:Asset {name: "Cloud Backend"})
MERGE (d)-[:SENDS_DATA {payload: "queries", role: "request", encrypted: true}]->(c)
MERGE (c)-[:SENDS_DATA {payload: "patient_summaries", role: "response", encrypted: true}]->(d);

// Firmware updates: app pushes updates to the wearable, which does not check signatures
MATCH (a:Asset {name: "Mobile App"}), (w:Asset {name: "Vitalink Wearable"})
MERGE (a)-[:PUSHES_UPDATE {signed: false}]->(w);

// Identity and privilages connections
MATCH (c:Asset {name: "Cloud Backend"}), (acc:Account {name: "Backend Admin"})
MERGE (c)-[:HAS_ACCOUNT]->(acc);
MATCH (r:Asset {name: "Router"}), (acc:Account {name: "Router Admin"}) 
MERGE (r)-[:HAS_ACCOUNT]->(acc);
MATCH (d:Asset {name: "Web Dashboard"}), (acc:Account {name: "Dashboard User"}) 
MERGE (d)-[:HAS_ACCOUNT]->(acc);

// Credential Connections
MATCH (a:Asset {name: "Mobile App"}), (acc:Account {name: "Backend Admin"})
MERGE (a)-[:STORES_CREDENTIAL {storage: "plaintext"}]->(acc);
MATCH (d:Asset {name: "Web Dashboard"}), (acc:Account {name: "Storage Read Key"})
MERGE (d)-[:STORES_CREDENTIAL {storage: "env_var"}]->(acc);

// Entity privilages
MATCH (c:Asset {name: "Cloud Backend"}), (role:Account {name: "Storage Role"})
MERGE (c)-[:CAN_ASSUME]->(role);
MATCH (role:Account {name: "Storage Role"}), (s:Asset {name: "Cloud Storage"})
MERGE (role)-[:GRANTS {permission: "read_write"}]->(s);
MATCH (key:Account {name: "Storage Read Key"}), (s:Asset {name: "Cloud Storage"})
MERGE (key)-[:GRANTS {permission: "read"}]->(s);

// Data connections
MERGE (:Data {name: "Heart Rate History", sensitivity: "PHI"});
MATCH (s:Asset {name: "Cloud Storage"}), (dt:Data {name: "Heart Rate History"})
MERGE (s)-[:STORES {encrypted_at_rest: true}]->(dt);
MATCH (a:Asset {name: "Mobile App"}), (dt:Data {name: "Heart Rate History"})
MERGE (a)-[:STORES {encrypted_at_rest: false, note: "local cache"}]->(dt);

