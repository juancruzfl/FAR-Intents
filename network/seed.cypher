CREATE CONSTRAINT device_name IF NOT EXISTS
FOR (d:Device) REQUIRE d.name IS UNIQUE;

CREATE CONSTRAINT cve_id IF NOT EXISTS
FOR (v:CVE) REQUIRE v.id IS UNIQUE;

MERGE (w:Device {name: "VitalLink Wearable"}) SET w.type = "wearable", w.protocol = "BLE";
MERGE (a:Device {name: "Mobile App"}) SET a.type = "app";
MERGE (r:Device {name: "Router"}) SET r.type = "router";
MERGE (c:Device {name: "Cloud Backend"}) SET c.type = "server";
MERGE (e:Device {name: "Web Dashboard"}) SET e.type = "web";
MERGE (f:Device {name: "Cloud Storage"}) SET f.type = "storage";

// VitalLink Node to Mobile App connection
MATCH (w:Device {name: "VitalLink Wearable"}), (a:Device {name: "Mobile App"})
MERGE (w)-[:CONNECTS_TO {protocol: "BLE"}]->(a);


// Mobile app to router connections
MATCH (g:Device {name: "Mobile App"}), (e:Device {name: "Router"})
MERGE (g)-[:ESTABLISH_CONNECTION]->(e);

MATCH (g:Device {name: "Mobile App"}), (e:Device {name: "Router"})
MERGE (g)-[:SENDS_DATA_PACKETS]->(e);

// Router connections
MATCH (g:Device {name: "Router"}), (e:Device {name: "Cloud Backend"})
MERGE (g)-[:SENDS_DATA_PACKETS]->(e);

// Cloud Backend connections
MATCH (g:Device {name: "Cloud Backend"}), (e:Device {name: "Cloud Storage"})
MERGE (g)-[:SENDS_DATA_PACKETS]->(e);

MATCH (g:Device {name: "Cloud Backend"}), (e:Device {name: "Web Dashboard"})
MERGE (g)-[:SENDS_DATA_PACKETS]->(e);

// Cloud Storage connections
MATCH (g:Device {name: "Cloud Storage"}), (e:Device {name: "Cloud Backend"})
MERGE (g)-[:SENDS_DATA_PACKETS]->(e);

// Web Dashboard connections
MATCH (g:Device {name: "Web Dashboard"}), (e:Device {name: "Cloud Backend"})
MERGE (g)-[:SENDS_DATA_PACKETS]->(e);
