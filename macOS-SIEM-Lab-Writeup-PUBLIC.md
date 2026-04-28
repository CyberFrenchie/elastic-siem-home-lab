# macOS SIEM Home Lab — Sudo Enumeration Detection
**Author:** Sam Dalgleish  
**Date:** 28 April 2026  
**Tags:** SIEM, Elastic, Blue Team, Detection Engineering, MITRE ATT&CK, macOS  

---

## Overview

This lab documents the end-to-end build of a local SIEM environment on a MacBook Air (Apple Silicon), including real telemetry ingestion from macOS unified logs, custom detection rule authoring, and a simulated attack scenario resulting in a live alert. The goal was to demonstrate practical SOC analyst and detection engineering skills using industry-standard tooling.

---

## Environment

| Component | Details |
|---|---|
| Host | MacBook Air (Apple Silicon, macOS) |
| SIEM Stack | Elastic Stack 8.13.0 (Elasticsearch + Kibana) |
| Deployment | Docker Compose (single-node) |
| Agent | Elastic Agent 8.13.4 (standalone, aarch64) |
| Log Source | macOS Unified Log System via custom collector script |
| Index | `logs-macos.unified-default` |

---

## Architecture

```
macOS Unified Log (log stream)
        │
        ▼
macos-log-collector.sh (custom Python/Bash pipeline)
        │
        ▼
Elasticsearch 8.13.0 (Docker)
        │
        ▼
Kibana 8.13.0 — Detection Rules Engine
        │
        ▼
Security Alerts Dashboard
```

**Why a custom collector?**  
macOS does not write auth events to `/var/log/auth.log` like Linux. The Elastic Agent System integration is designed for Linux/Windows log paths and collects no auth data on macOS by default. To collect real privilege escalation telemetry, a custom script was written to stream macOS unified log events matching sudo, SSH, and authentication predicates directly into Elasticsearch via the REST API.

---

## Setup Steps

### 1. Docker Compose Stack

```yaml
services:
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.13.0
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=true
      - ELASTIC_PASSWORD=changeme
      - "ES_JAVA_OPTS=-Xms1g -Xmx1g"
    ports:
      - "9200:9200"
    volumes:
      - esdata:/usr/share/elasticsearch/data

  kibana:
    image: docker.elastic.co/kibana/kibana:8.13.0
    environment:
      - ELASTICSEARCH_HOSTS=http://elasticsearch:9200
      - ELASTICSEARCH_USERNAME=kibana_system
      - ELASTICSEARCH_PASSWORD=changeme
      - XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY=your_32_char_encryption_key_here_1
      - XPACK_REPORTING_ENCRYPTIONKEY=your_32_char_encryption_key_here_2
      - XPACK_SECURITY_ENCRYPTIONKEY=your_32_char_encryption_key_here_3
    ports:
      - "5601:5601"
    depends_on:
      - elasticsearch

volumes:
  esdata:
```

### 2. Elastic Agent (Standalone, ARM64)

Installed Elastic Agent 8.13.4 (darwin-aarch64) in standalone mode, configured with credentials to ship system metrics (CPU, memory, disk, network, process activity) into Elasticsearch.

Indices created:
- `metrics-system.cpu-default`
- `metrics-system.memory-default`
- `metrics-system.process-default`
- `metrics-system.network-default`
- `logs-system.syslog-default`

### 3. macOS Unified Log Collector

Standard Elastic Agent cannot collect macOS auth events. A custom collector script was written to bridge this gap:

```bash
#!/bin/bash
ES_URL="http://localhost:9200"
ES_USER="elastic:changeme"
INDEX="logs-macos.unified-default"

log stream --predicate 'eventMessage contains "sudo" OR eventMessage contains "ssh" OR eventMessage contains "authentication"' --style ndjson 2>/dev/null | while read line; do
  TIMESTAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  MESSAGE=$(echo "$line" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    print(json.dumps({
        '@timestamp': '$TIMESTAMP',
        'message': d.get('eventMessage', ''),
        'process': d.get('processImagePath', ''),
        'pid': d.get('processID', 0),
        'host': {'name': 'your-hostname-here'}
    }))
except:
    pass
" 2>/dev/null)
  if [ ! -z "$MESSAGE" ]; then
    curl -s -u $ES_USER \
      -X POST "$ES_URL/$INDEX/_doc" \
      -H "Content-Type: application/json" \
      -d "$MESSAGE" > /dev/null
  fi
done
```

This script uses the macOS `log stream` command with a predicate filter to capture privilege-related events in real time and ships them to Elasticsearch via the REST API.

---

## Detection Rule

### Rule Details

| Field | Value |
|---|---|
| Rule Name | macOS Sudo Enumeration Detected |
| Rule Type | Threshold |
| Index Pattern | `logs-macos.unified-default` |
| KQL Query | `message: *sudo*` |
| Group By | `host.name` |
| Threshold | >= 5 events |
| Severity | Medium |
| Risk Score | 47 |
| Schedule | Every 1 minute, 5 minute look-back |

### MITRE ATT&CK Mapping

| Field | Value |
|---|---|
| Tactic | Privilege Escalation |
| Technique | T1548 — Abuse Elevation Control Mechanism |
| Sub-technique | T1548.003 — Sudo and Sudo Caching |

### Rule Logic

The rule fires when a single host generates 5 or more sudo-related events within a 5-minute window. This threshold approach reduces false positives from legitimate single sudo usage while detecting patterns consistent with post-exploitation enumeration or privilege escalation reconnaissance.

---

## Attack Simulation

The following commands were executed on the host to simulate sudo enumeration behaviour:

```bash
sudo id
sudo whoami
sudo cat /etc/passwd
sudo ls /var/root
sudo dscl . list /Users
sudo ls /etc
sudo cat /etc/hosts
```

This pattern mimics an attacker who has obtained a shell with sudo access and is performing rapid system enumeration — a common post-exploitation technique.

---

## Alert

**Rule fired at:** `2026-04-28 @ 23:14:15 UTC`  
**Host:** `your-hostname-here`  
**Severity:** Medium  
**Risk Score:** 47  
**Reason:** Event on your-hostname-here created — threshold of 5 sudo events exceeded within look-back window.

---

## Analyst Response Notes

In a real SOC environment, the following response steps would be taken upon this alert firing:

1. **Triage** — Confirm the alert is not a false positive by reviewing the sudo commands executed. Legitimate admin activity typically involves 1-2 sudo commands, not rapid sequential enumeration.
2. **Scope** — Identify the user account that executed the commands and check for concurrent anomalous activity (new processes, outbound connections, file modifications).
3. **Containment** — If malicious, isolate the host from the network and revoke sudo privileges for the affected account.
4. **Investigation** — Pull full process tree, check for persistence mechanisms (LaunchAgents, cron, login items), and review network connections for C2 beaconing.
5. **Escalation** — Escalate to Tier 2 if lateral movement indicators are present.

---

## Key Takeaways

- Elastic Stack 8.13 can be deployed locally on Apple Silicon via Docker with minor configuration adjustments
- macOS requires custom log collection pipelines — the standard Elastic Agent System integration does not capture auth events on macOS
- Threshold-based detection rules are effective for catching enumeration patterns while reducing alert fatigue
- Real telemetry from a live host produces more realistic and portfolio-relevant artifacts than synthetic lab data

---

## Repository Structure

```
elastic-siem/
├── docker-compose.yml          # Stack deployment
├── macos-log-collector.sh      # Custom macOS log ingestion script
└── README.md                   # This document
```

---

*Part of the Vankadel personal threat intelligence and detection engineering portfolio.*  
*Published at: cyberfrenchie.github.io*
