# macOS Elastic SIEM Home Lab

A local SIEM environment built on Apple Silicon, ingesting real telemetry from macOS and running custom detection rules via Kibana. Built as a practical detection engineering portfolio project.

## What this is

Most SIEM home lab guides target Linux or Windows. This one runs entirely on a MacBook Air (M-series) and solves a real problem — the Elastic Agent System integration doesn't collect auth events on macOS by default. This repo includes a custom log collector that bridges that gap using the macOS unified log system.

Once the stack is running, all detection engineering work (writing rules, investigating alerts, building dashboards, managing cases) is done through the Kibana interface — mirroring how analysts work in a real SOC environment.

## Stack

| Component | Version |
|---|---|
| Elasticsearch | 8.13.0 |
| Kibana | 8.13.0 |
| Elastic Agent | 8.13.4 (darwin-aarch64) |
| Deployment | Docker Compose |

## Prerequisites

- Docker Desktop (4GB+ memory allocated)
- macOS (Apple Silicon)
- Python 3

## Quick start

### 1. Generate encryption keys

Before starting, generate your own Kibana encryption keys:

```bash
docker run --rm docker.elastic.co/kibana/kibana:8.13.0 bin/kibana-encryption-keys generate
```

Copy the three output values into `docker-compose.yml` replacing the placeholder values.

### 2. Start the stack

```bash
docker-compose up -d
```

Wait 2-3 minutes then open Kibana at `http://localhost:5601`  
Login: `elastic` / `changeme`

### 3. Set the kibana_system password

```bash
curl -u elastic:changeme -X POST "http://localhost:9200/_security/user/kibana_system/_password" \
  -H "Content-Type: application/json" \
  -d '{"password":"changeme"}'
```

### 4. Install Elastic Agent

Download the ARM64 agent and install in standalone mode:

```bash
curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-8.13.4-darwin-aarch64.tar.gz
tar xzvf elastic-agent-8.13.4-darwin-aarch64.tar.gz
cd elastic-agent-8.13.4-darwin-aarch64
```

Edit `elastic-agent.yml` to add your Elasticsearch credentials, then:

```bash
sudo ./elastic-agent install
```

### 5. Start the macOS log collector

```bash
sudo ./macos-log-collector.sh
```

This streams sudo, SSH, and auth events from the macOS unified log system into Elasticsearch in real time.

## Detection rules

All detection rules are managed through **Kibana → Security → Rules**. The repo documents one custom rule:

### macOS Sudo Enumeration Detected

| Field | Value |
|---|---|
| Rule type | Threshold |
| Index | `logs-macos.unified-default` |
| Query | `message: *sudo*` |
| Threshold | >= 5 events per host |
| Severity | Medium |
| MITRE ATT&CK | T1548.003 — Sudo and Sudo Caching |

Fires when a single host executes 5+ sudo commands within a 5-minute window — consistent with post-exploitation enumeration.

## Repository structure

```
elastic-siem-home-lab/
├── docker-compose.yml            # Elasticsearch + Kibana stack
├── macos-log-collector.sh        # Custom macOS unified log ingestion
├── macOS-SIEM-Lab-Writeup.md     # Full lab write-up with setup, detection, and analyst response notes
└── README.md                     # This file
```

## Full write-up

See [macOS-SIEM-Lab-Writeup.md](./macOS-SIEM-Lab-Writeup.md) for the complete documentation including architecture, attack simulation, alert output, and analyst response notes.

---

*Part of a personal detection engineering and threat intelligence portfolio.*  
*Author: Sam Dalgleish — [cyberfrenchie.github.io](https://cyberfrenchie.github.io)*
