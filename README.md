# Nginx + CrowdSec Setup Runbook

This runbook documents the JSON Nginx logging + CrowdSec parsing/enrichment/detection setup.

## Files in this directory

- `/home/vivek/nginx-crowdsec/nginx-json-logs.yaml`
  - CrowdSec s01 parser for JSON nginx access log lines.
- `/home/vivek/nginx-crowdsec/nginx-json-enrich.yaml`
  - CrowdSec s02 enrich parser for extra meta fields.
- `/home/vivek/nginx-crowdsec/setup.nginx.yaml`
  - CrowdSec acquisition config to ingest JSON access logs and nginx error logs.
- `/home/vivek/nginx-crowdsec/login-spray-scenario.yaml`
  - CrowdSec scenario to detect repeated `/login` and `/wp-admin` spray from one IP.

## 1) Nginx JSON access log config

Edit `/etc/nginx/nginx.conf` inside `http { ... }` and define JSON log format + access logs:

```nginx
log_format app_json escape=json
  '{'
    '"ts":"$time_iso8601",'
    '"host":"$host",'
    '"server":"$server_name",'
    '"remote_addr":"$remote_addr",'
    '"xff":"$http_x_forwarded_for",'
    '"method":"$request_method",'
    '"uri":"$request_uri",'
    '"status":$status,'
    '"bytes_sent":$body_bytes_sent,'
    '"request_length":$request_length,'
    '"request_time":$request_time,'
    '"upstream_addr":"$upstream_addr",'
    '"upstream_status":"$upstream_status",'
    '"upstream_connect_time":"$upstream_connect_time",'
    '"upstream_header_time":"$upstream_header_time",'
    '"upstream_response_time":"$upstream_response_time",'
    '"referer":"$http_referer",'
    '"request_id":"$request_id",'
    '"ua":"$http_user_agent"'
  '}';

# Keep classic log for compatibility (optional)
access_log /var/log/nginx/access.log main;

# JSON log for parsing/analysis
access_log /var/log/nginx/access_json.log app_json buffer=256k flush=5s;
```

Validate and reload nginx:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

Quick check:

```bash
sudo tail -n 5 /var/log/nginx/access_json.log
```

## 2) Apply CrowdSec parser files

Install custom s01 parser:

```bash
sudo cp /home/vivek/nginx-crowdsec/nginx-json-logs.yaml /etc/crowdsec/parsers/s01-parse/nginx-json-logs.yaml
```

Install custom s02 enrich parser:

```bash
sudo cp /home/vivek/nginx-crowdsec/nginx-json-enrich.yaml /etc/crowdsec/parsers/s02-enrich/nginx-json-enrich.yaml
```

## 3) Apply CrowdSec acquisition config

Install acquisition config:

```bash
sudo cp /home/vivek/nginx-crowdsec/setup.nginx.yaml /etc/crowdsec/acquis.d/setup.nginx.yaml
```

Expected content in `/home/vivek/nginx-crowdsec/setup.nginx.yaml`:

```yaml
filenames:
  - /var/log/nginx/access_json.log
  - /var/log/nginx/*error*.log
labels:
  type: nginx
source: file
```

## 4) Apply detection scenario

Install custom scenario:

```bash
sudo cp /home/vivek/nginx-crowdsec/login-spray-scenario.yaml /etc/crowdsec/scenarios/login-spray-scenario.yaml
```

## 5) Restart CrowdSec

```bash
sudo systemctl restart crowdsec
```

## 6) Verify parsers and scenario are loaded

```bash
sudo cscli parsers list | grep -E 'nginx-json-logs|nginx-json-enrich'
sudo cscli scenarios list | grep 'local/login-spray'
```

Expected:
- `local/nginx-json-logs`
- `local/nginx-json-enrich`
- `local/login-spray`

## 7) Verify acquisition and parsing

Check ingestion sources:

```bash
sudo cscli metrics
```

In `Acquisition Metrics`, confirm:
- present: `file:/var/log/nginx/access_json.log`
- absent: `file:/var/log/nginx/access.log` (if avoiding duplicates)

Check event parse chain on real lines:

```bash
sudo cscli explain --type nginx --file /var/log/nginx/access_json.log
```

## 8) Useful operations

Manual ban:

```bash
sudo cscli decisions add --ip <IP> --duration 24h --reason "login flood"
```

List decisions:

```bash
sudo cscli decisions list
```

List alerts:

```bash
sudo cscli alerts list -n 20
```

Inspect one alert:

```bash
sudo cscli alerts inspect -i <ALERT_ID>
```

## 9) Notes

- Built-in `crowdsecurity/nginx-logs` parser is grok/text-oriented.
- `local/nginx-json-logs` is needed to parse JSON log lines.
- `crowdsecurity/http-logs` and `local/nginx-json-enrich` run after s01 parsing.
- `local/login-spray` detects fast repeated `/login` and `/wp-admin` probes by source IP.
