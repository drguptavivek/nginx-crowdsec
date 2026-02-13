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
- `/home/vivek/nginx-crowdsec/command-injection-scenario.yaml`
  - CrowdSec scenario to detect HTTP command-injection probing from one IP.
- `/home/vivek/nginx-crowdsec/http-404-recon-burst-scenario.yaml`
  - CrowdSec scenario to detect rapid 404 reconnaissance on non-static endpoints.
- `/home/vivek/nginx-crowdsec/admin-login-post-bf-scenario.yaml`
  - CrowdSec scenario to detect repeated POST brute-force attempts on admin/login endpoints.
- `/home/vivek/nginx-crowdsec/suspicious-http-methods-scenario.yaml`
  - CrowdSec scenario to detect repeated suspicious HTTP method usage (e.g., TRACE/CONNECT).

## Patterns to Keep in Mind

- Most detections are URI/query-driven because current parser input is request-line focused (headers/body are not deeply parsed in these local rules).
- Tune noisy scenarios first: `http-idor-enumeration`, `http-404-recon-burst`, and `http-graphql-batch-abuse` may need path allowlists for busy apps.
- Keep static assets excluded from recon-style detections to reduce false positives (`/static/*`, css/js/images/fonts paths).
- High-signal exploit probes should stay strict and low-capacity (for example JNDI, phpunit RCE, XXE, deserialization).
- Bruteforce and abuse scenarios should align with app rate limits and expected user behavior before enabling long blackholes.
- Always validate before restart: `sudo crowdsec -c /etc/crowdsec/config.yaml -t`.

## Local Scenario Table

Threshold format: `capacity / leakspeed / blackhole`.

| Scenario File | Scenario Name | Brief Description | Thresholds |
|---|---|---|---|
| `admin-login-post-bf-scenario.yaml` | `local/http-admin-login-post-bf` | Detect repeated POST brute-force attempts on common admin/login endpoints | `8 / 1m / 30m` |
| `command-injection-scenario.yaml` | `local/http-command-injection` | Detect HTTP command injection attempts from same source IP | `4 / 1m / 20m` |
| `http-404-recon-burst-scenario.yaml` | `local/http-404-recon-burst` | Detect rapid 404 reconnaissance on non-static paths from one IP | `20 / 1m / 30m` |
| `http-api-auth-enum-scenario.yaml` | `local/http-api-auth-enum` | Detect API auth/user enumeration bursts | `15 / 2m / 30m` |
| `http-cache-poisoning-probing-scenario.yaml` | `local/http-cache-poisoning-probing` | Detect cache poisoning style parameter/header probes | `6 / 10m / 30m` |
| `http-cors-abuse-probing-scenario.yaml` | `local/http-cors-abuse-probing` | Detect CORS abuse and origin tampering probes | `8 / 10m / 30m` |
| `http-crlf-injection-scenario.yaml` | `local/http-crlf-injection` | Detect CRLF/header injection payloads in URI | `5 / 5m / 30m` |
| `http-deserialization-probing-scenario.yaml` | `local/http-deserialization-probing` | Detect insecure deserialization probing markers | `3 / 5m / 45m` |
| `http-env-config-leak-probing-scenario.yaml` | `local/http-env-config-leak-probing` | Detect probing for exposed env/config and secret files | `3 / 5m / 1h` |
| `http-graphql-batch-abuse-scenario.yaml` | `local/http-graphql-batch-abuse` | Detect repeated GraphQL batching/depth abuse probes | `20 / 2m / 30m` |
| `http-graphql-introspection-burst-scenario.yaml` | `local/http-graphql-introspection-burst` | Detect repeated GraphQL introspection probing | `8 / 5m / 30m` |
| `http-host-header-injection-scenario.yaml` | `local/http-host-header-injection` | Detect host header injection and poisoned host probing | `6 / 5m / 30m` |
| `http-httpoxy-probing-scenario.yaml` | `local/http-httpoxy-probing` | Detect httpoxy-style proxy header abuse probes | `6 / 5m / 30m` |
| `http-idor-enumeration-scenario.yaml` | `local/http-idor-enumeration` | Detect probable IDOR-style object id enumeration | `25 / 2m / 20m` |
| `http-jndi-log4shell-probing-scenario.yaml` | `local/http-jndi-log4shell-probing` | Detect JNDI/Log4Shell probe payloads | `2 / 10m / 1h` |
| `http-jwt-abuse-probing-scenario.yaml` | `local/http-jwt-abuse-probing` | Detect JWT abuse and token tampering probes | `8 / 5m / 30m` |
| `http-lfi-probing-scenario.yaml` | `local/http-lfi-probing` | Detect local file inclusion/path disclosure probing | `4 / 2m / 30m` |
| `http-nosqli-probing-scenario.yaml` | `local/http-nosqli-probing` | Detect common NoSQL injection payload markers | `5 / 3m / 30m` |
| `http-open-redirect-probing-scenario.yaml` | `local/http-open-redirect-probing` | Detect open redirect parameter probing | `8 / 5m / 25m` |
| `http-password-reset-abuse-scenario.yaml` | `local/http-password-reset-abuse` | Detect password reset and OTP abuse bursts | `20 / 5m / 30m` |
| `http-phpunit-rce-probing-scenario.yaml` | `local/http-phpunit-rce-probing` | Detect phpunit and eval-stdin probing | `2 / 10m / 1h` |
| `http-prototype-pollution-scenario.yaml` | `local/http-prototype-pollution` | Detect prototype pollution probing payloads | `4 / 5m / 45m` |
| `http-request-smuggling-probing-scenario.yaml` | `local/http-request-smuggling-probing` | Detect request smuggling probe patterns in URI | `5 / 10m / 45m` |
| `http-rfi-probing-scenario.yaml` | `local/http-rfi-probing` | Detect remote file inclusion probing | `4 / 2m / 30m` |
| `http-ssrf-probing-scenario.yaml` | `local/http-ssrf-probing` | Detect SSRF-style URL target probing | `3 / 2m / 40m` |
| `http-ssti-probing-scenario.yaml` | `local/http-ssti-probing` | Detect server-side template injection payloads | `4 / 3m / 30m` |
| `http-webshell-upload-probing-scenario.yaml` | `local/http-webshell-upload-probing` | Detect probable webshell upload/access probing | `6 / 3m / 45m` |
| `http-xxe-probing-scenario.yaml` | `local/http-xxe-probing` | Detect XXE payload markers in URI | `3 / 5m / 45m` |
| `login-spray-scenario.yaml` | `local/login-spray` | Detect repeated login/wp-admin spray from same IP | `12 / 10s / 5m` |
| `suspicious-http-methods-scenario.yaml` | `local/http-suspicious-methods` | Detect repeated suspicious HTTP method usage from one IP | `4 / 5m / 30m` |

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
sudo cp /home/vivek/nginx-crowdsec/command-injection-scenario.yaml /etc/crowdsec/scenarios/command-injection-scenario.yaml
sudo cp /home/vivek/nginx-crowdsec/http-404-recon-burst-scenario.yaml /etc/crowdsec/scenarios/http-404-recon-burst-scenario.yaml
sudo cp /home/vivek/nginx-crowdsec/admin-login-post-bf-scenario.yaml /etc/crowdsec/scenarios/admin-login-post-bf-scenario.yaml
sudo cp /home/vivek/nginx-crowdsec/suspicious-http-methods-scenario.yaml /etc/crowdsec/scenarios/suspicious-http-methods-scenario.yaml
```

Install all local scenario files at once:

```bash
sudo cp /home/vivek/nginx-crowdsec/*-scenario.yaml /etc/crowdsec/scenarios/
```

## 5) Restart CrowdSec

```bash
sudo systemctl restart crowdsec
```

## 6) Verify parsers and scenario are loaded

```bash
sudo cscli parsers list | grep -E 'nginx-json-logs|nginx-json-enrich'
sudo cscli scenarios list | grep -E 'local/login-spray|local/http-command-injection|local/http-404-recon-burst|local/http-admin-login-post-bf|local/http-suspicious-methods'
sudo cscli scenarios list | grep '^ local/http-'
```

Expected:
- `local/nginx-json-logs`
- `local/nginx-json-enrich`
- `local/login-spray`
- `local/http-command-injection`
- `local/http-404-recon-burst`
- `local/http-admin-login-post-bf`
- `local/http-suspicious-methods`
- plus additional local OWASP-style scenarios:
- `local/http-lfi-probing`
- `local/http-rfi-probing`
- `local/http-ssrf-probing`
- `local/http-ssti-probing`
- `local/http-deserialization-probing`
- `local/http-jndi-log4shell-probing`
- `local/http-graphql-introspection-burst`
- `local/http-open-redirect-probing`
- `local/http-webshell-upload-probing`
- `local/http-api-auth-enum`
- `local/http-jwt-abuse-probing`
- `local/http-idor-enumeration`
- `local/http-phpunit-rce-probing`
- `local/http-env-config-leak-probing`
- `local/http-xxe-probing`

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
