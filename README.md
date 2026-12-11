# Certificate Transparency Monitor

Monitor CT logs for new certificates matching your domains.

## Features

- **Multiple Log Servers** - Google, Cloudflare, DigiCert, Sectigo
- **Domain Monitoring** - Continuous monitoring with configurable intervals
- **Subdomain Support** - Include/exclude subdomain matching
- **Expiration Filtering** - Filter by certificate validity
- **Deduplication** - SHA256 fingerprint tracking
- **Export** - JSON export for analysis

## Installation

```bash
go install github.com/username/certificate-transparency@latest
```

Or build from source:

```bash
git clone https://github.com/username/certificate-transparency
cd certificate-transparency
go build
```

## Usage

```bash
# Search domain
ct-monitor search example.com

# Monitor domains
ct-monitor monitor --domains example.com,test.com --interval 1h

# List log servers
ct-monitor list-logs

# Export results
ct-monitor export example.com
```

## Configuration

```yaml
log_servers:
  - "https://ct.googleapis.com/logs/argon2024"
  - "https://ct.cloudflare.com/logs/nimbus2024"
output_dir: "./ct-output"
monitor_domains:
  - "example.com"
check_interval: "1h"
include_subdomains: true
exclude_expired: true
```

## License

MIT
