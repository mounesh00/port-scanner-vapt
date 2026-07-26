# Async Port Scanner with Banner Grabbing

A small Python VAPT reconnaissance tool. Scans a target for open TCP ports
using `asyncio` for concurrency, then attempts to grab a service banner
(FTP/SSH/SMTP announce themselves; HTTP gets a `HEAD /` probe).

## ⚠️ Legal note
Only run this against hosts you own or are explicitly authorized to test
(e.g. your own lab VM, DVWA/Juice Shop containers, or `scanme.nmap.org`
which Nmap's project explicitly allows for testing). Unauthorized scanning
can violate computer misuse laws even when no exploitation occurs.

## How it works
1. **`parse_ports`** — turns `"22,80,443"` or `"1-1000"` into a sorted port list.
2. **`scan_port`** — opens a TCP connection with `asyncio.open_connection`,
   bounded by a `Semaphore` so you don't open thousands of sockets at once.
3. **`grab_banner`** — reads whatever the service sends first; if nothing
   arrives (common for HTTP), sends a `HEAD / HTTP/1.0` probe and reads
   the response line.
4. Open ports print live and are optionally saved to a JSON report.

## Usage
```bash
# Scan top 1024 ports on a host (default range)
python3 scanner.py -t scanme.nmap.org

# Scan specific ports
python3 scanner.py -t 192.168.1.10 -p 21,22,80,443,3306,8080

# Full port range, higher concurrency, save a JSON report
python3 scanner.py -t 127.0.0.1 -p 1-65535 -c 500 -o results.json
```

### Flags
| Flag | Description | Default |
|---|---|---|
| `-t`, `--target` | Hostname or IP (required) | — |
| `-p`, `--ports` | Ports: single, range, or comma list | `1-1024` |
| `-c`, `--concurrency` | Max simultaneous connections | `200` |
| `--timeout` | Per-connection timeout (seconds) | `1.0` |
| `-o`, `--output` | Save results as JSON | none |

## Ideas to extend this project
- **UDP scanning** — TCP-only right now; UDP needs a different approach (no handshake).
- **Service-specific probes** — send protocol-correct probes for SMTP/POP3/IMAP instead of just reading passively.
- **Nmap-style OS/service fingerprinting** — compare banner strings against a signature database.
- **Rate limiting / stealth mode** — randomize scan order and add jitter to avoid simple IDS detection (useful to *understand* detection, for defensive learning).
- **Output as HTML/PDF report** — reuse this for your VAPT reporting workflow (ties into your Agamya internship report template).
- **Add to it a Nuclei-style vuln check** — once a port/service is identified, run a lightweight check (e.g. anonymous FTP login, default creds).
