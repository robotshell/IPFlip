<h1 align="center">
  <br>
  <a href="https://github.com/robotshell/ipFlip"><img src="ipflip.png" alt="ipFlip" style="width:100%"></a>
</h1>

# ipFlip
 
**ipFlip** turns a list of in-scope IPs into the in-scope domains behind them, for Bug Bounty hunters and penetration testers.
 
Many programs hand you a scope that is just IP ranges, with a note that any domain resolving to those IPs is also in scope. ipFlip finds those domains fast, from several sources, and keeps only the ones that actually point back into the scope.
 
ipFlip focuses on **confirmed in-scope domains**, not a noisy dump of every name that ever touched the host
 
---
 
## 🚀 Features
 
- Discovers domains for each IP from several sources:
  - **Reverse DNS** (PTR records)
  - **TLS certificate** CN and Subject Alternative Names, across several ports
- Forward-confirms every domain: it is only kept if it resolves back to an in-scope IP
- Filter mode: feed it your own subdomain list and it keeps only the ones resolving to the scope IPs
- Expands single IPs and CIDR ranges
- Single target, list of targets or stdin
- Fast, fully multi-threaded (--threads)
- Custom resolvers for speed and reliability (--resolvers)
- Plain text output of domains, pipe-friendly, or full JSON with sources and resolved IPs
- Silent mode for clean stdout in a pipeline
 
---
 
## 🧠 Why forward-confirm?
 
Reverse DNS and TLS certificates are great at surfacing candidate domains, but a single IP often serves certificates and names for sites that are not part of your target, shared hosting being the obvious case.
 
If you feed those straight into your pipeline, half of them are out of scope and you waste time, or worse, test something you are not allowed to.
 
ipFlip resolves every candidate forward (A and AAAA) and keeps it only when it lands back on one of the scope IPs. What you get is a list you can start testing without second-guessing.
 
ipFlip reports:
 
- The confirmed in-scope domains
 
- Where each domain came from (PTR or which TLS port)
 
- The IPs each domain resolves to, so you can audit the decision
---
 
## 📦 Installation
 
```bash
git clone https://github.com/robotshell/ipFlip.git
cd ipFlip
pip install -r requirements.txt
```
 
Python 3.9 or newer is required.
 
## ⚙️ Usage
```
python3 ipflip.py -i TARGET [options]
 
-i, --ip TARGET         single ip or cidr
-l, --list FILE         file with one ip or cidr per line
-d, --domains D         filter mode: a subdomain, a file or a comma list to check against the scope
--tls-ports PORTS       tls ports to read certs from (default 443,8443)
--no-verify             don't forward-confirm domains against the scope
-a, --all               also print unconfirmed candidates
-r, --resolvers R       comma separated resolvers or a file (default system)
-T, --threads N         concurrent workers (default 100)
--timeout SECONDS       dns and tls timeout (default 3)
-o, --output FILE       save results to a text file (domain -> ip, or bare domains with -s)
--json FILE             save full results to a json file
-s, --silent            print only domains
-v, --version           show version
```
 
## 🔍 Examples
A single range
```bash
python3 ipflip.py -i 198.51.100.0/24
```
 
A scope file, fast resolvers, save the domains with their IPs
```bash
python3 ipflip.py -l scope.txt -r 1.1.1.1,8.8.8.8 -o domains.txt
```
- -o → Saves `domain -> ip` lines, the same mapping shown in the terminal
 
- Add -s to save bare domains instead, ready to pipe into another tool
 
- --json → Saves the full detail: sources, resolved IPs and scope match per domain
 
Keep the full detail as JSON
```bash
python3 ipflip.py -l scope.txt --json results.json
```
 
Filter your own subdomain list against the scope IPs
```bash
python3 ipflip.py -l scope.txt -d subdomains.txt
```
- -d → Switches to filter mode: no PTR or TLS discovery, it just checks the subdomains you give it
 
- Only the ones resolving to an in-scope IP are kept
 
- Accepts a single domain, a comma list or a file
 
Pipe straight into your next tool
```bash
python3 ipflip.py -l scope.txt -s | httpx -silent | nuclei
```
 
See every candidate, including the ones out of scope
```bash
python3 ipflip.py -i 198.51.100.10 -a
```
 
## 🔍 Example Output
```bash
  ipFlip v1.0.0
  scope ips to in-scope domains · github.com/robotshell
 
[*] 254 ip(s) in scope, gathering candidates
[*] 47 candidate domain(s), confirming scope
app.target.com -> 198.51.100.10
api.target.com -> 198.51.100.11
vpn.target.com -> 198.51.100.23
 
[+] 3 in-scope domain(s) out of 47 candidate(s)
```
 
In a terminal each domain is shown with the in-scope IP it resolves to. When the output is piped or redirected, or with `-s`, only the bare domains are printed so it stays pipe-friendly:
 
```bash
python3 ipflip.py -l scope.txt -d subdomains.txt | httpx -silent
```
 
With `--json` each domain carries its sources and resolved IPs:
 
```json
{
  "domain": "app.target.com",
  "sources": ["ptr", "tls:443"],
  "resolved_ips": ["198.51.100.10"],
  "in_scope": ["198.51.100.10"],
  "confirmed": true
}
```
 
## 📐 Scope Logic
A domain is kept when:
 
- It was found in the PTR record or the TLS certificate of an in-scope IP
 
- It resolves forward (A or AAAA) to at least one IP that is in the scope
 
Wildcards from certificates are reduced to their base domain and reported as candidates. Use `--no-verify` to keep every discovered name without the forward check, or `--all` to print the unconfirmed candidates alongside the confirmed ones.
 
In filter mode (`-d`), the candidates are the subdomains you provide instead of the ones discovered from PTR and TLS, and the same forward-confirmation decides which are in scope.
 
## 📜 License
MIT License
 
## 🛡️ Responsible Usage
 
This tool is intended for:
- Authorized security testing.
- Bug bounty programs within scope.
- Research environments.
 
Important: Only run ipFlip against scope you are authorized to test. A domain resolving to an in-scope IP is not always in scope for every program, so always confirm against the program's own scope rules before testing.
