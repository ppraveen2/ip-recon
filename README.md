# IP Reputation Aggregator

Enter one IP, get back reputation/abuse data, malware verdicts, network
ownership, and exposure info pulled from multiple sources in parallel.

## 1. Install

```bash
cd ip_recon
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## 2. Get free API keys (5–10 min total)

You don't need all of these — the app works with whatever you have and
shows "no key" for the rest. Recommended order: AbuseIPDB and VirusTotal
first (most useful), the rest are optional extras.

| Source | Free tier | Sign up |
|---|---|---|
| **AbuseIPDB** | 1,000 checks/day | https://www.abuseipdb.com/register — after signup go to Account → API to generate a key |
| **VirusTotal** | 500 requests/day, 4/min | https://www.virustotal.com/gui/join-us — after signup, click your profile icon → API Key |
| **GreyNoise** | Community tier, generous | https://viz.greynoise.io/signup — Account → API Key |
| **Shodan** | Free tier (limited but usable) | https://account.shodan.io/register — key is shown on your account page after signup |
| **IPQualityScore** (optional) | 5,000 lookups/month trial | https://www.ipqualityscore.com/create-account — Settings → API Key |

RDAP/WHOIS and ip-api.com geolocation need **no key** — they work out of the box.

## 3. Configure

```bash
cp .env.example .env
```

Open `.env` and paste in whichever keys you got, e.g.:

```
ABUSEIPDB_KEY=abc123...
VIRUSTOTAL_KEY=def456...
```

Leave the rest blank for now — add them later any time, no code changes needed.

## 4. Run

```bash
python app.py
```

Open http://127.0.0.1:5000, enter an IP, hit scan.

## Notes

- Each source is queried in parallel with an 8s timeout, so one slow/dead
  API never blocks the others.
- The top "verdict" banner is a simple heuristic (AbuseIPDB score ≥ 50,
  any VirusTotal malicious detections, GreyNoise malicious classification,
  IPQualityScore fraud score ≥ 75) — treat it as a quick triage signal,
  not a final judgment. Always check the individual source cards.
- Rate limits: free tiers are meant for manual/interactive use. If you
  want to batch-check many IPs, add delays between requests or upgrade
  the relevant API plan — hammering free tiers will get your key throttled.
- Talos Intelligence and the VirusTotal web UI don't offer public APIs
  for this kind of lookup, which is why VirusTotal is queried via its
  official REST API instead, and Talos is swapped for GreyNoise + Shodan
  (better machine-readable equivalents for scanner/exposure data).
