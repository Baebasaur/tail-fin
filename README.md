# ~/tail -fin

A live feed terminal image for your GitHub profile that tails the last 24 hours of threat activity, including new ransomware claims, flaws CISA says are being exploited right now, and new critical CVEs.
It rebuilds itself every 6 hours with GitHub Action.

![~/tail -fin terminal](https://raw.githubusercontent.com/Baebasaur/tail-fin/main/tail-fin.svg)

## Sources

- [ransomware.live](https://www.ransomware.live/) for recent victim claims
- [CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [NVD](https://nvd.nist.gov/) for newly published CVEs

"Past 24 hours" means the 24 hours ending at the newest ransomware claim, so all the stats cover the same window.

CVE descriptions are written for people who already know what CWE-338 means, while `phrases.py` turns the weakness type into plain words, like "weak randomness" or "that leaks information".

## Running it

```
python tailfin.py
```

Python 3.9 or newer, nothing to install. It writes `tail-fin.svg`.

`NVD_API_KEY` and `RANSOMWARE_LIVE_KEY` are optional. Add them as repo secrets for faster NVD requests and fuller ransomware data.
