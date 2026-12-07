# Cached threat-intel data (illustrative snapshot)

Triage runs fully offline from these files so results are reproducible.

- `epss-sample.csv`: EPSS probabilities for the CVEs in the samples. Values are
  illustrative approximations, not a live feed.
- `kev-sample.json`: a small subset in the CISA Known Exploited Vulnerabilities
  catalog JSON format. Entries and dates are illustrative.

To use real data, replace these files with fresh downloads from FIRST
(EPSS CSV) and CISA (KEV JSON) in a separate, reviewed step, for example a
scheduled job that commits the refreshed files through a pull request.
