# Tests

Run from the kit root:

```sh
python3 -m unittest discover -s tests -v   # aggregate_findings.py + schema (stdlib only; also runs against jsonschema if installed)
node --test tests/test_dashboard.js        # dashboard pure helpers, CSV escaping, CSP checks (Node 18+)
python3 tests/test_grep_blocks.py          # every "Grep first" command parses, names a path, and (with ripgrep installed) runs without error
bash tests/test_recon.sh                   # recon.sh with grep fallback and, if found, ripgrep (RECON_RG=/path/to/rg)
python3 scripts/aggregate_findings.py --validate-only examples/sample-findings
```

Or `bash tests/run_all.sh` for all of them. Try `TZ=Pacific/Kiritimati node --test tests/test_dashboard.js`
to check the dashboard's date handling in a far-from-UTC time zone.
