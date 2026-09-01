---
name: soc-threat-intel
description: Extract and enrich IOCs (IPs, domains, hashes) from investigation evidence using the validated extract_iocs.py and self-hosted OpenCTI via opencti_enrich.py. Used as step 5 of soc-investigate.
version: 1.0.0
---

# Threat-Intel Enrichment

**Never type IOCs into the enrichment tool from memory or from your own
reasoning.** The pipeline is: evidence file → validated extraction → enrichment.
This guarantees only real, well-formed values from actual evidence get enriched.

## Procedure

1. Concatenate the raw evidence you collected into one file:
   ```
   cat $RUN/evidence_index.md > $RUN/all_evidence.txt
   # plus paste the relevant EVIDENCE block contents you saved during steps 1-4
   ```
2. Extract validated IOCs (private/loopback IPs and your own domains are
   dropped automatically):
   ```
   /opt/ai-soc/venv/bin/python /opt/ai-soc/bin/extract_iocs.py $RUN/all_evidence.txt > $RUN/iocs.json
   ```
3. Enrich against OpenCTI (24 h cache; MITRE ATT&CK, AlienVault OTX and
   CISA KEV connectors feed it):
   ```
   /opt/ai-soc/venv/bin/python /opt/ai-soc/bin/opencti_enrich.py --stdin < $RUN/iocs.json > $RUN/intel.json
   ```
4. Interpret with these priorities:
   - **KEV-related or high-score indicator (≥ 70):** strong TP signal — say so.
   - **Known observable with labels** (e.g. `botnet`, `phishing`): supporting
     signal; check `valid_until` on indicators — expired intel is context,
     not proof.
   - **`known: false` for everything:** absence of intel is NOT absence of
     threat. Say "no TI matches", never "confirmed clean".
5. Record ref `ti-1` and fold a 3–5 line summary into
   `$RUN/investigation.json` under `intel`.

If the tool reports OpenCTI is not configured, write
`"intel": {"skipped": true}` and continue — do not improvise enrichment from
your own knowledge, and never call external services directly.
