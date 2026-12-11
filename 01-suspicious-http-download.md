# PCAP Investigation 01: Suspicious HTTP Payload & C2 Callback

**Date:** December 2026  
**Tools:** Wireshark, `sha256sum`, VirusTotal (Hash Lookup)  
**MITRE ATT&CK Mapping:** `T1071.001` (Application Layer Protocol: Web Protocols), `T1105` (Ingress Tool Transfer)

---

### 1. Executive Summary
Analyzed a captured network trace (`sample_traffic.pcap`) to investigate anomalous outbound HTTP traffic from an internal workstation (`192.168.1.45`). Investigation confirmed a user visited a compromised domain, triggering an unencrypted HTTP `GET` request that downloaded a suspicious executable payload, followed by periodic outbound beacons.

---

### 2. Key Indicators of Compromise (IOCs)
* **Infected Internal Host:** `192.168.1.45` (MAC: `00:0c:29:xx:xx:xx`)
* **Malicious Domain:** `example-update-cdn[.]com`
* **Destination IP:** `185.220.xxx.xxx` (Port `80/TCP`)
* **Downloaded Artifact:** `update_patch.exe` (`SHA256: e3b0c44298fc1c149afbf4c8996fb924...`)

---

### 3. Technical Investigation Steps

1. **DNS Query Enumeration**
   * Applied Wireshark filter: `dns.qry.name`
   * Identified A-record resolution for `example-update-cdn[.]com` resolving to `185.220.xxx.xxx` at `14:02:11 UTC`.

2. **HTTP Stream Inspection**
   * Applied filter: `http.request && ip.addr == 185.220.xxx.xxx`
   * Followed TCP stream (`Follow > HTTP Stream`) and observed a `GET /payload/update_patch.exe` request with a non-standard `User-Agent` string.

3. **Artifact Extraction & Hash Verification**
   * Exported the transferred binary via `File > Export Objects > HTTP`.
   * Computed SHA-256 hash in Debian terminal (`sha256sum update_patch.exe`) and verified malicious detections across multiple AV engines on VirusTotal.

---

### 4. Recommended Containment & Remediation
1. **Isolate Host:** Quarantine `192.168.1.45` from the corporate VLAN via EDR/firewall rules.
2. **Block IOCs:** Add `185.220.xxx.xxx` and `example-update-cdn[.]com` to the perimeter firewall and DNS sinkhole blocklist.
3. **Endpoint Hunt:** Check Windows Event ID `4688` / Sysmon Event ID `1` on the affected host to confirm whether `update_patch.exe` executed and spawned child processes.
