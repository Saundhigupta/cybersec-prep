# Module 4: Cyber Defence Frameworks — Summit & Eviction Summary

## 1. Overview
This note summarizes my hands-on takeaways from completing the **Summit** and **Eviction** rooms in the TryHackMe SOC Level 1 **Cyber Defence Frameworks** module, focusing on iterative detection/blocking in **Summit** and scenario-to-MITRE ATT&CK mapping in **Eviction**.

---

## 2. Lab Breakdown & Observations

### Summit: Escalating Detection & Blocking Controls
- **Hash-Based Detection & Blocking:** Started with the initial sample where identifying and blocking specific file hashes stopped execution quickly.
- **Network & DNS Controls:** Progressed to firewall rules and DNS blocking as activity shifted toward network/infrastructure indicators.
- **Custom Sigma Rules:** Moved up to writing Sigma rules tailored to specific sample behaviors when static indicators alone were no longer enough.
- **Takeaway:** Static controls like file hashes are fast initially, but durable defense requires moving toward network controls and behavioral detection rules (such as Sigma) as threats adapt.

### Eviction: Scenario-Based MITRE ATT&CK Mapping
- **Technique & Sub-Technique Matching:** Worked through roughly 7–10 distinct situations using the MITRE ATT&CK matrix.
- **Analytical Focus:** Evaluated each scenario to match observed behavior to the right ATT&CK technique and narrow down the appropriate sub-technique(s) and context.
- **Takeaway:** Translating raw scenario descriptions into accurate techniques and sub-techniques builds consistency when triaging activity and communicating findings.

---

## 3. Detection & Mapping Reference Table

| Lab | Focus Area | Approach / Artifact Used | Key Lesson |
| :--- | :--- | :--- | :--- |
| **Summit** | Initial sample containment | Hash detection & hash blocking | Effective for known static files, easily bypassed if hashes change |
| **Summit** | Network & outbound/inbound control | Firewall rules & DNS blocking | Helps restrict network communication and domain resolution |
| **Summit** | Behavioral detection | Custom Sigma rules per sample case | Supports reusable, behavior-focused detection logic |
| **Eviction** | Threat behavior classification | MITRE ATT&CK technique & sub-technique matching (~7–10 scenarios) | Sharpens precision when distinguishing parent techniques from sub-techniques |

---
