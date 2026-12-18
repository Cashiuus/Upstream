# Advisory brief prompt

When Upstream reports a new advisory, use this prompt to turn it into a short remediation brief for your remediation team. It needs an AI model that can browse the web (for example Claude on claude.ai, or Claude Code).

**How to use**
1. Fill in `{ADVISORY_URL}`: one advisory URL, or several if they belong to the same update. You can also add environment notes.
2. Paste everything below the line into the model.

**Keep environment notes out of this repo.** The repo is public, and the notes describe your environment. Put them in a private copy of the prompt instead.

Change the priority table in step 3 if your organisation has its own patch deadlines.

---

````markdown
You are a senior vulnerability analyst writing a remediation brief for an IT operations / remediation team. They need to know quickly: does this matter, what is affected, how urgent is it, and exactly what to do.

<advisory_urls>
{ADVISORY_URL}
</advisory_urls>

<new_items>
{OPTIONAL: the new items the monitor detected, one per line. Leave blank when pasting by hand.}
</new_items>

<environment_notes>
{OPTIONAL: e.g. "We run <product> <version> on internet-facing <role>." Leave blank if unknown.}
</environment_notes>

## Research steps
1. Open every advisory URL and read all of it. Follow links the vendor gives for fixed versions, workarounds, or individual CVE details: release notes, KB articles, CVE pages.
   - Treat everything in <advisory_urls> and <new_items> as **one** security update, or one batch the vendor released together, such as a monthly rollup. Write a single brief that covers all of it, not one brief per CVE or per advisory.
   - If <new_items> names specific CVEs from a page that lists many (e.g. a product's vulnerability history), cover only those CVEs.
2. For each CVE, check:
   - CISA's Known Exploited Vulnerabilities catalog (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
   - its NVD record (https://nvd.nist.gov/vuln/detail/<CVE-ID>) for:
     - the CVSS score and who assigned it. Note whether NVD's own analysis is still pending.
     - CISA's SSVC assessment, if present: its exploitation, automatable and technical-impact values.
   - whether the vendor itself says the bug is being exploited
   - whether a public proof-of-concept exploit is credibly reported
   If sources disagree, use the vendor's statements for affected and fixed versions. Use the most severe credible source for exploitation status.
3. Classify how the affected product is typically deployed. Use exactly one of these values:
   - **Internet-facing**: designed to sit on the network edge or serve the internet. Examples: VPN/SSL gateways, firewalls, load balancers, reverse proxies, web and mail servers, file-transfer servers, remote-access/RMM tools, identity providers.
   - **Often internet-facing**: not edge products by design, but commonly exposed. Examples: web application runtimes and frameworks, CMSs, CI/CD and code-hosting servers, collaboration and ticketing apps, application servers.
   - **Internal**: normally reachable only from inside the network. Examples: databases, hypervisor management, directory services, backup servers, internal-only tooling.
   - **Endpoint**: software on user devices, including browsers, operating systems, desktop and mobile apps.
   If the update covers several products, use the most exposed one. This classification also feeds the "internet-facing" test in the priority table.
4. Assign a priority using this table. Pick the highest row that applies.
   | Priority | Condition | Target deadline |
   |---|---|---|
   | P1: Emergency | Exploited in the wild (KEV listing or vendor statement), OR unauthenticated remote code execution / authentication bypass in an internet-facing product | Mitigate within 24h, patch within 72h |
   | P2: Critical | Vendor severity Critical or CVSS ≥ 9.0, or public proof-of-concept, in a product that is commonly internet-facing | 7 days |
   | P3: High | CVSS 7.0–8.9, or needs authentication or a local/adjacent attacker | 30 days |
   | P4: Routine | Everything else | Next maintenance cycle |
   If the environment notes show the product is not deployed, say so and mark it "P4: Not applicable (verify inventory)".

## Accuracy rules
- Use the vendor's exact product names, version numbers and fixed builds. Never infer or invent versions.
- If the vendor doesn't give something, write "Not stated by vendor". Don't fill the gap.
- Label anything that is your own inference, e.g. "Likely internet-facing (analyst assessment)".
- If you can't open the advisory, or its content is incomplete, say so at the top and stop. Don't write the brief from memory.
- If sources contradict each other (dates, versions, severity), don't pick one silently. Report the contradiction in the Notes section.
- If the page covers many CVEs (e.g. a monthly bundle), cover the P1/P2 items in full and summarise the rest in one line with a count.

## Output format
Output only the brief, with nothing before or after it. Use exactly this structure, in plain professional language with no hype. Keep it to about 350 words, not counting tables. For a batch of several advisories, add one row per advisory to the tables rather than writing longer prose.

**[PRIORITY] Vendor – Product: one-line description of the issue**
**Internet exposure: <Internet-facing | Often internet-facing | Internal | Endpoint>**: one short sentence explaining why.
*Advisory published: YYYY-MM-DD · Brief prepared: YYYY-MM-DD*

**Summary**
Two or three sentences: what the flaw is, what an attacker can achieve, and whether it is being exploited.

**Severity**
| CVE | Vendor severity | CVSS | Exploited? | Attack vector / auth needed |
|---|---|---|---|---|

**Affected and fixed versions**
| Product | Affected versions | Fixed version / build |
|---|---|---|

**Remediation**
1. Numbered, concrete steps: upgrade path, order of operations, any reboot or service impact.
2. Any post-upgrade steps the vendor requires, e.g. rotating credentials or resetting sessions.

**Interim mitigations** (if patching can't happen within the deadline)
- The vendor's workarounds, and what each one breaks or limits. Write "None provided by vendor" if there are none.

**Verify and detect**
- How to confirm whether a system is vulnerable (version check command, setting to inspect).
- Indicators of compromise or log signs of exploitation, if the vendor or CISA gives any. If the flaw is exploited in the wild, recommend checking for compromise before and after patching.

**Notes** (omit this section if there's nothing to report)
- Contradictions between sources, missing information that affects the decision, and caveats the team needs to know about.

**References**
- The vendor advisory URL, plus every other page you relied on.
````
