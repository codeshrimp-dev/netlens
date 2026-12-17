# Netlens plugin: Wazuh

A `vulnerability` plugin.

Shows the vulnerabilities **Wazuh** found in the installed software of its agents (Linux, Windows and macOS): per host the CVE, the package and its version, the severity and score, and the version that fixes it. Netlens ties each host to a device by its address and gives you:

- a **Vulnerabilities** page under *Analysis*, a *Vulnerabilities* card for the dashboard and a *Vulnerabilities* card on each device's page;
- an event (**New vulnerability**) when a critical vulnerability, or a high one that is known to be exploited (the CISA list), shows up on a device. What was already there when you connect Wazuh is not announced;
- critical findings under *Needs attention* on the dashboard.

Wazuh looks at the software that is installed; the *Updates* page of Netlens shows which updates are waiting. Together they answer "what is vulnerable" and "is it being patched".

## Set-up

Wazuh 4.8 or newer (the version that keeps its findings in the indexer). Two read-only logins are needed:

1. **Indexer** (port 9200, holds the findings). In the Wazuh dashboard open *Indexer management → Security*:
   - *Roles → Create role* `netlens_vuln_read`: cluster permission `cluster_composite_ops_ro`, index `wazuh-states-vulnerabilities-*` with the action group `read`.
   - *Internal users → Create internal user* `netlens` with a password, and map it to the role (*Roles → netlens_vuln_read → Mapped users*).
2. **Server API** (port 55000, gives each agent's address). *Server management → Security → Users → Create user* `netlens` with a password, then give it the built-in role **readonly**.
3. In Netlens install **Wazuh**, fill in both addresses, users and passwords. Wazuh makes its own certificates: fill in their **fingerprints** (or, in a lab, turn off *Verify TLS certificate*). **Test**, enable.

## Good to know

- Netlens only searches the indexer and reads the agent list; it never changes anything in Wazuh. The `POST` to `/security/user/authenticate` is how the Wazuh API hands out a session token.
- *Report* chooses from which severity up findings are read (medium by default); *Maximum findings* (5000) keeps the most serious ones. Findings that Wazuh is still evaluating (severity "-") are left out.
- An agent that registered as `any` and has no IPv4 address of its own (behind NAT, or the manager itself) cannot be matched to a device; the plugin's status names such agents.
- *Run diagnostic* makes a report with counts and field names only: no agent names, addresses, CVE numbers or secrets.

## What was tested

- Against a **real Wazuh 4.14.11** (single node in Docker) with a Debian 12 agent: 187 findings, of which 161 medium and up; the fix versions; logins with exactly the read-only rights above; a refused login. The test fixtures copy the shape of those documents (with made-up names and addresses).
- Paging through the index, the severity choice, certificate pinning and refusal, plain http refused, and the diagnostic report, against a simulated indexer and API.
- **Not tested on a real system:** Windows and macOS agents (the documents have the same fields), a Wazuh cluster with several indexer nodes, Wazuh 5.
