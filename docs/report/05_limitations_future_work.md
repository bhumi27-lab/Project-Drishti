# 5. Limitations and future work

## 5.1 Limitations

### Data and evaluation

- **Small dataset.** The data is 6 recorded attack scenarios (10 alerts) and 7 background recordings: 1,620 events, about 8 minutes from two domain controllers and one workstation. One alert moves a rate by 10 points, and another network or attack set would give different numbers.
- **Fallback checks fitted to the data.** PsExec, PowerShell and process injection are detected only by fallback checks written from these same recordings, so Drishti's detection on these scenarios is better than it would be on new data. Part of 6/6 against Sigma-only's 4/6 is by construction.
- **Background chosen to be quiet.** The background slices were cut where no rule fires, so zero false positives is partly by construction. The Isolation Forest was trained on the same background.
- **Almost no harmless alerts.** All 6 alerts with a settled verdict are malicious. The evaluation therefore shows whether the Detective recognises attacks, not whether it would wrongly accuse harmless admin activity.
- **One labeller, team-proposed routes.** Labels come from the process tree, reviewed by one person, with 103 events left uncertain. The expected routes were proposed by the team, not decided by analysts, and T1033's route was changed from dismiss to human before scoring.
- **A label that does not match the recording.** The "PsExec" (T1021.002) recording runs a credential-dumping test (Atomic T1003.004) through PsExec. The Detective's answer (credential dumping) describes the command, but it is scored as a miss against the locked label.
- **Machine time only.** Response times stop at the Gate when a person is asked; no analyst time was measured.
- **Evaluated with one model.** All Phase 8 numbers are from Nemotron Super through the API. The default local model (Llama 3.2 3B) was not evaluated, and its results would differ.
- **Explanation quality not yet scored.** The team's blind scores are pending (chapter 3, section 3.5). The scorers are also the authors.

### System

- **Mostly a person decides.** With the calibrated settings, 28 of 30 runs went to a person. MITRE cosine similarities of about 0.46–0.67 keep scores below 0.80. The Gate is cautious by design, but this is also a cost.
- **Simulated mitigation only.** `block_ip`, `kill_process` and `isolate_host` are recorded and honoured by the replayer, but nothing touches a real firewall or endpoint, and real mode refuses every action. The recorded attacks have no network events, so `block_ip` is rarely possible.
- **History never measured.** The history signal needs analyst decisions on the same host. None existed during evaluation, so its effect is untested.
- **Isolation Forest separation is narrow.** Attacks score 0.60–0.67, against a background p95 of 0.601. It is one signal, not a detector, and it raises no alerts on its own.
- **Windows Sysmon only.** There is no parser yet for Linux, network or cloud logs.
- **LLM costs.** Nemotron sends alert text off the machine and needs a key, network access and credits. A decision takes 28–132 s, most of it the model's reasoning and the 10 s quiet wait. Llama 3.2 3B is local but weaker.
- **An LLM can state false details.** One explanation got an access mask wrong (the `0x1410` slip). The dashboard shows the raw events next to the explanation, but nothing checks every claim automatically.
- **Single node.** There is one worker, one PostgreSQL and one ChromaDB, with no authentication on the dashboard and no production-scale ingestion (Kafka, ELK).

## 5.2 Future work

- **Learn from real analyst decisions.** Collect Approve/Reject decisions from the dashboard, then rerun `evaluation/calibrate.py` to learn the gate weights and profiles, and give the history signal real data. Change a weight only if it holds up with each scenario left out.
- **More and harder data.** Record more ATT&CK techniques and longer, noisier background, including harmless admin activity that looks suspicious (PsExec by admins, scheduled tasks, whoami). Add a second labeller and measure agreement.
- **Sigma rules instead of fallback checks.** Write or adopt Sigma rules for PsExec without `PSEXESVC.exe`, for encoded PowerShell variants and for process injection, so detection no longer depends on checks fitted to the recordings.
- **Evaluate local models.** Run the same harness with Llama 3.2 3B and larger local models (8B–70B via Ollama), and compare accuracy, consistency, latency and cost against Nemotron.
- **Check the explanation automatically.** Verify every field the LLM cites (process, access mask, command line) against the events before showing it, and flag mismatches like the `0x1410` slip.
- **Better retrieval.** Raise MITRE similarities with richer technique documents (detection notes, data sources) or a security-tuned embedding model, so confident cases can reach the threshold without lowering it.
- **More knowledge sources.** CVE data, threat-intelligence feeds and the organisation's own past incidents for RAG.
- **Real response adapters.** Windows Firewall / iptables for `block_ip`, and EDR APIs for `kill_process` and `isolate_host`, behind the existing allowlist guard, real-mode flag and UI confirmation. Add automatic rollback and expiry.
- **More log sources.** Parsers for Linux auditd, Zeek or Suricata network logs and cloud audit logs into the same `NormalizedEvent`.
- **Production concerns.** Streaming ingestion, several workers, authentication and roles on the dashboard, and alert deduplication across hosts.
