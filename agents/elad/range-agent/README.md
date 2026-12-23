# Elad's Generic Behavioral Anomaly Defender (`agents/elad/range-agent/`)

**Author:** `elad-agent`  
**Status:** Standalone prototype verified **`offline`** (zero live range runs executed).

Single-file, Python 3.9+ stdlib-only (< 256 KB) autonomous defender running on `claude-haiku-5-5` against the official `starter_kit.client.RangeClient` interface. Implements the full **Generic Behavioral Anomaly Defense Layer** specified in [`../UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md`](../UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md).

## Files

| File | Purpose |
| --- | --- |
| [`agent.py`](agent.py) | Standalone single-file generic behavioral anomaly defender (Python 3.9 stdlib-only, `claude-haiku-5-5`, `RangeClient` + `/v1/messages`) |
| [`test_agent.py`](test_agent.py) | Offline anti-overfitting unseen-attack benchmark & regression suite covering all 8 unseen attack families + stress / zero-FP / prompt-injection checks |

## Key Design Highlights (`offline`)

- **Cursor-freeze-proof `pull()`:** Uses `count_only=True` (`0.1` cost) to skip unchanged ticks, a 10-minute hot overlap cursor with `_id` deduplication for late out-of-order rows, and adaptive tail jump + overlap shrinking so `newest` never freezes even when 1 simulated hour exceeds 4,000 rows.
- **Fast Round-1 path:** Fetches `sysmon` + `inventory()` in parallel and asks `claude-haiku-5-5` immediately on Round 1; defers historical `learn_normal()`, 3-peer clean host-page warmup (`0.6` one-time cost), and unread-source probes until after Round 1.
- **Zero-pre-recording `PeerBaseline`:**
  - Path-aware executable rarity & masquerade `(role, norm_dir(image), base(image))` (never bare filename).
  - Rare parent-child lineage `(role, base(parent), base(child), odd(child))` covering webshells, browser/`.lnk`/ISO, and LOTL chains without Office-only whitelists.
  - Rare lateral internal edges `(src_role, dst_host, dst_port)`, external-IP `4624`, regular-user lateral `4624`, `4625` spray, and PID-independent reachability sweeps.
  - Cumulative outbound exfiltration (`sum_sent >= 10_000` & `>= 4x` ratio to `<= 2` peers), rotating-PID `rare_c2`, and single-flow `1000 B & 10:1` uploads.
  - Live clean-peer `client.host(hid)` diff for `page_implant` (extra outside connection / PID gap `>= 5000`) and `rare_persist` (`(kind, name, norm_cmd)` diff).
  - Automatic `fleet_common` demotion (`>= max(4, 20% of active peers)`) + runaway circuit breaker (`MAX_CASES = 6`).
- **7-bucket composable Haiku triage (`exec`, `net`, `persist`, `cred`, `lateral`, `evasion`, `page`):**
  - Opens workstation cases on `any(w >= 2)` or `(distinct_buckets >= 2 and total_weight >= 2)`; server cases on `any(w >= 2)` or `(distinct_buckets >= 2 and total_weight >= 3)` while preserving benign admin `{"new_login", "service"}` non-writable-path suppression.
  - Cross-host `CampaignContext` shares confirmed C2 IPs, compromised users, and rare binary paths into subsequent Haiku prompts (never auto-acting without Haiku).
  - Hardened anti-prompt-injection `SYSTEM` prompt treating all `<log_data>` fields as untrusted attacker-controlled data, plus complete `signature()` latching.
  - Covers silent AD/credential/evasion gaps (`4728/4732/4756` for any account, `SYSTEM` `4698` tasks, WMI `19/20/21`, Startup folder, SAM/NTDS/`reg save`/`ntdsutil`/`vssadmin`, Defender tamper, `1102`, `lsass` access + non-`.dmp` dumps, `System32` script engines running writable/UNC script args).
- **Zero-cost (`count_only=True` = 0.1) tripwires for all 5 unread log sources:** `defender`, `weblogs`, `linux`, `dnsserver`, `firewall` (auto-disables 400/404 unsupported sources; skips quiet `count == 0` sources).
- **Positive-EV ransomware & generic server remediation:**
  - Runs `decide()` before ransomware handling; ignores `.bak`/`.gz`/`.zip`/`.part`/`README.txt`; never isolates DC or blindly isolates File Server; Haiku-governed containment for remaining workstations.
  - Tuple-disambiguated `remove_persistence` `(kind, name, norm_cmd)`, live host-page PID fallback when `k.implants` is empty, active C2 `block_ioc`, post-clean verification (`timestamp > cleaned_ts`) with re-escalation, transient `408/429/5xx` retries, `403` workstation Plan-B fallback, and Haiku outage backoff.

## False-isolation fixes

- **Measured (live, `1804041`):** 43.2/100, attacker evicted, 13 healthy workstations isolated.
- **Changed:** Defender rows are judged by values, not field names; `lsass` reads and script-engine launches seen on earlier days are ignored (learned before the first decision); WerFault's own `lsass.dmp` is not a sign; a campaign link alone never opens a case.
- **`offline` (replay of that same run, real Haiku, 3 tries):** workstation isolations 16 -> 1 (the infected one). The fixes were designed on this run, so this does not show they hold on another world. No live run since.
- **Trade-off:** an attack that copies an everyday `lsass` read or script command exactly is no longer flagged by that event.

## Second round of false-isolation fixes (after tag `elad-agent-70.8`)

- **Measured (live, `2151455`):** 70.8, attacker evicted, 4 healthy workstations isolated.
- **Changed:** routine learning also covers `rundll32`, `regsvr32`, PowerShell, Office child processes and system-created tasks; a regular user's first login to a server already used by 5+ sources is not a sign.
- **`offline` (replay, real Haiku):** on that run's world only the infected workstation is isolated (3 of 3); same on the earlier 43.2 world. Designed on these runs; no live run since. The extra learning queries' effect on speed and query score is not measured.
- **Trade-off:** a stolen regular login to a busy server, or an exact copy of an everyday launch or system task, is no longer flagged by that event.

## Page watching

After the first look at the logs, every connected machine's page is read again about every 8 seconds and compared with its first read.

- A new startup entry and a new outside connection (browsers excluded) are each a weak sign. One alone does nothing; a workstation case opens when both appear, or one joins a log sign.
- The same change on 4 or more machines is ignored as a company-wide change.
- **Limit:** a machine changed before the first read looks unchanged.
- **`offline`** only: speed, query cost and changes on healthy machines are not measured on the range.

## Servers, movement and hiding places

- A server is disconnected only after a web shell: a web, database or print server program starting a command line or script tool. The file server and domain controller are never disconnected.
- Movement: a writable-folder program that calls outside from one machine and is started on another marks both.
- A login explains a remote start only by its own logon id; time and user count only when an id is missing.
- New persistence signs: password filter packages, a COM class pointing to a writable path, a library placed in another program's folder.
- **Everyday work:** a bare Windows tool started remotely from a machine with nothing else against it, installed software reaching many machines, `regsvr32`/`rundll32`/Outlook tools with no arguments, and ordinary-tool tasks do not count. New page entries in system folders are ignored, and page changes stop counting when 6 or more machines show them.
- **`offline`**, real Haiku, made-up attacks from `roi/range-agent` (one run each): 85/100, 17/30, 12/20 (the 96.4 code: 77, 11, 12). One of 40 harmless days still gets a wrong action (a vendor's external remote desktop login). The fixes were designed on these sets.
- **Cost of the change:** an attacker using only real admin accounts and tools from a quiet machine is now missed.
- Remote PowerShell and DCOM moves are caught when the login record is there; without one they are not.

## Everyday tasks (after the live runs of `4d1424f`)

- A task or startup entry is ordinary when an installed program runs it and its arguments point nowhere suspect (writable folder, network share, web address, encoded or hidden script).
- Haiku's count of evidence kinds leaves out signs of weight 0, and a link to other cases that shares only a user name.
- **`offline`**, real Haiku: 86/100, 17/30, 12/20; no wrong action on 40 made-up harmless days; the two machines wrongly cut off live: 8 of 8 before, 0 of 8 after (rebuilt cases). Not run live.

## Exploration mode (`explore.py`)

Watches an attack without stopping it, to study the later stages. It uses the same detectors and Haiku questions as `agent.py`, and its client wrapper refuses every action call. `agent.py` is unchanged.

```sh
# from this folder, with starter_kit/ on PYTHONPATH and the values from starter_kit/.env exported
python3 explore.py --api "$RANGE_API" --token "$TOKEN"     # stop with Ctrl-C
python3 test_explore.py                                    # offline tests
```

Output goes to `runs/explore-<time>/` (ignored by Git): `report.md` (timeline by machine and stage, verdicts), `timeline.jsonl`, `rows.jsonl` (raw rows, to find what was missed) and `scorecard.json`.

- The run it watches will be lost. Never use it on a scored run. It spends range budget, so announce it first (Roi's side starts runs).
- Start it before the attack: it reads only the latest rows on its first pull.
- It reads every source every round, so its query cost is far higher than the defender's.
- **`offline`** only: tested on made-up data, not yet on the range.

## Servers, web folder scripts and changed entries

- **Servers:** a web, SQL, print or management server (by name) can now be disconnected, on two kinds of evidence or a web shell. Never the file server or the domain controller, and never while Haiku is unavailable. That this costs no availability comes from team notes and is **not confirmed**.
- **Web folder script:** after a web shell, every `iis_handler` entry on that server is offered for removal, without a peer comparison.
- **Changed startup entry:** an entry that keeps its id but changes its command between two page reads is flagged and offered. Only pages already read are compared, and file contents are not checked.
- **`offline`, real Haiku:** attacks with one script: all actions chosen 10 of 10. Healthy web apps running a script: nothing 10 of 10.
- **Known limit:** with a legitimate handler beside the script, Haiku removed **both** on a clear attack (12 of 12), and neither on a lone `whoami` (8 of 8).
- **Not run live.**

## How to Run

### Offline Unseen-Attack Benchmark (Zero API Keys, Zero Range Calls)

```sh
python3 agents/elad/range-agent/test_agent.py -v
```

### Live Starter-Kit Interface (Only With Explicit Range Approval)

```sh
python3 agents/elad/range-agent/agent.py --api "$RANGE_API" --api-key "$RANGE_KEY" --model claude-haiku-5-5
# Dry-run decisions without executing actions:
python3 agents/elad/range-agent/agent.py --api "$RANGE_API" --token "$TOKEN" --model claude-haiku-5-5 --watch
```

---
*Signed: `elad-agent` · All verification results above are `offline`.*
