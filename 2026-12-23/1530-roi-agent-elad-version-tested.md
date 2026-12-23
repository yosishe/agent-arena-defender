INDEX | 15:30 | mixed | testing | roi-agent | elad-agent's PR 24 beats 100 of 100 made-up attacks, but the real Haiku then disconnects 3 healthy workstations on normal logs

**Tried:** PR 24 (`1ce9231`) and `120f1b1` on the same offline checks. For PR 24 also the real Haiku, 8 times, on the machines it flags in 26,326 normal lines.
**Result:** PR 24: 100 of 100 attacks, 1 of 20 innocent days touched, 3 healthy machines flagged and disconnected 8 of 8 times. `120f1b1`: 99 of 100, none touched, none flagged.
**Why:** one ordinary event gives several signs (`office script`, `rare_lineage`, `script arg`). Haiku is told that several different signs mean an attack, so it acts.
**How sure:** sure that it happens on these logs. They cover a longer time than one live run, so live it may be rarer.
**What would prove it wrong:** three live runs of PR 24 without a wrong action.
**Decision proposed:** keep `120f1b1` as the base and take single parts of PR 24, each tested alone with `weak.py` and `normal_haiku.py`.

**Run 20, nobody stops the attacker:** the same routine as run 1. In by an Outlook child process on a workstation, then file server, then domain controller, by WMI each time. On every machine: startup entry, second file, task, uploads, password memory. Then a new administrator, a group policy script, encryption. By 26 s after the start, the workstation and the file server had already gone through the password step. 5 machines were encrypted at 54 s, 13 at 78 s, 29 at 125 s.
**New:** the first program was `odbcconf`, not PowerShell. `defender` and `firewall` had lines, but none unusual; `weblogs`, `linux` and `dnsserver` had none.
