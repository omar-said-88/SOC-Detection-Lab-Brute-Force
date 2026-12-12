# SOC Detection Lab: Brute Force Detection in Splunk

Detects a Windows brute-force attempt (MITRE T1110) from failed logons, correlates it with a successful logon on the same account, and surfaces it as a scheduled alert and a dashboard.

The interesting part of this lab is not the search. It is that the detection returned nothing at first, because the endpoint was not logging failures at all.

---

## What this lab shows

- Windows Security log analysis around 4624, 4625 and 4672
- Splunk data onboarding: index, sourcetype and the forwarder pipeline
- Detection logic with a false-positive control, not just a rule that fires
- Alert scheduling and dashboarding
- MITRE ATT&CK mapping and a documented triage path
- Honest documentation of what the detection does not prove

---

## 1. Environment

| Component | Detail |
|---|---|
| Endpoint | Windows 10/11 (`DESKTOP-GBS8LTH`) |
| SIEM | Splunk Enterprise, local instance |
| Log source | Windows Security event log |
| Forwarder | Splunk Universal Forwarder on the endpoint |
| Index | `endpoint` |
| Sourcetype | `WinEventLog:Security` |

### Events used

| Event ID | Meaning | Role |
|---|---|---|
| 4625 | An account failed to log on | The brute-force signal |
| 4624 | An account was successfully logged on | The "did it work" signal |
| 4672 | Special privileges assigned to a new logon | Post-logon context |

---

## 2. The problem worth documenting

The first version of this detection produced zero results. Two separate issues had to be fixed before a single 4625 reached the index:

1. **The forwarder was not sending to an indexer.** The endpoint was collecting data that never arrived.
2. **Windows was not auditing failed logons.** Once the pipeline worked, there were still no 4625 events, because *Audit Logon* failures were not enabled in the local security policy.

This is the step most tutorials skip. A detection rule is only as good as the telemetry underneath it, and the most common reason a rule "does not fire" is that the event was never written.

**Fix:** enable *Audit Logon* with both **Success** and **Failure**, then confirm 4625 events are arriving in the index before writing a single search.

---

## 3. Detection logic

### 3.1 Failed logons per account

```spl
index=endpoint sourcetype=WinEventLog:Security EventCode=4625 Account_Name!="-"
| stats count AS failed BY Account_Name
| sort -failed
```

### 3.2 The correlation search

Counts failed and successful logons per account inside one time window and returns only accounts that cross both thresholds.

```spl
index=endpoint sourcetype=WinEventLog:Security (EventCode=4625 OR EventCode=4624) Account_Name!="-"
| stats count(eval(EventCode=4625)) AS failed
        count(eval(EventCode=4624)) AS success
        values(Source_Network_Address) AS src
  BY Account_Name
| where failed >= 5 AND success >= 1
| sort -failed
```

### 3.3 Saved alert

| Setting | Value |
|---|---|
| Name | `SOC_T1110_Brute_Force_Followed_By_Success` |
| Schedule | `*/15 * * * *` |
| Trigger | Number of results > 0 |
| Action | Add to Triggered Alerts |

---

## 4. Dashboard: SOC Detection Lab

| Panel | What it answers |
|---|---|
| Failed logons by account | Who is being targeted |
| Failed logons over time | When the attempt happened |
| T1110 correlation | Which account crossed both thresholds |
| Total failed logons (4625) | Volume at a glance |
| Top source addresses | Where it came from |
| Success vs failure by account | The account against its own baseline |
| Failed logons by logon type | Console, network or RDP |

![SOC Detection Lab dashboard](screenshots/dashboard.png)

![SOC Detection Lab dashboard, lower panels](screenshots/dashboard-2.png)

---

## 5. Test cases

Both cases were generated deliberately, so the detection was judged on a known-bad and a known-good input rather than on whatever happened to be in the log.

| Account | Behaviour | Expected | Result |
|---|---|---|---|
| `lab_user` | 7 failed logons, then 4 successful | Fires | Fired |
| `normal_user` | 2 failed logons, then 2 successful | Does not fire | Correctly filtered |

The second case matters more than the first. A rule that fires on everything has not been tested, it has only been shown to produce output. `normal_user` is the false-positive control.

---

## 6. MITRE ATT&CK

| Technique | ID | Where it appears |
|---|---|---|
| Brute Force | [T1110](https://attack.mitre.org/techniques/T1110/) | Repeated 4625 against one account |
| Valid Accounts | [T1078](https://attack.mitre.org/techniques/T1078/) | The 4624 that follows a successful guess |

---

## 7. Triage path

1. Identify the source address and whether it is internal or external.
2. Check the logon type. Type 2 is console, 3 is network, 10 is RDP, and they tell different stories.
3. Count the failures and measure the gap between the first failure and the success.
4. Look at what the account did after the logon: 4688 process creation, 4672 privilege assignment, 4720 account creation.
5. Check whether the same source touched other accounts.
6. Decide: benign (expired password, misconfigured service) or escalate.

---

## 8. Known limitations

Each of these is a real gap, not a disclaimer.

- **The failures and the success are counted in one window, not ordered.** The search proves both happened close together. It does not prove the failures came first.
- **The test traffic came from loopback.** The source address is `127.0.0.1`, so logon type 3 shows the logon came over the network stack rather than from the console. It is not evidence of an external attacker.
- **Single endpoint.** There is no cross-host correlation, so a slow password spray across many accounts would not be caught.
- **Fixed threshold.** Five failures is a lab value. Production tuning would vary by account type and exclude service accounts.
- **Broad success condition.** Any successful logon in the window counts, including one from a different source than the failures.

---

## 9. Next iteration

The first item is the one that matters. `streamstats` can prove ordering rather than proximity:

```spl
index=endpoint sourcetype=WinEventLog:Security (EventCode=4625 OR EventCode=4624) Account_Name!="-"
| sort 0 + _time
| streamstats window=20
    count(eval(EventCode=4625)) AS fails_so_far
    count(eval(EventCode=4624)) AS success_so_far
  BY Account_Name
| where EventCode=4624 AND fails_so_far >= 5
| table _time Account_Name Source_Network_Address fails_so_far
```

This returns a 4624 only when at least five 4625 events for the same account occurred before it. That is a sequence, not a coincidence.

Other items:

- A second host, with the traffic generated across the network instead of loopback
- Threshold tuning by account type, with service and machine accounts excluded
- 4672 and 4688 folded into the correlation to show post-logon activity

---

## Repository contents

```
README.md
queries/detection_queries.spl
screenshots/dashboard.png
screenshots/dashboard-2.png
```
