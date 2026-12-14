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

The first version of this detection produced zero results. Two separate issues had to be fixed before a single 4625 reached the index.

### 2.1 Windows was not auditing failed logons

Even with a working pipeline there were no 4625 events, because *Audit Logon* failures were not enabled. This is the local security policy change that fixed it:

```
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /get /subcategory:"Logon"
```

Verify with `auditpol /get` before touching any search. If failures are not being audited, no detection will ever fire.

### 2.2 The forwarder was not sending to an indexer

The endpoint was collecting data that never arrived. The forwarder configuration that fixed it:

`inputs.conf`

```ini
[WinEventLog://Security]
disabled = 0
start_from = oldest
current_only = 0
evt_resolve_ad_obj = 1
checkpointInterval = 5
index = endpoint
```

`outputs.conf`

```ini
[tcpout]
defaultGroup = primary_indexer

[tcpout:primary_indexer]
server = 127.0.0.1:9997
```

Then confirm the data is actually landing before writing a search:

```spl
index=endpoint sourcetype=WinEventLog:Security
| stats count BY EventCode
```

A detection rule is only as good as the telemetry underneath it. The most common reason a rule "does not fire" is that the event was never written.

---

## 3. Generating the test traffic

The failed and successful logons were generated from PowerShell against the loopback address, which produces network logons (type 3) rather than console logons.

```powershell
# 7 failed network logons
1..7 | ForEach-Object {
    net use \\127.0.0.1\IPC$ /user:lab_user "WrongPassword$_" 2>$null
    Start-Sleep -Seconds 2
}
net use \\127.0.0.1\IPC$ /delete 2>$null

# then 4 successful ones
1..4 | ForEach-Object {
    net use \\127.0.0.1\IPC$ /user:lab_user "CorrectPassword"
    net use \\127.0.0.1\IPC$ /delete 2>$null
}
```

The same pattern with two attempts generates the benign control case for `normal_user`.

---

## 4. Detection logic

### 4.1 Failed logons per account

```spl
index=endpoint sourcetype=WinEventLog:Security EventCode=4625 Account_Name!="-"
| stats count AS failed BY Account_Name
| sort -failed
```

### 4.2 The correlation search

Counts failed and successful logons per account inside the search window and returns only accounts that cross both thresholds.

Two details matter here:

- The success side is restricted to logon types 2, 3 and 10. A service logon (type 5) or an unlock (type 7) is not evidence that a guessed password worked.
- `dc(Source_Network_Address)` separates a single-source brute force from a password spray coming from many addresses.

```spl
index=endpoint sourcetype=WinEventLog:Security
        (EventCode=4625 OR (EventCode=4624 Logon_Type IN (2,3,10)))
        Account_Name!="-"
| stats count(eval(EventCode=4625)) AS failed
        count(eval(EventCode=4624)) AS success
        dc(Source_Network_Address) AS src_count
        values(Source_Network_Address) AS src
  BY Account_Name
| where failed >= 5 AND success >= 1
| sort -failed
```

The time window is set on the saved search, not in the search text. It is 15 minutes, matching the schedule, so a failure from an old window is never counted against a success from a new one.

### 4.3 Saved alert

| Setting | Value |
|---|---|
| Name | `SOC_T1110_Brute_Force_Followed_By_Success` |
| Schedule | `*/15 * * * *` |
| Window | Last 15 minutes |
| Trigger | Number of results > 0 |
| Action | Add to Triggered Alerts |

---

## 5. Dashboard: SOC Detection Lab

| Panel | Chart type | What it answers |
|---|---|---|
| Failed logons by account | Table | Who is being targeted |
| Failed logons over time | Line chart | When the attempt happened |
| T1110 correlation | Table | Which account crossed both thresholds |
| Total failed logons (4625) | Single value | Volume at a glance |
| Top source addresses | Table | Where it came from |
| Success vs failure by account | Table | The account against its own baseline |
| Failed logons by logon type | Table | Console, network or RDP |

![SOC Detection Lab dashboard](screenshots/dashboard.png)

![SOC Detection Lab dashboard, lower panels](screenshots/dashboard-2.png)

The two images are the same dashboard, scrolled. The first shows the correlation panel and the failed-logon summary, the second shows the remaining panels.

---

## 6. Test cases

Both cases were generated deliberately, so the detection was judged on a known-bad and a known-good input rather than on whatever happened to be in the log.

| Account | Behaviour | Expected | Result |
|---|---|---|---|
| `lab_user` | 7 failed logons, then 4 successful | Fires | Fired |
| `normal_user` | 2 failed logons, then 2 successful | Does not fire | Correctly filtered |

The second case matters more than the first. A rule that fires on everything has not been tested, it has only been shown to produce output. `normal_user` is the false-positive control.

---

## 7. MITRE ATT&CK

| Technique | ID | Where it appears |
|---|---|---|
| Brute Force | [T1110](https://attack.mitre.org/techniques/T1110/) | Repeated 4625 against one account |
| Password Guessing | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Many passwords against a single account |
| Password Spraying | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Not covered by this detection, see limitations |
| Valid Accounts | [T1078](https://attack.mitre.org/techniques/T1078/) | The 4624 that follows a successful guess |

---

## 8. Triage path

1. Identify the source address and whether it is internal or external.
2. Check the logon type. Type 2 is console, 3 is network, 10 is RDP, and they tell different stories.
3. Count the failures and measure the gap between the first failure and the success.
4. Read the 4625 `Sub_Status` code. `0xC000006A` is a wrong password, `0xC0000064` is a username that does not exist, and the difference matters.
5. Look at what the account did after the logon: 4688 process creation, 4672 privilege assignment, 4720 account creation.
6. Check whether the same source touched other accounts.
7. Decide: benign (expired password, misconfigured service) or escalate.

---

## 9. Known limitations

Each of these is a real gap, not a disclaimer.

- **The failures and the success are counted in one window, not ordered.** The search proves both happened close together. It does not prove the failures came first. Section 10 has the ordered version.
- **The test traffic came from loopback.** The source address is `127.0.0.1`, so logon type 3 shows the logon came over the network stack rather than from the console. It is not evidence of an external attacker.
- **Single endpoint.** There is no cross-host correlation, so a slow password spray across many accounts would not be caught.
- **Fixed threshold.** Five failures is a lab value. Production tuning would vary by account type and exclude service accounts, for example through a lookup of known service accounts.
- **The success side is filtered, not matched.** The correlation restricts successful logons to types 2, 3 and 10, but it does not require the success to come from the same source address as the failures. `src_count` makes the difference visible, it does not enforce it.

---

## 10. Next iteration

The first item is the one that matters. `streamstats` with `current=f` counts only the events that came before the current one, so a 4624 is returned only when at least five 4625 events for the same account preceded it. That is a sequence, not a coincidence.

```spl
index=endpoint sourcetype=WinEventLog:Security
        (EventCode=4625 OR EventCode=4624) Account_Name!="-"
| sort 0 + _time
| streamstats current=f
    count(eval(EventCode=4625)) AS fails_before
  BY Account_Name
| where EventCode=4624 AND fails_before >= 5
| table _time Account_Name Source_Network_Address fails_before
```

Note the absence of a `window`. A `window=20` would only look at the last twenty events, so a long run of unrelated events between the failures and the success would reset the count and the sequence would be missed.

Other items:

- A second host, with the traffic generated across the network instead of loopback
- Threshold tuning by account type, with a service-account lookup
- Alert throttling so a persistent attempt does not fire on every schedule
- 4672 and 4688 folded into the correlation to show post-logon activity

---

## Repository contents

```
README.md
queries/detection_queries.spl
screenshots/dashboard.png
screenshots/dashboard-2.png
```

`queries/detection_queries.spl` holds the same searches as this README, plus the supporting searches used during the build.
