# silverfox-sweep

[![CI](https://github.com/lingxueji587-bot/silverfox-sweep/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/silverfox-sweep/actions/workflows/ci.yml)

**Read-only host triage for SilverFox / ValleyRAT.** Collects the host facts
that matter for this intrusion chain (BYOVD driver, service and scheduler
masquerades, registry run keys, Defender exclusions, known hashes/paths, C2
connections, OSS staging domains, named mutexes) and turns them into
structured findings with ATT&CK references.

Language: **English** | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

> Read-only by design. No files are deleted, no registry writes, no network
> probes. Everything it reports is evidence you can review before acting.

## Quick start

Requires Windows PowerShell 5.1+ (Windows 10/11, Server 2016+). No admin.

```powershell
# analyze the live host
.\silverfox-sweep.ps1

# machine-readable report
.\silverfox-sweep.ps1 -Json -OutFile report.json

# save a snapshot for offline/repeatable analysis
.\silverfox-sweep.ps1 -CollectOnly -CollectOut snapshot.json

# analyze a snapshot
.\silverfox-sweep.ps1 -SnapshotPath .\tests\fixtures\snapshot_hit.json

# also scan the configured directories for known file names
.\silverfox-sweep.ps1 -Deep
```

Exit codes: `0` no findings, `1` findings present.

## Findings

| ID | Severity | What it detects | MITRE |
| --- | --- | --- | --- |
| SF-SVC-001 | High | `TCLService` kernel driver (service masquerade) | T1543.003 |
| SF-SVC-002 | High | service/driver image path with a non-binary extension (e.g. `.jpg`) | T1543.003 |
| SF-REG-001 | High | `HKCU\Software\Micrkusite` registry key | T1112 |
| SF-REG-002 | Medium | Run value masquerading as `Alibaba/Tencent SecurityHealth*` | T1547.001 |
| SF-REG-003 | Medium | Defender exclusion pointing at a staging/temp directory | T1562.001 |
| SF-TASK-001 | Medium | `MicrosoftEdgeUpdateTask` + 6-8 char random suffix | T1053.005 |
| SF-TASK-002 | High | scheduled task adding a Defender exclusion (`Task1`) | T1562.001 |
| SF-FILE-001 | High | file matching a known SHA-256 | T1204.002 |
| SF-FILE-002 | High | known drop path (`ranchserv.jpg`, `scvhost.exe`) | T1105 |
| SF-NET-001 | High | TCP connection to a known C2 address | T1071.001 |
| SF-DNS-001 | Medium | DNS cache entry for a SilverFox OSS staging domain | T1071.001 |
| SF-MUTEX-001 | Medium | known named mutex | T1055 |

Severities are triage hints, not verdicts — correlate with the reported
evidence (path, hash, pid, task name, remote address).

## Snapshot format

A snapshot is a plain JSON object with a `host`, `collected_at`, `os` and a
`sectors` object:

```json
{
  "host": "SF-LAB",
  "collected_at": "2026-12-23T00:00:00Z",
  "os": "Microsoft Windows NT 10.0.14393.0",
  "sectors": {
    "run_keys":            [{ "hive": "HKLM", "key": "...\\Run", "name": "...", "value": "..." }],
    "micrkusite":          { "exists": true, "values": ["ehost", "ehost1"] },
    "defender_exclusions": ["C:\\lab\\xps_test"],
    "services":            [{ "name": "TCLService", "display_name": "TCLService", "binary_path": "\\??\\C:\\Windows\\Temp\\ranchserv.jpg", "start_mode": "Auto", "state": "Running" }],
    "scheduled_tasks":     [{ "name": "Task1", "path": "\\", "state": "Ready", "actions": [{ "execute": "cmd.exe", "arguments": "..." }] }],
    "files":               [{ "path": "C:\\Program Files\\Common Files\\scvhost.exe", "size": 149320, "sha256": "6d6b..." }],
    "tcp_connections":     [{ "remote_address": "8.218.106.149", "remote_port": 7000, "state": "Established", "owning_process": 1234 }],
    "dns_cache":           ["2027mz.oss-cn-hangzhou.aliyuncs.com"],
    "mutexes":             ["Global\\MicrkusiteUpdaterInstance"]
  }
}
```

The collector fills the same shape live; the fixtures under `tests/fixtures/`
are minimal examples.

## Files

```
silverfox-sweep.ps1         entry point
SilverFoxSweep.psm1         collector + analyzer
iocs/iocs.json              indicators (hash, paths, names, C2, DNS, mutexes)
tests/run_tests.ps1         unit + CLI smoke tests
tests/fixtures/*.json       hit / clean snapshots
```

## Extending

- Add indicators in `iocs/iocs.json` (`hashes`, `known_paths`, `file_names`,
  `c2_ips`, `dns_domains`, `mutexes`, `deep_scan_dirs`).
- Add a detector in `Invoke-SilverFoxSweep` using the existing IDs; keep the
  `Id/Severity/Category/Title/Evidence/Mitre/Reference` shape.
- Keep detectors side-effect free and evidence-oriented.

## Tests

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

Expected: `ALL TESTS PASSED`.

## Scope

Indicators here come from public reporting on the SilverFox / ValleyRAT
campaign (hashes, file names, domains, service/task names, C2 address). No
victim data, no samples, no live C2 infrastructure. Use against hosts you are
authorized to inspect.

## License

Apache-2.0. See [LICENSE](LICENSE).
