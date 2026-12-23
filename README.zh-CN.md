# silverfox-sweep

[![CI](https://github.com/lingxueji587-bot/silverfox-sweep/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/silverfox-sweep/actions/workflows/ci.yml)

**银狐 / ValleyRAT 主机只读排查工具。** 采集这条入侵链上真正关键的宿主事实
（BYOVD 驱动、服务与计划任务伪装、注册表 Run 键、Defender 排除项、已知
哈希/路径、C2 连接、OSS 暂存域名、命名互斥体），并输出带 ATT&CK 引用的
结构化发现。

语言：[English](README.md) | **简体中文** | [日本語](README.ja.md) | [한국어](README.ko.md)

> 设计上只读：不删除文件、不写注册表、不做网络探测。报告里的每一项都是
> 你可以先看证据再决定的线索。

## 快速开始

需要 Windows PowerShell 5.1+（Windows 10/11、Server 2016+），无需管理员。

```powershell
# 分析本机
.\silverfox-sweep.ps1

# 输出机器可读报告
.\silverfox-sweep.ps1 -Json -OutFile report.json

# 保存快照，便于离线/可重复分析
.\silverfox-sweep.ps1 -CollectOnly -CollectOut snapshot.json

# 分析快照
.\silverfox-sweep.ps1 -SnapshotPath .\tests\fixtures\snapshot_hit.json

# 额外按配置目录递归扫描已知文件名
.\silverfox-sweep.ps1 -Deep
```

退出码：`0` 无发现，`1` 有发现。

## 检测项

| ID | 级别 | 检测内容 | MITRE |
| --- | --- | --- | --- |
| SF-SVC-001 | 高 | `TCLService` 内核驱动（服务伪装） | T1543.003 |
| SF-SVC-002 | 高 | 服务/驱动镜像路径使用非二进制扩展名（如 `.jpg`） | T1543.003 |
| SF-REG-001 | 高 | `HKCU\Software\Micrkusite` 注册表键 | T1112 |
| SF-REG-002 | 中 | Run 值伪装成 `Alibaba/Tencent SecurityHealth*` | T1547.001 |
| SF-REG-003 | 中 | Defender 排除项指向暂存/临时目录 | T1562.001 |
| SF-TASK-001 | 中 | `MicrosoftEdgeUpdateTask` + 6–8 位随机后缀 | T1053.005 |
| SF-TASK-002 | 高 | 计划任务添加 Defender 排除项（`Task1`） | T1562.001 |
| SF-FILE-001 | 高 | 文件哈希命中已知 SHA-256 | T1204.002 |
| SF-FILE-002 | 高 | 已知落地路径（`ranchserv.jpg`、`scvhost.exe`） | T1105 |
| SF-NET-001 | 高 | TCP 连接到已知 C2 地址 | T1071.001 |
| SF-DNS-001 | 中 | DNS 缓存命中银狐 OSS 暂存域名 | T1071.001 |
| SF-MUTEX-001 | 中 | 已知命名互斥体 | T1055 |

级别只是排查提示，不是结论——请结合报告里的证据（路径、哈希、pid、
任务名、远端地址）判断。

## 快照格式

快照是普通 JSON：`host`、`collected_at`、`os` 和 `sectors` 对象。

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

采集器实时输出同样的结构；`tests/fixtures/` 下是最小示例。

## 文件

```
silverfox-sweep.ps1         入口
SilverFoxSweep.psm1         采集 + 分析
iocs/iocs.json              指标（哈希、路径、名字、C2、DNS、互斥体）
tests/run_tests.ps1         单元测试 + CLI 冒烟
tests/fixtures/*.json       命中 / 干净快照
```

## 扩展

- 在 `iocs/iocs.json` 增加指标（`hashes`、`known_paths`、`file_names`、
  `c2_ips`、`dns_domains`、`mutexes`、`deep_scan_dirs`）。
- 在 `Invoke-SilverFoxSweep` 里用现有 ID 规则新增检测项，保持
  `Id/Severity/Category/Title/Evidence/Mitre/Reference` 结构。
- 检测项保持无副作用、以证据为中心。

## 测试

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

期望输出：`ALL TESTS PASSED`。

## 范围说明

指标来自公开的银狐 / ValleyRAT 活动报告（哈希、文件名、域名、服务/任务名、
C2 地址）。不含受害者数据、样本、真实 C2 基础设施。仅用于你已获授权检查的主机。

## 许可证

Apache-2.0，见 [LICENSE](LICENSE)。
