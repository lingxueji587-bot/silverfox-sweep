# silverfox-sweep

[![CI](https://github.com/lingxueji587-bot/silverfox-sweep/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/silverfox-sweep/actions/workflows/ci.yml)

**SilverFox / ValleyRAT 向けの読み取り専用ホストトリアージ。** この侵入チェーンで
重要なホスト上の事実（BYOVD ドライバー、サービス/スケジューラの偽装、レジストリの
Run キー、Defender の除外設定、既知のハッシュ/パス、C2 接続、OSS ステージング
ドメイン、名前付きミューテックス）を収集し、ATT&CK の参照付きで構造化された
検出名を出力します。

言語: [English](README.md) | [简体中文](README.zh-CN.md) | **日本語** | [한국어](README.ko.md)

> 設計上は読み取り専用です。ファイル削除、レジストリ書き込み、ネットワーク
> プローブは行いません。報告の各項目は、判断する前にエビデンスを確認できる
> 手がかりです。

## クイックスタート

Windows PowerShell 5.1 以上（Windows 10/11、Server 2016 以上）が必要です。管理者権限は不要。

```powershell
# ホストを解析
.\silverfox-sweep.ps1

# 機械可読なレポート
.\silverfox-sweep.ps1 -Json -OutFile report.json

# オフライン/再現可能な解析のためにスナップショットを保存
.\silverfox-sweep.ps1 -CollectOnly -CollectOut snapshot.json

# スナップショットを解析
.\silverfox-sweep.ps1 -SnapshotPath .\tests\fixtures\snapshot_hit.json

# 設定済みのディレクトリを既知のファイル名で再帰的にスキャン
.\silverfox-sweep.ps1 -Deep
```

終了コード: `0` 検出なし、`1` 検出あり。

## 検出項目

| ID | 深刻度 | 検出内容 | MITRE |
| --- | --- | --- | --- |
| SF-SVC-001 | 高 | `TCLService` カーネルドライバー（サービスの偽装） | T1543.003 |
| SF-SVC-002 | 高 | サービス/ドライバーのイメージパスが非バイナリ拡張子（例: `.jpg`） | T1543.003 |
| SF-REG-001 | 高 | レジストリキー `HKCU\Software\Micrkusite` | T1112 |
| SF-REG-002 | 中 | `Alibaba/Tencent SecurityHealth*` に偽装した Run 値 | T1547.001 |
| SF-REG-003 | 中 | ステージング/一時ディレクトリを指す Defender 除外設定 | T1562.001 |
| SF-TASK-001 | 中 | `MicrosoftEdgeUpdateTask` + 6〜8 文字のランダムサフィックス | T1053.005 |
| SF-TASK-002 | 高 | Defender 除外を追加するスケジュールタスク（`Task1`） | T1562.001 |
| SF-FILE-001 | 高 | 既知の SHA-256 と一致するファイル | T1204.002 |
| SF-FILE-002 | 高 | 既知のドロップパス（`ranchserv.jpg`、`scvhost.exe`） | T1105 |
| SF-NET-001 | 高 | 既知の C2 アドレスへの TCP 接続 | T1071.001 |
| SF-DNS-001 | 中 | SilverFox の OSS ステージングドメインが DNS キャッシュに存在 | T1071.001 |
| SF-MUTEX-001 | 中 | 既知の名前付きミューテックス | T1055 |

深刻度はトリアージの目安であり、判定ではありません。レポートのエビデンス
（パス、ハッシュ、pid、タスク名、リモートアドレス）と組み合わせて判断してください。

## スナップショット形式

スナップショットは `host`、`collected_at`、`os`、`sectors` からなる通常の JSON です。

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

コレクターは同じ構造をそのまま出力します。`tests/fixtures/` に最小の例があります。

## ファイル構成

```
silverfox-sweep.ps1         エントリポイント
SilverFoxSweep.psm1         コレクターとアナライザー
iocs/iocs.json              指標（ハッシュ、パス、名前、C2、DNS、ミューテックス）
tests/run_tests.ps1         ユニットテストと CLI スモークテスト
tests/fixtures/*.json       ヒット / クリーンのスナップショット
```

## 拡張

- `iocs/iocs.json` に指標を追加（`hashes`、`known_paths`、`file_names`、`c2_ips`、
  `dns_domains`、`mutexes`、`deep_scan_dirs`）。
- `Invoke-SilverFoxSweep` に既存 ID の形で検出を追加し、
  `Id/Severity/Category/Title/Evidence/Mitre/Reference` の構造を保つ。
- 検出は副作用なし、エビデンス中心に保つ。

## テスト

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

期待される出力: `ALL TESTS PASSED`。

## スコープ

指標は SilverFox / ValleyRAT キャンペーンの公開レポートに由来します（ハッシュ、
ファイル名、ドメイン、サービス/タスク名、C2 アドレス）。被害者のデータ、サンプル、
実際の C2 インフラは含みません。検査を許可されたホストに対してのみ使用してください。

## ライセンス

Apache-2.0。[LICENSE](LICENSE) を参照。
