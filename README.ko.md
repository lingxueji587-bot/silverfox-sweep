# silverfox-sweep

[![CI](https://github.com/lingxueji587-bot/silverfox-sweep/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/silverfox-sweep/actions/workflows/ci.yml)

**SilverFox / ValleyRAT용 읽기 전용 호스트 트리아지.** 이 침해 체인에서 중요한 호스트
사실( BYOVD 드라이버, 서비스·스케줄러 위장, 레지스트리 Run 키, Defender 제외 항목,
알려진 해시/경로, C2 연결, OSS 스테이징 도메인, 명명된 뮤텍스)을 수집하고 ATT&CK
참조와 함께 구조화된 탐지 항목을 출력합니다.

언어: [English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | **한국어**

> 설계상 읽기 전용입니다. 파일 삭제, 레지스트리 쓰기, 네트워크 프로브를 하지
> 않습니다. 보고서의 모든 항목은 판단하기 전에 근거를 직접 확인할 수 있는 단서입니다.

## 빠른 시작

Windows PowerShell 5.1 이상(Windows 10/11, Server 2016 이상)이 필요합니다. 관리자 권한 불필요.

```powershell
# 현재 호스트 분석
.\silverfox-sweep.ps1

# 기계 판독용 보고서
.\silverfox-sweep.ps1 -Json -OutFile report.json

# 오프라인/재현 가능한 분석을 위한 스냅샷 저장
.\silverfox-sweep.ps1 -CollectOnly -CollectOut snapshot.json

# 스냅샷 분석
.\silverfox-sweep.ps1 -SnapshotPath .\tests\fixtures\snapshot_hit.json

# 설정된 디렉터리를 알려진 파일 이름으로 재귀 검사
.\silverfox-sweep.ps1 -Deep
```

종료 코드: `0` 탐지 없음, `1` 탐지 있음.

## 탐지 항목

| ID | 심각도 | 탐지 내용 | MITRE |
| --- | --- | --- | --- |
| SF-SVC-001 | 높음 | `TCLService` 커널 드라이버(서비스 위장) | T1543.003 |
| SF-SVC-002 | 높음 | 비바이너리 확장자(예: `.jpg`)를 쓰는 서비스/드라이버 이미지 경로 | T1543.003 |
| SF-REG-001 | 높음 | 레지스트리 키 `HKCU\Software\Micrkusite` | T1112 |
| SF-REG-002 | 중간 | `Alibaba/Tencent SecurityHealth*` 로 위장한 Run 값 | T1547.001 |
| SF-REG-003 | 중간 | 스테이징/임시 디렉터리를 가리키는 Defender 제외 항목 | T1562.001 |
| SF-TASK-001 | 중간 | `MicrosoftEdgeUpdateTask` + 6~8자 랜덤 접미사 | T1053.005 |
| SF-TASK-002 | 높음 | Defender 제외 항목을 추가하는 예약 작업(`Task1`) | T1562.001 |
| SF-FILE-001 | 높음 | 알려진 SHA-256과 일치하는 파일 | T1204.002 |
| SF-FILE-002 | 높음 | 알려진 드롭 경로(`ranchserv.jpg`, `scvhost.exe`) | T1105 |
| SF-NET-001 | 높음 | 알려진 C2 주소로의 TCP 연결 | T1071.001 |
| SF-DNS-001 | 중간 | SilverFox OSS 스테이징 도메인이 DNS 캐시에 존재 | T1071.001 |
| SF-MUTEX-001 | 중간 | 알려진 명명된 뮤텍스 | T1055 |

심각도는 트리아지 힌트일 뿐 판정이 아닙니다. 보고서의 근거(경로, 해시, pid,
작업 이름, 원격 주소)와 함께 판단하세요.

## 스냅샷 형식

스냅샷은 `host`, `collected_at`, `os`, `sectors` 로 이루어진 일반 JSON 객체입니다.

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

수집기는 같은 구조를 실시간으로 출력하며, `tests/fixtures/` 에 최소 예시가 있습니다.

## 파일 구성

```
silverfox-sweep.ps1         진입점
SilverFoxSweep.psm1         수집기 + 분석기
iocs/iocs.json              지표(해시, 경로, 이름, C2, DNS, 뮤텍스)
tests/run_tests.ps1         단위 테스트 + CLI 스모크 테스트
tests/fixtures/*.json       히트 / 클린 스냅샷
```

## 확장

- `iocs/iocs.json` 에 지표 추가 (`hashes`, `known_paths`, `file_names`, `c2_ips`,
  `dns_domains`, `mutexes`, `deep_scan_dirs`).
- `Invoke-SilverFoxSweep` 에 기존 ID 규칙으로 탐지 항목을 추가하고
  `Id/Severity/Category/Title/Evidence/Mitre/Reference` 구조를 유지합니다.
- 탐지는 부작용 없이 근거 중심으로 유지합니다.

## 테스트

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

기대 출력: `ALL TESTS PASSED`.

## 범위

지표는 SilverFox / ValleyRAT 캠페인 공개 보고서에서 나온 것입니다(해시, 파일명,
도메인, 서비스/작업 이름, C2 주소). 피해자 데이터, 샘플, 실제 C2 인프라는 포함하지
않습니다. 검사 권한이 있는 호스트에만 사용하세요.

## 라이선스

Apache-2.0. [LICENSE](LICENSE) 참조.
