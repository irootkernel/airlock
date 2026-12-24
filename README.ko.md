# Airlock (에어록)

**Airlock** (`airlock`)은 호스트에서 실행 중인 **`herdr` / `herdr-core` (`hc`)** 터미널 멀티플렉서 세션·패인을 Aquarium Cockpit인 **`Gul`**과 생명주기 분리 및 심층 보안 격벽 하에 연결하는 **Mac 로컬 Unix 도메인 소켓(`UDS`) 브리지 데몬 및 CLI**입니다.

잠수함 내부 관제실(`Gul`)과 외부 작업 공간(`herdr` 터미널) 사이에서 감압과 격리를 담당하는 수동 통로(**에어록, Airlock**)처럼, `airlock`은 외부 네트워크 포트를 단 하나도 열지 않고 상시 MCP 서버도 노출하지 않은 채(`0` MCP), **`OSC 7501`** 에이전트 프로세스 상태(`idle`, `working`, `blocked`, `done`, `error`, `unknown`)와 **`I5` `context_refs`** 상관관계 메타데이터를 중계하고 `Step-Up` 서명 토큰 기반의 안전한 패인 개입(Human Takeover)을 지원합니다.

> 영문 정본 개요: [`README.md`](README.md) | 메인테이너 문서 인덱스: [`docs/README.md`](docs/README.md)

## 핵심 특징

- **외부 포트 제로 & `Gul` 단일 관문 정합 (`D53`):** 자체 웹 UI나 TCP 포트를 일절 열지 않고 오직 `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock` (`mode 0600`, 약 `51`바이트 <= macOS `103`바이트 한도, `peer_check: "uid"`) 로컬 소켓만 제공합니다.
- **세션 생명주기 완전 분리 & 무중단 옵트아웃 (`ADR-0058`):** `/dev/ptmx` 멀티플렉서를 새로 만들지 않고 기존 `herdr` / `hc`를 비침습적으로 브리지하므로 `Gul`이나 `airlock`을 재시작해도 실행 중인 터미널 작업이 끊기지 않습니다. 데몬이 꺼져(`stopped`) 있어도 `airlock doctor`는 파일 쓰기 없이 `status: "ready", service_state: "stopped"`(`exit 0`)를 반환해 어떤 워크플로도 막지 않습니다.
- **스코프 제한 `OSC 7501` + `I5` `context_refs` 실시간 관제:** 임의 개인 셸 노출을 차단하고 등록된 워크스페이스(`workspace_roots`) 소속 패인 및 에이전트 할당 패인(`hc` `subagent_pane` / `aq:*`)만 노출하여, `aq:git:{repo,worktree}` 등 상관관계 참조와 함께 `blocked`(승인/질문 대기) 상태인 워커 패인을 즉시 식별할 수 있게 합니다.
- **데몬 자체 심층 방어 (`Step-Up` HMAC 토큰 & 단일 독점 제어):** 기본 연결은 읽기 전용(`pane.watch`)이며, 키 입력·리사이즈(`pane.input` / `pane.resize`)는 `<AIRLOCK_HOME>/run/stepup.key`(`0600`, `32`바이트)로 서명된 단기 `v1.<payload>.<sig>` HMAC-SHA256 토큰(`pane_id` + `pane_generation` + `<= 300s` `expires_at`), 단일 입력자 독점 잠금, 재접속 키 재생 금지를 통과해야만 허용됩니다. 감사 로그(`logs/takeover-audit.jsonl`, `0600`)에는 키 내용 없이 `byte_count`만 기록되며, 만료 시 하위 `herdr` 세션은 살려 둔 채 입력 리스만 즉시 회수합니다.
- **`TIDE v1.0` (`TIDE-CLI` 및 `TIDE-1`) 네이티브 호환 (`0` MCP):** 전 도구 통일 명령어인 `version`, `doctor`, `config`, `daemon`, `context`, `global` 스코프 `clean`과 페어링 스킬 `skills/use-airlock`(`tide-tree-sha256/v1`)을 제공합니다.

## CLI 및 데몬 명령어 (`v0.1.0`)

```bash
# TIDE-CLI 및 TIDE-1 인트로스펙션 (무쓰기 읽기 전용)
airlock version [--json | --contract --json]
airlock doctor [--json | --contract --json]

# 사용자 전역 설정 관리 (<AIRLOCK_HOME>/config.yaml, mode 0600)
airlock config <show | init | reset [--yes | --dry-run]> [--json]

# 로컬 UDS 데몬 제어 (Gul D13에 따라 AQUARIUM_CONTEXT 제거)
airlock daemon run
airlock daemon status [--json]
airlock daemon start | stop | restart [--json]

# 상관관계 참조 조회 및 전역 런타임 아티팩트 정리 (config.yaml 항상 보존)
airlock context [--json]
airlock clean (--older-than <Nd> | --all) [--dry-run] [--json]
```

## 로컬 개발 시작하기

필수 런타임: Go `1.27.1+`, Git `2.39+`, 블랙박스 E2E 및 링크 검증용 Python `3.11+` (`pytest`, `ruff` — [`mise.toml`](mise.toml) 참조).

```bash
make test-prepare   # 읽기 전용 포맷·vet·Markdown 상대 링크/#앵커 무결성 검사
make test           # 전체 로컬 테스트 게이트: prepare -> unit -> int -> e2e
make test-deploy    # 배포 티어 TIDE v1.0 적합성 및 멀티 클라이언트 UDS 경합 검증
make build          # 정적 ./bin/airlock 바이너리 빌드
```

상세 테스트 계약은 [`TESTING.md`](TESTING.md), 아키텍처·보안 명세·데몬 운영 런북·ADR·로드맵은 [`docs/README.md`](docs/README.md)에서 확인할 수 있습니다.

## 라이선스

[MIT License](LICENSE) — Copyright (c) 2026 Root Kernel.
