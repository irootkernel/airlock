# Airlock (에어록)

**Airlock** (`airlock`)은 호스트에서 실행 중인 멀티 세션 **`herdr-core` (`hc 0.1.23+`)** 런타임·워크스페이스·패인을 Aquarium Cockpit인 **`Gul`**과 생명주기 분리 및 심층 보안 격벽 하에 연결하는 **Mac 로컬 Unix 도메인 소켓(`UDS`) 브리지 데몬 및 CLI**입니다.

잠수함 내부 관제실(`Gul`)과 외부 작업 공간(`herdr-core` 터미널) 사이에서 감압과 격리를 담당하는 수동 통로(**에어록, Airlock**)처럼, `airlock`은 외부 네트워크 포트나 상시 MCP 서버를 열지 않고(`0` MCP, `tether`와 완전 독립) 이름 있는 멀티 `herdr-core` 세션(`default`, `ops` 등 `running`/`stopped`) 조회 및 생성·정지·삭제, **`OSC 7501`** 에이전트 상태(`idle`, `working`, `blocked`, `done`, `error`, `unknown`)와 **`I5` `context_refs`** 중계, `Step-Up` 서명 토큰 기반의 안전한 패인 개입(Human Takeover) 및 백그라운드 패인 생성(`pane.create`)을 지원합니다.

> 영문 정본 개요: [`README.md`](README.md) | 메인테이너 문서 인덱스: [`docs/README.md`](docs/README.md)

## 핵심 특징

- **외부 포트 제로, 엄격한 4-필드 봉투 & 독립 데몬 경계 (`D53`):** 자체 웹 UI나 TCP 포트를 일절 열지 않고 오직 `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock` (`mode 0600`, 약 `51`바이트 <= macOS `103`바이트 한도, `peer_check: "uid"`) 로컬 소켓만 제공합니다. 엄격한 4-필드 `airlock.envelope/v1`(`schema`, `ok`, `data`, `request_id`)을 유지하며, `tether`는 소켓 활성 시 헤더 없는 읽기 전용 `GET /api/v1/panes/core%3A<session>%3A<addr>`로 `data.pane.takeover.locked` 상태만 선택적으로 확인합니다.
- **단일 런타임 멀티 세션 `herdr-core` 브리지 & 환경 변수 정화 (`ADR-0003`, `ADR-0058`):** `${XDG_STATE_HOME:-~/.local/state}/herdr-core/<name>/` 디렉터리를 비기동 `AF_UNIX` JSON-RPC 2.0 `hello` -> `server.status` 프로브로 탐색하며(`default`는 항상 `is_default: true, deletable: false`), 중지된 세션을 자동 기동하지 않습니다. 모든 `hc` 호출 전에 `AQUARIUM_CONTEXT`, `HC_SOCKET`, `HC_SESSION`, `HC_TERMINAL_*`, `HERDR_*`를 제거하고 `HC_SESSION=<name>`을 고정하며, 중복 `workspace_roots` 설정 없이 네이티브 경로를 투영합니다. 데몬이 꺼져(`stopped`) 있어도 `airlock doctor`는 파일 쓰기 없이 `status: "ready", service_state: "stopped"`(`exit 0`)를 반환합니다.
- **세션/워크스페이스 계층 탐색 + `OSC 7501` & `I5` `context_refs` 실시간 관제:** `sessions.list`, `workspaces.list`(`core:<session>:ws_<12hex>` 그룹), 필터링된 `panes.list`(`?session_id=&workspace_id=&context_ref=&state=`)를 통해 `[C]`/`c-` 에이전트 메타데이터(`display_name`, `agent_pane`, `herdr_space`, `herdr_tab`) 및 `aq:git:{repo,worktree}` 참조를 제공합니다.
- **데몬 자체 심층 방어 (세션 생명주기·테이크오버·`pane.create`):** 오직 `Aquarium-Actor: user`만 허용하며 기본 연결은 읽기 전용(`pane.watch`)입니다. `<AIRLOCK_HOME>/run/stepup.key`(`0600`, `32`바이트, `<= 300s` TTL) HMAC-SHA256 토큰으로 단일 입력자 테이크오버(`hc keys` / `hc send --force`, 리사이즈는 `422 TARGET_INCOMPATIBLE`), `session.create` / `session.delete`(`park`/`purge`, `default`/`core:default`/`default.sock`은 무조건 `403 DEFAULT_SESSION_PROTECTED`, 활성 패인 존재 시 `409 SESSION_NOT_EMPTY`), `pane.create`(`hc run --bg --outlive-parent --no-parent`, 중지 세션은 `409 SESSION_STOPPED`)를 검증합니다. 민감정보를 제외한 `0600` `logs/takeover-audit.jsonl`을 기록합니다(세션 감사 기록 실패 시 `500 AUDIT_WRITE_FAILED`).
- **`TIDE v1.0` (`TIDE-CLI` 및 `TIDE-1`) 네이티브 호환 (`0` MCP):** `version`(`herdr-core-sessions/v1`), `doctor`, 3-키 `config`(`scrollback_lines`, `remote_terminal_enabled`, `audit_retention_days`), `daemon`, `context`, `global` 스코프 `clean`과 페어링 스킬 `skills/use-airlock`(`tide-tree-sha256/v1`)을 제공합니다.

## CLI 및 데몬 명령어 (`v0.1.0`)

```bash
# TIDE-CLI 및 TIDE-1 인트로스펙션 (무쓰기 읽기 전용)
airlock version [--json | --contract --json]
airlock doctor [--json | --contract --json]

# 사용자 전역 3-키 설정 관리 (<AIRLOCK_HOME>/config.yaml, mode 0600)
airlock config <show | init | reset [--yes | --dry-run]> [--json]

# 로컬 UDS 데몬 제어 (Gul D13에 따라 AQUARIUM_CONTEXT 제거)
airlock daemon run
airlock daemon status [--json]
airlock daemon start | stop | restart [--json]

# 멀티 세션 herdr-core 상관관계 조회 및 전역 런타임 아티팩트 정리 (config.yaml 항상 보존)
airlock context [--json]
airlock clean (--older-than <Nd> | --all) [--dry-run] [--json]
```

## 로컬 개발 시작하기

필수 런타임: Go `1.27.1+`, Git `2.39+`, 블랙박스 E2E 및 링크 검증용 Python `3.11+` (`pytest`, `ruff` — [`mise.toml`](mise.toml) 참조).

```bash
make test-prepare   # 읽기 전용 포맷·vet·Markdown 상대 링크/#앵커 무결성 검사
make test           # 전체 로컬 테스트 게이트: prepare -> unit -> int -> e2e
make test-deploy    # 배포 티어 TIDE v1.0 적합성 및 멀티 클라이언트 UDS 경합 검증
make gen            # skills/use-airlock 내장 tide-tree-sha256/v1 다이제스트 갱신
make build          # 정적 ./bin/airlock 바이너리 빌드
```

상세 테스트 계약은 [`TESTING.md`](TESTING.md), 아키텍처·보안 명세·데몬 운영 런북·ADR·로드맵은 [`docs/README.md`](docs/README.md)에서 확인할 수 있습니다.

## 라이선스

[MIT License](LICENSE) — Copyright (c) 2026 Root Kernel.
