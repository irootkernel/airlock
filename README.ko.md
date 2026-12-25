# Airlock (에어록)

**Airlock** (`airlock`)은 호스트에서 실행 중인 **`herdr-tui` (`herdr`)** 및 **`herdr-core` (`hc`)** 터미널 멀티플렉서 세션·워크스페이스·탭·패인을 Aquarium Cockpit인 **`Gul`**과 생명주기 분리 및 심층 보안 격벽 하에 연결하는 **Mac 로컬 Unix 도메인 소켓(`UDS`) 브리지 데몬 및 CLI**입니다.

잠수함 내부 관제실(`Gul`)과 외부 작업 공간(`herdr` 터미널) 사이에서 감압과 격리를 담당하는 수동 통로(**에어록, Airlock**)처럼, `airlock`은 외부 네트워크 포트를 단 하나도 열지 않고 상시 MCP 서버도 노출하지 않으며(`0` MCP, `tether`와 완전 독립), 이름 있는 멀티 `herdr` 세션(`rk-aquarium`, `rk-product`, `core:default` 등)의 **`OSC 7501`** 에이전트 상태(`idle`, `working`, `blocked`, `done`, `error`, `unknown`)와 **`I5` `context_refs`** 상관관계 메타데이터를 중계하고 `Step-Up` 서명 토큰 기반의 안전한 패인 개입(Human Takeover) 및 사용자 신규 패인 생성(`pane.create`)을 지원합니다.

> 영문 정본 개요: [`README.md`](README.md) | 메인테이너 문서 인덱스: [`docs/README.md`](docs/README.md)

## 핵심 특징

- **외부 포트 제로, 독립 데몬 경계 & `Gul` 단일 관문 정합 (`D53`):** 자체 웹 UI나 TCP 포트를 일절 열지 않고 오직 `${AIRLOCK_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/airlock}/run/airlock.sock` (`mode 0600`, 약 `51`바이트 <= macOS `103`바이트 한도, `peer_check: "uid"`) 로컬 소켓만 제공합니다. 외부 클라우드 에이전트용 `tether`와는 별도 데몬으로 동작하며, `tether`는 소켓 활성 시 읽기 전용 `GET /api/v1/panes/{pane_id}` 잠금 상태만 선택적으로 참조합니다.
- **비파괴 듀얼 런타임 `herdr` 브리지 & 무중단 옵트아웃 (`ADR-0058`):** 실행 중인 `herdr-tui` (`herdr 0.9.5+`)와 `herdr-core` (`hc 0.1.23+`)를 충돌 없는 정규 식별자(`tui:<session>:<pane>`, `core:<session>:<addr>`, `<= 128`자)로 비침습 연결하며, 중복 `workspace_roots` 설정 없이 `herdr` 고유의 세션·워크스페이스(`worktree`)·패인(`foreground_cwd` / `foreground.cwd`) 프로젝트 매핑을 그대로 투영합니다. 데몬이 꺼져(`stopped`) 있어도 `airlock doctor`는 파일 쓰기 없이 `status: "ready", service_state: "stopped"`(`exit 0`)를 반환합니다.
- **워크스페이스 계층 탐색 + `OSC 7501` & `I5` `context_refs` 실시간 관제:** `sessions.list`, `workspaces.list` (`herdr-tui` `tabs[]` 및 `worktree` 저장소 매핑, `core:<session>:ws_<12hex>` 그룹), 다중 필터 `panes.list` (`?runtime=&session_id=&workspace_id=&context_ref=&state=`)를 통해 `aq:git:{repo,worktree}` 참조와 함께 `blocked`(승인/질문 대기) 패인을 즉시 식별합니다.
- **데몬 자체 심층 방어 (`Step-Up` 테이크오버 및 사용자 `pane.create`):** 오직 `Aquarium-Actor: user`만 허용하며 기본 연결은 읽기 전용(`pane.watch`)입니다. 패인 개입(`pane.takeover.acquire`, `pane.input`, `pane.resize`)은 `<AIRLOCK_HOME>/run/stepup.key`(`0600`, `32`바이트, `<= 300s` TTL)로 서명된 `(pane_id, pane_generation)` 바인딩 HMAC 토큰과 단일 입력자 독점 잠금을 강제하며, 만료 시 하위 `herdr` 패인은 살려 둔 채 리스만 즉시 회수합니다. 신규 패인 생성(`POST /api/v1/panes`, `idempotency: "none"`)은 `operation: "pane.create"` 및 6개 실행 결정 필드 `(session_id, workspace_id, target_pane_id, mode, cwd, command)` 1:1 HMAC 바인딩, 앵커 기반 `cwd` 상속·실디렉토리 검증, 인메모리 1회성 `nonce` 소모, TUI `--no-focus` / `hc run --bg --outlive-parent --no-parent` 소유권 이관, 민감정보 없는 `0600` `logs/takeover-audit.jsonl` 기록을 수행합니다.
- **`TIDE v1.0` (`TIDE-CLI` 및 `TIDE-1`) 네이티브 호환 (`0` MCP):** 전 도구 통일 명령어인 `version`, `doctor`, 3-키 `config` (`scrollback_lines`, `remote_terminal_enabled`, `audit_retention_days`), `daemon`, `context`, `global` 스코프 `clean`과 페어링 스킬 `skills/use-airlock`(`tide-tree-sha256/v1`)을 제공합니다.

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

# 듀얼 런타임 상관관계 참조 조회 및 전역 런타임 아티팩트 정리 (config.yaml 항상 보존)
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
