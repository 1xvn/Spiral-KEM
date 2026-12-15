# 0950ecb의 로컬 TLS 부하와 세션 회수

**검증 대상** [0950ecb629a9da413b40e06450a16a626f4ead3c](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c) · Linux x86-64 · 2026-12-14~15 UTC. 실행마다 같은 깨끗한 소스와 같은 release `load_probe`를 사용했다.

**판정** 64개 연결을 한 번 교체한 본 실행은 384,000회 왕복과 134/134쌍 인증 종료를 확인해 통과했다. 계획 중단은 수집기 실패와 프로세스 정리를 확인한 별도 대조다.

## 선택 근거

[과거 로컬 30분 원본](../protocol_rust/evidence/load_20261111/Spiral-load-local-x86_64-20261111.tar.gz)의 외부 목록 6개, 패키지 목록 43개, 수집 목록 9개의 해시를 대조했다. 원본 SHA-256은 `95e518ea9a4bd44eeb07934fd65a277e9c320699e3397c1ebd8b15813c6648c9`이다. 실행 시점은 미커밋 변경이 있던 `d611077b2c08662b2cc2e63673bb5ea0081ce9be`이다. [후속 커밋](https://github.com/1xvn/Spiral-KEM/commit/04ce7d7a7deaea1ca8e6c215bd735fd83e88fd23)과 일치한 파일은 162개다.

- [당시 기록](../protocol_rust/evidence/load_20261111/README.md)과 원본에서 트래픽 1,800.007949초, 프로브 1,812.787235초, 수집기 1,812.892003초를 대조했다. 동시 64쌍, 8구간·7회 교체, 검증 왕복 2,235,147건, 양방향 73,241,296,896바이트였다. 활성 표본 1,797개와 종료 표본 1개, 자원 표본 1,600개가 남았다. 최대 VmHWM은 18,340 KiB, FD 135개, 스레드 5개였다.
- 프로브 종료 0, 인증 종료 518/518쌍, KEM 1,554건, 최종 활성·대기·보유 키 0, 인증키 닫힘, FD 8→7을 확인했다. 수집기 자체 종료 코드는 미확인이다. v1 수집기의 `wall_elapsed_seconds`는 동봉한 소스에서 단조 시계로 계산했다. v2의 교체 시작·트래픽 시작·종료 시작 이벤트, 별도 시계열과 종료 바이너리 해시가 없다. 당시 트래픽 시간에는 종료가 포함됐다. 이번 후보는 종료 잔여 시간을 별도로 센다. 과거 결과에 현재 판독 통과를 소급 적용하지 않는다.
- [당시 OCI·WSL 재판독](../ci/REVIEW_15.md#보존된-30분-자료)은 각각 64쌍, 2,304,000건, 인증 종료 518/518쌍, 수집기 1,812.529·1,817.072초, 표본 1,610·1,613개를 보고했다. 현 작업공간에서 해당 두 해시의 원본과 실행 SHA를 확인하지 못했다. WSL의 시계 근거 부족 판정은 그대로다.

후보에서 부족했던 근거는 **같은 프로세스에서 인증 세션 그룹을 교체하고 새 그룹이 실제 왕복을 진행한 뒤 자원을 회수한 기록**이다. [부하 절차](../protocol_rust/LOAD_TESTING.md)와 [짧은 실행 절차](../protocol_rust/SHORT_OPERATIONS.md)의 기본 300초면 240초 교체를 한 번 넘긴다.

## 실행 전에 고정한 범위

[예산 원본](evidence/load-0950ecb/budget.json) · SHA-256 `0379d809a5132c2fd3d9b73570fb69a5f39d35c1982c80d5990e2e51cccbbd08`. 세 항목을 순서대로 각 한 번만 실행했다. 정상 판독, 필수 단계, 각 구간의 진전, 종료 계수, 시계, 예산 중 하나라도 실패하면 다음 단계로 넘어가지 않는다.

| 항목 | 트래픽 목표 / 판정 상한(초) | 수집기 / 외부 경과 한도(초) | 자원 / 시계 / 프로브 표본 상한 | 누적 인증 쌍 상한 |
|---|---:|---:|---:|---:|
| smoke | 10 / 12 | 150 / 180 | 151 / 153 / 15 | 70 |
| 교체 | 300 / 304 | 480 / 510 | 481 / 483 / 310 | 134 |
| 계획 중단 | 첫 양수 표본 관찰 5초 후 SIGINT | 60 / 90 | 61 / 63 / 61 | 70 |

수집기의 정상 watchdog은 준비·종료를 포함한다. 중단 대조는 명목 300초로 시작하되 [실행기](../protocol_rust/validation/short_operations.py#L102-L179)가 60초 이내 중단을 관리한다. 외부 경과와 표본 상한은 회차별 판정 기준이다. 표본 개수에 도달하면 커널이 중지하는 기능은 없다.

- 실제 `127/8` TCP·TLS 1.3과 Spiral 인증을 사용했다. 서버와 클라이언트는 같은 Rust 프로브에 있고 Python 수집기와 실행기는 별도 프로세스다. 프로브의 수치는 양쪽과 시험 코드를 합친 값이다.
- 활성 64, 대기 32, 같은 IP 4, KEM 워커 2개를 유지했다. 연결별 16,384바이트를 50 ms 간격으로 보냈다. [왕복 계수](../protocol_rust/examples/load_probe.rs#L230-L264)는 서버 수신과 클라이언트 에코의 바이트 검증을 마친 시점에 증가한다. 연결별 한 구간은 240초 또는 32,768건으로 제한한다. 회전 준비 30초, 종료 10초, 수집기 단계 여유 2초, 에코 무진전 15초, 이벤트 공백 30초를 적용했다.
- [수집기](../protocol_rust/validation/load_campaign.py)의 약 1초 간격 표본에서 VmHWM 512 MiB, FD 256개, 스레드 64개를 검사했다. 순간 FD·스레드 급증과 마지막 표본 이후의 변화는 놓칠 수 있다. 운영체제의 프로세스별 열린 파일 한도는 16,384, cgroup 메모리 한도는 8 GiB, CPU 할당량은 2코어 상당이며 affinity는 3개다.

## 관측과 판정

| 실행 원본 | 검증 트래픽 초 | 프로브 / 수집기 / 외부 경과 초 | 검증 왕복 | 인증 종료 쌍 | 종료 코드¹ |
|---|---:|---|---:|---:|---|
| [smoke](evidence/load-0950ecb/smoke.tar.gz) | 10.001772 | 21.363689 / 21.377221 / 22.044863 | 12,800 | 70/70 | 0 / 0 / 0 / 0 |
| [교체](evidence/load-0950ecb/rotation.tar.gz) | 300.001138 | 311.489318 / 311.506556 / 312.173025 | 384,000 | 134/134 | 0 / 0 / 0 / 0 |
| [중단 대조](evidence/load-0950ecb/interrupt.tar.gz) | 최종값 없음 | 최종값 없음 / 17.973715 / 20.554038 | ≥6,550 | 최종값 없음 | SIGTERM / 1 / 0 / 1 |

¹ 프로브 / 수집기 / 실행기 / [정상 부하 판독기](../protocol_rust/validation/load_readback.py) 순서다. [실행 영수증](evidence/load-0950ecb/receipts.json)에서 외부 경과는 실행기 호출 전후 단조 시계 차이다. 세 회차 합계는 354.772초이며 빌드와 별도 판독 시간은 제외했다. 정상 두 회차의 Linux 시계 판정은 `locally_consistent`다.

**연결 회복.** 세 회차 모두 [실제 소켓 제한 검사](../protocol_rust/examples/load_probe.rs#L160-L225)를 수행했다. 같은 IP 4쌍 유지 중 5번째 거부 후 기존 연결을 닫고 토큰이 보충된 뒤 새 연결을 인증했다. 대기 32개에서 33번째 거부 후 TLS 기한 만료로 슬롯을 회수하고 새 연결을 인증했다. 이 단계는 각각 10.026·10.032·10.050초였다. 두 회복 연결의 확인 범위는 핸드셰이크와 인증 종료다. 활성 64개에서는 65번째가 거부되고 64개가 유지됐다. 세 거부 모두 `QueueFull` 검사에 통과했다.

**세션 교체.** 본 실행의 첫 구간 마지막 표본은 307,200건이었다. [기존 종료·교체 절차](../protocol_rust/examples/load_probe.rs#L311-L355)에서 이전 그룹의 종료 작업, 슬롯 반환, 보유 키 0 확인을 거쳤다. `rotation_ready`의 누적 인증 쌍은 70에서 134로 늘었다. 새 그룹의 첫·마지막 활성 표본은 308,288·383,808건, 최종 종료 표본은 384,000건이었다. 두 구간의 활성 표본 241개와 60개에서 모두 활성 64, 대기 0을 관측했다. 표본으로 계산한 최대 진전 간격은 약 1.004초였다. 교체 준비 0.141672초와 종료 꼬리 0.008307초를 포함한 부하 구간은 300.151205초다. 양방향 검증 페이로드는 12,582,912,000바이트다.

**정상 회수.** 134쌍은 사전 검사 6쌍과 트래픽 64쌍씩 두 그룹이다. 양쪽 핸드셰이크 268건, KEM 작업 402건, KEM 거부 0건이다. [양쪽 CLOSE 및 종료 후 송신 거부](../protocol_rust/examples/load_probe.rs#L150-L161)를 확인한 뒤 종료 수를 센다. 두 정상 실행 모두 최종 활성·대기·보유 키는 0, 인증키는 닫힘, FD는 리스너 포함 8→7, 스레드는 5→4였다. [프로브의 종료 검사](../protocol_rust/examples/load_probe.rs#L365-L382)는 [워커 join](../protocol_rust/src/worker.rs#L370-L396)을 기다리는 경로에서 오류 없이 끝났다. 워커별 종료 시각은 기록하지 않았다.

**계획 중단.** 첫 양수 표본은 783건, 마지막은 부하 시작 6.001337초의 6,550건이었다. [신호와 대기 결과 발췌](evidence/load-0950ecb/interrupt-wait.txt)에서 실행기가 수집기에 SIGINT를 보내고, 수집기가 프로브 그룹에 SIGTERM을 보낸 뒤 프로브 PID 213304의 신호 종료를 회수했다. 수집기에는 `KeyboardInterrupt`와 `failed`, 시계에는 `insufficient / incomplete_observation`이 남았다. 실행기는 원본 일치·프로브 잔존 없음·임시 시험 파일 삭제까지 확인해 [중단 대조](../protocol_rust/SHORT_OPERATIONS.md#expected-outcomes)를 통과시켰다. 정상 판독은 실패다. 중단 뒤의 인증 종료·키 소거·워커 join은 미확인이고 이후 재접속은 절차에 없어 실행하지 않았다.

| 회차 | 자원 / 시계 / 프로브 표본 | 최대 RSS / VmHWM (KiB) | 최대 FD / 스레드 | 마지막 CPU 초 | 마지막 minor / major fault |
|---|---:|---:|---:|---:|---:|
| smoke | 20 / 22 / 12 | 18,056 / 18,056 | 135 / 5 | 4.75 | 3,972 / 0 |
| 교체 | 280 / 282 / 302 | 17,984 / 17,984 | 135 / 5 | 86.62 | 5,155 / 4 |
| 중단 | 17 / 19 / 7 | 17,832 / 17,832 | 135 / 5 | 3.36 | 3,909 / 0 |

교체 실행에서 60초 이후 첫 60표본과 마지막 60표본의 RSS 중앙값은 17,944→17,984 KiB였다. 이 40 KiB 차이로 누수 유무를 판정할 수 없다. 후보의 [엄격 메모리 진단 실패](CANDIDATE_MEMORY.ko.md)는 그대로다. 서버 단독 처리 용량, OCI·WSL 실측, 30분·24시간 지속, 프로세스 재시작, 운영 복구와 배포 승인은 이 검증 범위 밖이다.

## 원본만으로 재판독

PR을 받은 저장소 루트에서 다음 명령을 실행한다. 로컬에 후보 Git 객체와 Python 3.12가 필요하다. 임시 작업 트리에서 후보의 판독 코드를 가져온다. 네트워크 연결과 부하 실행은 없다.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/load-0950ecb"
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
(cd "$ev" && sha256sum -c SHA256SUMS)
PYTHONPATH="$lab/src/protocol_rust/validation" python3 -B "$ev/replay.py" > "$lab/replay.txt"
diff -u "$ev/replay.txt" "$lab/replay.txt"
git worktree remove "$lab/src"
```

[목록](evidence/load-0950ecb/SHA256SUMS) · [재판독 도구](evidence/load-0950ecb/replay.py) · [출력](evidence/load-0950ecb/replay.txt). 세 패키지별로 `operator/SHA256.json`과 `operator/{clock,interrupt}/campaign.tar.gz` 내부를 대조한다. 같은 위치의 `campaign/`에 단계별 `probe.stdout.jsonl`, `probe.stderr.log`, `resources.jsonl`, `clocks.jsonl`, 전후 소스 목록과 `result.json`이 있다. 해시는 파일 일치 확인에 사용한다. 실행자 신원이나 과거 프로세스 상태를 독립 인증하지 않는다.

해시 대조, 세 패키지 재판독, 보존 출력 대조는 각각 종료 0이었다. 중단 원본의 단독 정상 판독은 위 표대로 종료 1이다. 본 실행을 메모리에 복사해 두 번째 교체 준비·트래픽 시작 누락, 교체 후 진전 정지, 최종 보고 누락, 인증 종료 1쌍 부족, 자원 표본 공백, FD 257개를 각각 적용했다. 기존 판독기가 7건 전부 거부했다.

## 같은 프로필로 새로 실행할 때

Debian 13, Linux 6.18.64 x86-64, Xeon Platinum 8573C, glibc 2.41, GCC 14.2, OpenSSL 3.5.7, CPython 3.12.14, Rust/Cargo 1.99.1을 사용했다. [의존성](../protocol_v01/requirements.txt)과 Cargo 캐시는 미리 준비했다. [release 빌드](../protocol_rust/Cargo.toml#L53-L56)는 기본 기능으로 종료 0이었다. 전후 188개 선택 파일의 소스 해시는 `477e7ee0662fdda359a2927431e75b50fd52651ec7e490c8a809ab4ff3b9a920`, 프로브 SHA-256은 `452ab44752320a1fe26d3f0478a0506920fe6b2fa4229b0caa94bf4e675b1057`로 세 회차 모두 동일했다. 별도 실행기 해시는 각 `operator-result.json`에 있다. 다른 환경의 새 빌드는 해시와 표본을 별도로 기록한다.

다음은 경로를 변수로 바꾼 실행 명령이다. 새 로컬 실행은 승인된 Linux 연구 환경에서만 한다. [빌드·사전 검사 기록](evidence/load-0950ecb/preflight.txt)에서 단위 시험은 수집기 30개, 시계 13개, 실행기 10개, [판독 회귀](../ci/test_review_evidence.py#L180-L252) 1개로 합계 54개가 통과했다.

```bash
set -euo pipefail
umask 077
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
cd "$lab/src"
python3 -m venv "$lab/venv"
py="$lab/venv/bin/python"
"$py" -m pip install -r protocol_v01/requirements.txt
"$py" -m pip check
for suite in load_campaign clock_observation short_operations; do
  "$py" -B -m unittest discover -s protocol_rust/validation -p "test_$suite.py" -v
done
PYTHONPATH=ci "$py" -B -m unittest -v test_review_evidence.ReviewContracts.test_load_phase_clock_progress_closes_and_resource_trace
rustup run 1.99.1 cargo build --release --locked --manifest-path protocol_rust/Cargo.toml \
  --target-dir "$lab/target" --example load_probe
probe="$lab/target/release/examples/load_probe"
sha256sum "$probe"
test -z "$(git status --porcelain)"
op=("$py" -B protocol_rust/validation/short_operations.py --platform local --python "$py" --binary "$probe")
reader=("$py" -B protocol_rust/validation/load_readback.py)
"${op[@]}" --case clock --output "$lab/smoke" --clock-seconds 10
"${reader[@]}" "$lab/smoke/clock/campaign.tar.gz"
```

시간·표본 상한, 필수 단계, 실제 진전과 정리, 시계 일치를 확인한 경우에만 다음 블록을 한 번 실행한다. 실패하면 중단한다.

```bash
"${op[@]}" --case clock --output "$lab/rotation" --clock-seconds 300
"${reader[@]}" "$lab/rotation/clock/campaign.tar.gz"
```

교체 결과에도 같은 기준을 적용한다. 통과한 경우에만 아래 대조를 한 번 실행한다. 이 회차에만 strace 6.13으로 신호와 대기 상태를 보존했다. 이 계측은 실행 시간에 영향을 줄 수 있다.

```bash
strace -f -ttt -e trace=wait4,waitid,kill -e signal=SIGINT,SIGTERM,SIGKILL \
  -o "$lab/wait.log" "${op[@]}" --case interrupt --output "$lab/interrupt"
rc=0
"${reader[@]}" "$lab/interrupt/interrupt/campaign.tar.gz" || rc=$?
test "$rc" -eq 1
cat "$lab/interrupt/interrupt/operator-result.json"
```

정상 판독의 종료 1만으로는 중단 대조를 통과시킬 수 없다. 실행기 종료 0, 트래픽 뒤 SIGINT, 정확한 중단 사유, 전후 해시와 원본, 정리 항목을 모두 대조한다. 이후 부하는 실행하지 않는다.

## 별도 검증 — 계획 중단 뒤 새 프로세스로 재연결

**로컬 재연결 1회 통과.** 위 기록은 기존 프로세스 안의 세션 교체와 중단 후 정리까지 다뤘다. 기존 세 패키지를 다시 판독해 보존 출력과 대조한 뒤, 아래 [별도 예산](evidence/reconnect-0950ecb/budget.json)으로 중단과 재시작을 각 한 번 실행했다. 원래 중단 기록의 정상 부하 판정은 계속 실패다.

- 2026-12-15 UTC, Linux 6.18.64 x86-64, Python 3.12.14, strace 6.13. 위 후보의 깨끗한 체크아웃에서 [기존 release 빌드](evidence/load-0950ecb/preflight.txt)를 그대로 사용했다. 두 실행 전후 `load_probe` SHA-256은 `452ab44752320a1fe26d3f0478a0506920fe6b2fa4229b0caa94bf4e675b1057`과 같았다.
- [수집기](../protocol_rust/validation/load_campaign.py#L368-L377)는 임시 폴더에 시험 자격 증명을 만들고 종료 시 삭제한다. [프로브](../protocol_rust/examples/load_probe.rs#L355-L364)는 서버와 클라이언트를 한 프로세스에 두고 127.0.0.1의 가용 포트에 바인딩한다. 같은 서버 이름·서비스·TLS 1.3 검증 규칙·워커 2개·16 KiB 크기를 유지했다. 새 프로세스에서 [동일한 생성 함수](../protocol_rust/interop.py#L43-L112)로 시험 CA·인증서·키·핀을 새로 만들었다. 기존 핀, 동일 포트, 세션 재개, 별도 서버와 클라이언트 프로세스의 독립 재시작은 시험하지 않았다.

| 단계 | 실제 관측 | 종료 및 근거 |
|---|---|---|
| [중단 원본](evidence/reconnect-0950ecb/interrupt.tar.gz) | 동시 64쌍, 50 ms 간격. 첫 양수 표본 1,280건 관측 5초 후 SIGINT. 마지막 표본 6.017709초, 왕복 누적 ≥7,539건. 자원·시계·프로브 표본 17·19·7개. 수집기 17.768초 / 내부 60초, 외부 약 19.479초 / 90초 | [시그널과 wait4](evidence/reconnect-0950ecb/wait.txt)에서 수집기 8570이 양쪽을 담은 프로브 8576의 SIGTERM 종료를 회수했다. 수집기 1 (`KeyboardInterrupt`), 실행기 8569는 0, [정상 판독 1](evidence/reconnect-0950ecb/interrupt.txt). 실행기의 잔존 프로브·임시 파일 검사 통과. 재시작 직전 세 PID 모두 /proc에서 부재 |
| [재시작 명령](evidence/reconnect-0950ecb/command.json) · [원본](evidence/reconnect-0950ecb/probe.stdout.jsonl) | 새 PID 8646. 사전 한도 검사 6쌍 후 `rotation_ready` active 1, pending 0. 트래픽 1.000856초, 왕복 1건, 요청·응답 각 16,384바이트. 준비·정리 포함 12.203초 / 60초 | [종료 기록](evidence/reconnect-0950ecb/receipt.json) 0, [stderr](evidence/reconnect-0950ecb/probe.stderr.log) 비어 있음. 인증 종료 7/7쌍, KEM 작업 21건, active·pending·live_keys 0·0·0, 인증키 닫힘, FD 8→7. 프로세스 회수와 임시 폴더 삭제 확인 |

[한도 검사](../protocol_rust/examples/load_probe.rs#L183-L226)는 동일 IP 검사 5쌍과 대기 한도 검사 후 1쌍을 먼저 열고 닫는다. 전체 인증 동시 최대 4는 이때의 값이다. [새 연결](../protocol_rust/examples/load_probe.rs#L131-L162)은 양쪽 인증과 세션 ID·transcript·TLS 바인딩 일치를 확인해야 집계된다. [DATA](../protocol_rust/examples/load_probe.rs#L233-L264)는 서버 수신과 클라이언트 에코를 각각 원래 바이트와 대조한 뒤에만 센다. 첫 틱은 즉시 실행하고 다음 틱은 5초 뒤여서 1초 동안 한 건을 관측했다. [종료](../protocol_rust/examples/load_probe.rs#L367-L382)는 양쪽 CLOSE와 이후 송신 거부, 모든 쌍의 회수 및 워커 종료 결과를 확인한다. 중단된 PID에서의 인증 종료·키 소거·워커 join은 여전히 미확인이다.

재시작은 [장기 수집기의 하한](../protocol_rust/validation/load_campaign.py#L312-L315)인 10초·4연결보다 작아 기존 프로브를 직접 실행했다. 장기 수집기 통과나 재시작 지연 보장으로 해석하지 않는다. 두 실행 사이의 대기 시간은 측정 지표에서 제외했다.

### 보존 결과 다시 읽기

문서가 있는 저장소 루트에서 실행한다. 새 연결을 열지 않는다. [검사 54건](evidence/reconnect-0950ecb/tests.txt)은 모두 종료 0이었다. [판독기](evidence/reconnect-0950ecb/replay.py)는 이 회차의 단계 순서와 값을 검사한다. [보존 출력](evidence/reconnect-0950ecb/replay.txt)에는 왕복·종료·활성·대기·키 계수를 각각 바꾼 5건의 거부도 포함했다. [체크섬](evidence/reconnect-0950ecb/SHA256SUMS)은 파일 일치만 확인한다.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/reconnect-0950ecb"
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
(cd "$ev" && sha256sum -c SHA256SUMS)
PYTHONPATH="$lab/src/protocol_rust/validation" python3 -B "$ev/replay.py" > "$lab/replay.txt"
cmp "$lab/replay.txt" "$ev/replay.txt"
git worktree remove "$lab/src"
```

### 새 로컬 실행에 사용한 명령

위 빌드 절차로 준비한 깨끗한 후보 루트에서 `lab`, `py`, `probe`를 지정하고 새 출력 경로를 사용한다. 재빌드한 바이너리의 해시가 다르면 별도 빌드로 기록한다. 첫 단계의 정상 판독 실패 사유, 실행기 판정, 신호·회수와 PID 부재를 확인한 뒤에만 두 번째 블록을 실행한다.

```bash
set -euo pipefail
umask 077
export TMPDIR="$lab/tmp"
mkdir -m700 "$TMPDIR" "$lab/stop"
out="$lab/stop"
sha256sum "$probe" > "$out/before.sha256"
timeout -k 5s 90s strace -f -ttt -e trace=wait4,waitid,kill -e signal=SIGINT,SIGTERM,SIGKILL \
  -o "$out/wait.log" "$py" -B protocol_rust/validation/short_operations.py \
  --platform local --python "$py" --binary "$probe" --case interrupt --output "$out/operator"
sha256sum -c "$out/before.sha256"
rc=0
"$py" -B protocol_rust/validation/load_readback.py "$out/operator/interrupt/campaign.tar.gz" || rc=$?
test "$rc" = 1
cat "$out/operator/interrupt/operator-result.json" "$out/wait.log"
```

```bash
set -euo pipefail
mkdir "$lab/restart"
sha256sum -c "$out/before.sha256"
PYTHONPATH=protocol_rust "$py" -B - "$probe" "$lab/restart" <<'PY'
import subprocess, sys, tempfile, time
from pathlib import Path
from interop import identities
probe, out = sys.argv[1], Path(sys.argv[2])
start = time.monotonic()
with tempfile.TemporaryDirectory(prefix="spiral-restart-") as d:
    identities(Path(d), lifetime_seconds=3600)
    cmd = [probe, "--fixture-dir", d, "--duration-seconds", "1", "--connections", "1",
           "--payload", "16384", "--interval-ms", "5000", "--workers", "2"]
    with (out/"probe.stdout.jsonl").open("xb") as log, (out/"probe.stderr.log").open("xb") as err:
        subprocess.run(cmd, stdout=log, stderr=err, timeout=60-(time.monotonic()-start), check=True)
if Path(d).exists() or time.monotonic()-start > 60:
    raise SystemExit("cleanup or time limit failed")
PY
sha256sum -c "$out/before.sha256"
cat "$lab/restart/probe.stdout.jsonl"
```
