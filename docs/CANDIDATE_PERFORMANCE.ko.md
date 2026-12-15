# OPT2, ML-KEM-512, FrodoKEM-1344-SHAKE 성능 비교

Spiral 후보는 [0950ecb629a9da413b40e06450a16a626f4ead3c][candidate]다. 문서의 기준 main은 `ab508460e18c8ce38678ee51e1ecaff22f3a971b`다. 2026-12-15 UTC에 동일한 Xeon Platinum 8573C Linux x86-64 호스트에서 모든 표본을 CPU 0에 고정해 순차적으로 수집했다. Debian 13, Linux 6.18.64, glibc 2.41, GCC 14.2, OpenSSL 3.5.7, Rust 1.99.1, CPython 3.12.14를 사용했다. [환경과 원본 목록][raw]

모든 지연 셀은 **중앙값 / p95 / p99**, 단위는 **ms**다. 꼬리는 원시 나노초 표본을 정렬해 `ceil(p × n)`번째 값을 택한다. 300표본의 p95는 285번째, p99는 297번째다. 세 단계 합계는 같은 회차의 세 값을 더한 뒤 집계했다.

## 네이티브 KEM

| 구현 | 키 생성 | 캡슐화 | 역캡슐화 | 세 단계 합계 | 공개키 / 암호문(B) |
|---|---:|---:|---:|---:|---:|
| OPT2 C · SKW1 6 | 0.212 / 0.358 / 0.563 | 0.307 / 0.486 / 0.841 | 0.410 / 0.617 / 0.947 | 0.975 / 1.412 / 1.836 | 808 / 1,160 |
| ML-KEM-512 · OpenSSL | 0.075 / 0.152 / 0.218 | 0.043 / 0.074 / 0.158 | 0.035 / 0.075 / 0.130 | 0.159 / 0.255 / 0.324 | 800 / 768 |
| 표준형 FrodoKEM-1344-SHAKE · 참조 C | 11.386 / 13.830 / 15.920 | 24.599 / 29.796 / 35.752 | 24.539 / 28.299 / 35.252 | 60.634 / 69.907 / 75.815 | 21,520 / 21,696 |

같은 C 실행 파일에서 각 구현별 워밍업 30회와 표본 300회를 수행했다. 세 구현의 호출 순서 여섯 가지를 순환했고 회차마다 새 키와 정상 난수를 사용했다. 워밍업과 측정 모두 공유키가 일치했다. 공개키와 암호문은 실제 다음 호출로 전달한 정규 바이트의 길이다. 모든 공유키는 32 B다. [C 하네스][kem] · [990개 원시 행][kemraw]

| 구현과 빌드 | 시간을 잰 API 범위 |
|---|---|
| 후보의 `native_research/spiral_native.c`, GCC `-O2 -std=c11` | C 키 생성과 SKW1 출력, 공개키 파싱과 캡슐화, 일회성 역캡슐화. 키 객체 반환은 역캡슐화 타이머 뒤에 했다. |
| 배포판 OpenSSL 3.5.7 기본 provider, EVP ML-KEM-512 | 키 생성과 raw 공개키 export, 공개키 import·EVP 초기화와 캡슐화, EVP 초기화와 역캡슐화. 컨텍스트 해제는 타이머 뒤에 했다. |
| [Microsoft 참조 구현][frodo-source], GCC `-O3 -std=gnu11 -DNIX -D_AMD64_ -D_REFERENCE_ -D_SHAKE128_FOR_A_` | raw C 키 생성·캡슐화·역캡슐화. 난수 콜백은 OpenSSL `RAND_priv_bytes`를 사용했다. 하네스에서 비밀키 저장소 소거는 타이머 뒤에 했다. |

공개키 출력을 각 캡슐화에, 암호문 출력을 대응하는 역캡슐화에 전달했다. 별도 전송 프레임, 스레드 시작, Rust FFI, TLS는 이 표에 포함되지 않는다. OpenSSL 최적화와 Frodo 참조 빌드, OPT2의 연구 프로필은 구현 선택과 매개변수가 다르다. 이 결과로 같은 보안 수준의 성능 순위를 정할 수 없다. [컴파일 로그][build] · [바이너리 해시][hashes] · [동적 라이브러리 해시][lib]

Frodo 소스는 `e1edeb3af1fae0d5727683bd2f5465280ec2437a`의 11개 파일 해시를 대조했다. 공식 `PQCkemKAT_43088_shake.rsp`의 Git blob은 `7029108ac9137d9c2dcf74bbfe95332250973496`, SHA-256은 `05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd`다. 후보의 Rust release 제공자 시험 3개가 종료 0으로 끝났으며 KAT `count=0..99`에서 키 생성·캡슐화·역캡슐화 결과가 100/100 일치했다. 결정적 KAT 난수는 성능 표본에 사용하지 않았다. [제공자 계약][provider] · [KAT 원본][kat]

## Rust 프로토콜 루프백

| 프로필 | TCP 연결 | TLS 1.3 + Spiral 핸드셰이크 | 인증된 DATA 왕복 | 인증 CLOSE |
|---|---:|---:|---:|---:|
| OPT2 `0xF001` | 0.029 / 0.219 / 0.347 | 1.955 / 2.503 / 3.324 | 0.056 / 0.148 / 0.246 | 0.064 / 0.152 / 0.272 |
| Frodo `0xF103` | 0.028 / 0.238 / 0.383 | 64.651 / 74.591 / 90.945 | 0.090 / 0.188 / 0.305 | 0.075 / 0.174 / 0.357 |
| ML-KEM-512 | — | — | — | — |

ML-KEM-512를 선택하는 Spiral 핸드셰이크 경로가 없어서 프로토콜 행은 미측정이다. 후보의 OPT2와 Frodo는 동일한 release 하네스, 한 Tokio 런타임, 실제 `127.0.0.1` TCP, 검증된 시험 CA·서버 이름·서명 핀을 사용했다. 프로필별 30회 워밍업과 300회 측정을 교대로 수행했다. 각 회차는 새 연결 하나에서 서버가 64 B DATA를 확인하고 동일한 64 B를 반환하며 양쪽이 인증 CLOSE를 마쳤다. 한 프로세스에서 양쪽을 구동한다. [Rust 하네스][channel] · [프로토콜 원본][chanraw]

핸드셰이크 시간은 TCP 연결 후부터 양쪽의 핸드셰이크 반환까지이며 인증 설정 로딩, TLS, 키 교환, Finished를 포함한다. OPT2는 준비한 KEM 풀의 워커 한 개를 재사용한다. Frodo는 연결마다 스코프 스레드를 만드는 기존 제공자와 프레임 로그를 사용한다. Frodo DATA·CLOSE에도 프레임 로그 비용이 포함된다. DATA 지연은 인증 세션이 수립된 뒤의 한 왕복이며 키 생성과 캡슐화가 포함되지 않는다. 루프백 차이를 순수 KEM 비용이나 서버 처리 용량으로 해석할 수 없다. [Frodo 핸드셰이크][frodo-handshake] · [기존 다중 연결 도구][old-channel]

기존 두 프로세스 드라이버의 OPT2·Frodo 양성, 프로필 불일치와 신뢰하지 않는 CA 거부 대조도 통과했다. Frodo 프레임은 ClientHello 147 B, ServerHello 21,707 B, ClientKey 21,772 B, ServerFinished 72 B였으며 새 측정의 두 방향 이벤트가 일치했다. 64 B DATA 프레임은 120 B, CLOSE는 57 B였다. 이 값은 Spiral 프레임 길이이며 바깥쪽 TLS와 TCP/IP 오버헤드를 제외한다. [기능 대조][smoke] · [전송 명세][wire]

## Python 구현 비교

같은 CPU에서 기존 `compare_spiral_opt2_mlkem.py`를 그대로 실행했다. 이 표는 공개 바이트 API의 비용이며, OPT2가 별도의 공개키·암호문 내보내기와 읽기를 포함하는 방식이다. 구현별 워밍업 30회, 표본 300회, 공유키 불일치 0건이다. 원본 환경의 `cpu_affinity_pinned`는 도구가 고정해서 쓰는 필드이며 실제 외부 `taskset -c 0` 명령을 함께 보존했다. 기존 [Python 보고서][old-python]의 과거 호스트 수치와 이번 수치를 합산하지 않았다. [새 Python 원본][pyraw]

| 구현 | 키 생성 | 캡슐화 | 역캡슐화 | 세 단계 합계 | 공개키 / 암호문(B) |
|---|---:|---:|---:|---:|---:|
| OPT2 Python · SKW1 6 | 1.239 / 1.901 / 2.418 | 2.067 / 2.722 / 3.359 | 2.860 / 3.711 / 4.412 | 6.289 / 7.875 / 10.006 | 808 / 1,160 |
| ML-KEM-512 · kyber-py 1.2.0 | 1.895 / 2.468 / 3.483 | 2.628 / 3.715 / 5.336 | 3.757 / 4.948 / 7.098 | 8.369 / 10.913 / 13.073 | 800 / 768 |

## DGH-RRT 기초 산술

같은 CPU에서 기존 Python [산술 측정기][dgh-code]를 사용했다. `m₀=4` 단항식과 `Ψ=I`의 공개 fixture로, 이전 `03acd4f48745283245f04bd42a106be7c4a06ff5`에서 읽은 기준 연산과 후보의 연산을 비교했다. 워밍업 1회, 행렬 4개 × 입력 8개로 짝지은 32회, 복원·출력 불일치 0건, 최대 유효 오차 16이었다. DGR1로 실제 인코딩한 첫 공개 행렬 A는 46,088 B, 관측 C는 15,368 B다. 두 바이트열의 해시는 해당 측정 행과 일치했다. 이 실험의 경로에는 KEM 공유키와 프로토콜이 없다. [산술 원본][dgh-raw] · [바이트와 해시][dgh-sizes]

| 연산 | 표본 | 중앙값 / p95 / p99(ms) |
|---|---:|---:|
| A와 트랩도어 구성 | 4 | 38.152 / 40.532 / 40.532 |
| 공개 행렬 패킹 | 4 | 2.105 / 2.242 / 2.242 |
| 단항식 트랩도어 준비 | 4 | 0.788 / 0.936 / 0.936 |
| 순방향 기준 산술 | 32 | 510.952 / 550.859 / 562.788 |
| 패킹된 행렬 재사용 순방향 | 32 | 9.802 / 11.979 / 14.541 |
| 기준 트랩도어 변환·구간 복호·클래스 복원 | 32 | 18.755 / 24.890 / 26.694 |
| 단항식 트랩도어 변환·구간 복호·클래스 복원 | 32 | 8.868 / 11.621 / 11.683 |

두 순방향 시간은 A 구성과 패킹을 제외한다. 두 복원 시간은 C 코덱 왕복이 끝난 뒤부터이며 준비 비용을 제외한다. 표본 4개의 p95·p99와 표본 32개의 p99는 각 관측 최댓값이다.

## 재계산과 재실행

저장소 루트에서 저장된 표본을 검증한다. SHA-256 목록과 원본에서 다시 계산한 요약을 대조한다. 빌드나 네트워크 연결 없이 실행할 수 있다. [저장된 요약][summary] · [집계 코드][summarizer]

```bash
set -euo pipefail
ev="$PWD/docs/evidence/performance-0950ecb"
(cd "$ev" && sha256sum -c SHA256SUMS)
tmp=$(mktemp)
python3 -B research/performance_0950ecb/summarize.py "$ev" > "$tmp"
diff -u "$ev/summary.json" "$tmp"
rm "$tmp"
```

새 측정에는 위 버전의 Linux x86-64 도구와 OpenSSL 개발 헤더가 필요하다. 후보 Git 객체와 DGH 비교 기준 객체를 확보한 저장소에서 진행한다. 아래의 루프백은 시험용 키와 인증서를 임시로 만들고 정리한다. 소스를 고정하고 별도 디렉터리에서 빌드한다. 같은 데이터에서 결과 재계산은 정확히 일치하며, 새 측정의 지연은 호스트 상태와 스케줄링에 따라 달라진다.

```bash
set -euo pipefail
kit="$PWD/research/performance_0950ecb"
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
git init -q "$lab/frodo"
git -C "$lab/frodo" fetch --depth 1 https://github.com/microsoft/PQCrypto-LWEKE.git e1edeb3af1fae0d5727683bd2f5465280ec2437a
git -C "$lab/frodo" switch --quiet --detach FETCH_HEAD
python3 -m venv "$lab/venv"
source "$lab/venv/bin/activate"
python -m pip install -r "$lab/src/protocol_v01/requirements.txt" -r "$lab/src/code/opt2/requirements.txt"
cpu=$(python -c 'import os; print(min(os.sched_getaffinity(0)))')
taskset -c "$cpu" bash "$kit/run.sh" "$lab/src" "$lab/frodo" "$lab/results"
```

실제 명령, 종료 코드, 빌드 전후 식별 자료는 원본 디렉터리에 있다. 네이티브 KEM, Rust 프로토콜, DGH 산술, Python 비교의 실제 경과는 각각 20.863초, 22.969초, 20.099초, 15.878초였으며 종료 코드는 모두 0이다. KAT와 기능 대조도 종료 0으로 별도 기록했다. [실행기][run] · [원본 목록][raw]

[candidate]: https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c
[frodo-source]: https://github.com/microsoft/PQCrypto-LWEKE/tree/e1edeb3af1fae0d5727683bd2f5465280ec2437a/FrodoKEM
[provider]: ../protocol_rust/FRODO_PROVIDER.ko.md
[wire]: ../protocol_rust/FRODO_WIRE_PROFILE.ko.md
[frodo-handshake]: ../protocol_rust/src/handshake/frodo.rs
[old-channel]: ../protocol_rust/benchmark.py
[old-python]: ../code/opt2/RESULTS.md
[dgh-code]: ../code/dgh_rrt/compare_arithmetic.py
[kem]: ../research/performance_0950ecb/kem.c
[channel]: ../research/performance_0950ecb/channel.rs
[summarizer]: ../research/performance_0950ecb/summarize.py
[run]: ../research/performance_0950ecb/run.sh
[raw]: evidence/performance-0950ecb/README.md
[kemraw]: evidence/performance-0950ecb/kem.stdout.gz
[chanraw]: evidence/performance-0950ecb/channel.stdout.gz
[pyraw]: evidence/performance-0950ecb/python-kem.json.gz
[build]: evidence/performance-0950ecb/native-build.stderr
[hashes]: evidence/performance-0950ecb/binaries-before.txt
[lib]: evidence/performance-0950ecb/libraries.sha256
[kat]: evidence/performance-0950ecb/kat.stdout.gz
[smoke]: evidence/performance-0950ecb/protocol-smoke.stdout
[dgh-raw]: evidence/performance-0950ecb/dgh/trials.jsonl
[dgh-sizes]: evidence/performance-0950ecb/dgh/wire-sizes.json
[summary]: evidence/performance-0950ecb/summary.json
