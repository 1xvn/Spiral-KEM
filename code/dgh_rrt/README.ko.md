# DGH-RRT의 공개 행렬·트랩도어 복호 로컬 실험

**판정은 T의 분포와 행렬 폭 재설계, 전체 KEM 착수 보류다.** 단항식 트랩도어는 오차를 제어하고 정확한 복호를 가능하게 한다. 같은 선택 때문에 공개된 A₀를 고정하면 오른쪽 열 하나의 가능한 값이 510⁴개 이하로 제한된다. 이 모듈은 Spiral-KEM 프로토콜과 분리된 Python 연구 코드다. [실험 코드](experiment.py) · [32회 원본](evidence/local32/benchmark/trials.jsonl)

## 소스와 후보 분포

- 연구 브랜치의 기점은 main `e084d3823d9a827edd89427cfec60b6945109a1b`, 실험 소스는 `6a1cd71856585e6565ae3f039664175d7374215d`이다. 기준선은 `2605059a9545741d0f1764966408c30dfa3a1048`의 기본 OPT2다. 실행한 OPT2 파일의 SHA-256은 `74c1ff02669d5b6eea87ccf650bc6930bc1822ffe8568fa68ce79fb29958a118`이다. 실험기는 이 해시를 확인한 뒤 기준선을 불러온다. [OPT2 원본](https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/spiral_kem_toy_v031_opt2.py) · [실행 환경 및 소스 해시](evidence/local32/benchmark/environment.json)
- R=F₃₃₂₉[x]/(x²⁵⁶+1), h=3, ℓ=12, m₀=4, m=40이다. A₀의 3×4개 다항식에서 각 계수는 0…3328 이산 균일, T의 4×36개 원소는 σxᵏ로 둔다. σ는 −1, +1에서, k는 **1…255**에서 독립 균일 추출한다. e₀의 4개 다항식에서 각 계수는 정수 −3…3, e₁의 36개 다항식에서는 −4…4에서 독립 균일 추출한다. 회전과 부호에 의한 오차 누적을 계산할 수 있고 416 경계 안에서 정상 경로를 먼저 검증할 수 있어 이 한 세트를 택했다.
- 위 독립성은 수학 모델의 가정이다. 재현 실행에서는 공개 문자열 `DGH-RRT-local-v1/회차/역할`의 SHA-256으로 Python Random을 초기화한다. A₀, T, e₀, e₁, 순환, 대표, OPT2의 스트림을 분리해 매 회차 모두 새로 만든다. 정수 순환 z의 첫 세 다항식과 w의 세 다항식은 계수 −q…q−1에서 추출하고 z의 마지막 좌표를 0으로 둔다. [공개 fixture와 분포 구현](experiment.py)

## 확인한 정확성

𝔟=D, Ψ=I이다. ∂₂와 z+∂₂w를 D에서 먼저 계산한 뒤 각 사슬 가군에 πᵢ:Pᵢ→Pᵢ/qPᵢ를 적용한다. 축소된 ∂₂의 상은 첫 좌표 전체이고, 순환의 마지막 좌표는 0이다. θ는 세 순환 좌표를 읽으며, 복원 후 첫 좌표를 몫으로 보내면 H₁≅R²가 된다. [구현](dgh_rrt.py) · [사슬·구간 회귀](test_dgh_rrt.py)

A=[A₀ | G−A₀T], S=[T;I₃₆]이므로 AS=G이다. 보통 전치에서 C=Aᵀs+(e₀,e₁)는 SᵀC=Gᵀs+E, E=Tᵀe₀+e₁을 만족한다. 단항식과의 곱은 x²⁵⁶=−1에 따른 부호 있는 순열이므로 모든 가능한 추출에서 ‖E‖∞≤4·3+4=16이다. 검토서 3절의 역순 구간 복호는 ‖E‖∞≤416일 때 각 계수를 복원한다. 각 단계에서 가능한 정수 이동의 구간 폭은 최대 6·416/3329<1이고, 실제 계수의 대표가 그 구간에 남는다. 이전 정수 구간의 폭은 매 단계 적어도 절반으로 줄어 최종 폭은 ⌊832/2¹¹⌋=0이다.

| 확인한 항목 | 결과 |
|---|---|
| 독립된 회차 번호 32개, 각기 새 공개 행렬 | AS=G가 32/32회 성립 |
| SᵀC와 Gᵀs+E의 계수 직접 비교 | 32×36×256=294,912개, 불일치 0. E는 별도 인덱스 회전식으로 계산 |
| 비밀·순환·축소 호몰로지 복원 | 32/32회 일치. 매회 s의 768개 계수와 H₁의 512개 계수를 원본과 대조 |
| 회차별 최대 절댓값 | 16이 18회, 15가 13회, 14가 1회. 전체 관측 최댓값 16 |
| 별도 경계 회귀 | 오차 0, +416, −416 및 양방향 모듈러 경계 교대 fixture에서 원본 복원. 3,329개 스칼라×5패턴 전부 복원. 반경 안에 해가 없는 (417,0,…,0) 대조는 거부 |

32회의 후보 분포와 별도 경계 회귀의 모집단은 다르다. 416은 구간 복호의 보장 반경, 16은 이 분포의 결정적 상한이자 이번 관측 최댓값이다. [회차별 원본](evidence/local32/benchmark/trials.jsonl) · [경계 시험 원본](evidence/local32/controls.json)

## 공개 행렬에 필요한 보안 가정

| 항목 | 근거와 판정 |
|---|---|
| A의 오른쪽 블록의 조건부 분포 | 공개 A₀를 고정하자. 임의의 열 j에서 Gⱼ−A₀Tⱼ는 네 개의 부호 있는 단항식이 정하는 함수다. 입력 공간의 크기는 510⁴=67,652,010,000이고, 출력 지지집합은 이보다 작거나 같다. 해당 열의 조건부 엔트로피는 최대 35.98비트다. 균일한 R³ 열의 공간은 3329⁷⁶⁸개(약 8,986.27비트)다. |
| 통계적 균일성 | 위 지지집합 사건의 확률은 후보에서 1, 독립 균일 열에서 최대 510⁴/3329⁷⁶⁸이다. 따라서 (A₀,오른쪽 열)의 통계 거리는 적어도 1−510⁴/3329⁷⁶⁸이다. 전체 공개 행렬도 해당 열로 사영할 수 있어 같은 하한을 가진다. 균일 행렬과의 통계적 근접성을 전제로 한 논증은 이 분포에서 성립하지 않는다. |
| 계산적 보안 | 지지집합 계산은 전체 시스템의 공격 시간 추정치가 아니다. 공개 G, 같은 A₀를 재사용하는 36개 열, 짧은 T를 함께 관측할 때의 구별·트랩도어 은닉 난이도에 대한 근거가 없다. 후보 열 하나의 작은 공간과 일관되는 구체적 난이도 평가가 필요하다. |
| 순방향 출력과 KEM | 구조화된 A와 위 비밀·오차 분포에 대해 (A,Aᵀs+e)의 구별 난이도나 비밀/클래스 은닉을 보이는 환원은 확보하지 못했다. OPT2나 일반 Module-LWE 비용을 이 분포에 대입할 근거도 없다. 정규 암호문 처리, 키 파생을 포함한 CCA 변환과 그 보안 분석은 이번 정확성 시험 범위 밖이다. |

다음 분포 검토에서는 열의 입력 공간과 공개 행렬에 필요한 보안 목표를 정하고, 같은 후보에서 ‖Tᵀe₀+e₁‖∞가 416 이하가 될 조건 또는 실패 꼬리 상계를 다시 계산해야 한다. 현 후보는 기능 회귀용으로 보존한다.

## 같은 머신의 시간과 바이트 수

Debian 13, Linux 6.18.57 x86-64, KVM의 AMD EPYC 9V74, CPython 3.12.14, 논리 CPU 0 고정, 기본 GC 활성 상태였다. 같은 프로세스에서 각 경로를 1회 워밍업하고, 이후 32회에서 어느 방식을 먼저 실행할지 교대했다. perf_counter_ns의 경과 시간 중앙값을 ms로 환산했다. 외부 전송용 DGR1·SKW1 인코딩 및 파싱, 설정·키 생성, 독립 검산과 파일 기록은 네 구간 모두에서 제외했다. OPT2의 해시·재암호화 비교가 내부에서 호출하는 기존 직렬화는 측정 시간에 포함했다.

| 경로 | 중앙값 | 시간에 포함한 연산 |
|---|---:|---|
| DGH-RRT 순방향 | 653.126 ms | 복호 가능한 s와 e를 준비한 후 Python 학교식 다항식 곱으로 Aᵀs+e 계산 |
| DGH-RRT 트랩도어 복호 | 21.172 ms | SᵀC, 768개 역순 구간 복호, Ψ⁻¹·θ⁻¹ 및 클래스 복원 |
| OPT2 캡슐화 | 1.923 ms | 기본 encapsulate, 공개키 검사, 공개 fixture 난수로 메시지 추출, 암호화, 키 파생. OPT2는 정수 패킹 곱 사용 |
| OPT2 역캡슐화 | 2.959 ms | 기본 decapsulate, 입력·키 검사, 메시지 복원, 재암호화 비교, 정상·fallback 키 계산과 선택 |

OPT2의 32바이트 공유키는 32/32회 일치했다. DGH-RRT 출력은 복원된 환 벡터와 클래스다. 구현 최적화와 연산 목적이 달라 이 표에서 완성 KEM 간 속도 비율이나 생산 성능을 도출할 수 없다. [원시 ns 표본](evidence/local32/benchmark/trials.jsonl) · [중앙값](evidence/local32/benchmark/summary.json)

| 파일 | 실제 바이트 | 인코딩 범위 |
|---|---:|---|
| [DGH-RRT 공개 행렬 A](evidence/local32/benchmark/dgh_A.bin) | 46,088 | 8바이트 헤더와 3×40개의 다항식 전체 |
| [DGH-RRT 암호문 C](evidence/local32/benchmark/dgh_C.bin) | 15,368 | 헤더와 40개 다항식 전체 |
| [OPT2 SKW1 공개키](evidence/local32/benchmark/opt2_pk.bin) | 808 | 헤더, 행렬 시드 32바이트와 2개 다항식 |
| [OPT2 SKW1 암호문](evidence/local32/benchmark/opt2_ct.bin) | 1,160 | 헤더와 3개 다항식 |

DGH-RRT는 이 실험의 DGR1 프로필 1로 기록한다. 헤더는 ASCII DGR1, 종류 A/C, 프로필 1, 예약 0 두 바이트다. 이어서 행 우선, 계수 인덱스 순으로 다항식당 384바이트(계수 두 개당 little-endian 3바이트)를 쓴다. 표는 회차 0에 보존한 파일 길이이며 모든 측정 회차의 길이·바이트 해시·파싱 왕복을 기록했다. 네트워크 프레임과 비공개 트랩도어 S는 이 수치에 포함되지 않는다. [코덱](wire.py) · [형식 회귀](test_wire.py)

## 재현

저장소 루트에서 실행한다. Linux, Python 3.10 이상, util-linux의 taskset이 필요하다. 원본의 종료 코드는 사슬·구간 회귀(6개), 형식 회귀(2개), 32회 비교가 각각 0이다. 워밍업은 JSONL의 trial −1에 따로 있다. 아래 명령은 새 경로에 결과를 쓴다.

```bash
git switch --detach 6a1cd71856585e6565ae3f039664175d7374215d
out=$(mktemp -d)
python3 -B code/dgh_rrt/test_dgh_rrt.py --json "$out/controls.json"
python3 -B -m unittest discover -s code/dgh_rrt -p test_wire.py -v
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
taskset -c "$cpu" python3 -B code/dgh_rrt/experiment.py --trials 32 "$out/benchmark"
```

별도 머신에서 시간은 달라질 수 있다. 같은 환경에서 fixture 재현은 회차별 바이트 SHA-256과 대조한다. [실제 argv 및 환경](evidence/local32/benchmark/environment.json) · [보존 파일 해시](evidence/local32/SHA256SUMS)

## 패킹 곱셈과 단항식 트랩도어 통합

첨부 `Spiral_DGH_RRT_arithmetic.zip`의 SHA-256은 `915b004c9aa1f66596438c8595dc5ad71cc8626fe029e189650ff99f8d4ba0e0`이다. ZIP의 산술 커널을 저장소의 행렬, 암호문 및 트랩도어 표현에 연결했다. 준비된 공개 행렬은 `prepare_public_matrix(A)`로 만들고 `forward()`에 전달해 반복 사용한다. `prepare_trapdoor(S)`는 S의 항등 블록과 T의 부호 있는 단항식을 검증한다. 준비한 값을 `recover()`에 전달하면 부호가 붙은 계수 회전으로 SᵀC를 계산한 뒤 기존 구간 복호를 수행한다. 일반 행렬 S도 기존 방식으로 복호할 수 있다. [산술 커널](arithmetic.py) · [호출 경로](dgh_rrt.py)

32비트 칸 하나의 상계는 256·3328² < 2³²이다. 패킹해 곱한 결과는 행별로 먼저 꺼내고 그 뒤에 더한다. 환원 시 높은 차수 쪽 계수를 빼서 x²⁵⁶=−1을 반영한다. T의 단항식도 같은 규칙으로 경계를 넘는 계수의 부호를 바꾼다. [최대 계수 및 부호 경계 회귀](test_dgh_rrt.py)

기준은 통합 전 `03acd4f48745283245f04bd42a106be7c4a06ff5`의 소스이고 측정한 통합 코드는 `894f201264bb695f6877d10eadcfdb7e6853e523`이다. 두 경로에 같은 A, S, s, 오차를 전달했다. 공개 행렬 4개를 준비해 각각 입력 8개를 처리했다. 별도 fixture 예열은 1회였고 회차마다 실행 순서를 교대했다. 이전 공개 fixture와 같은 생성기를 사용했으며, 준비한 A 네 개의 해시와 첫 C의 해시를 이전 원본과 다시 대조했다. [환경과 소스 해시](evidence/arithmetic32/benchmark/environment.json) · [회차별 원본](evidence/arithmetic32/benchmark/trials.jsonl)

| 구간 | 표본 | 통합 전 중앙값 (ms) | 통합 후 중앙값 (ms) |
|---|---:|---:|---:|
| A와 S 구성, 양쪽 공통 | 4 | 42.955 | 42.955 |
| 공개 행렬 A의 1회 패킹 | 4 | 해당 없음 | 2.411 |
| 단항식 트랩도어 1회 준비 | 4 | 해당 없음 | 0.898 |
| 준비한 A를 재사용한 순방향 | 32 | 647.228 | 10.391 |
| SᵀC·768계수 구간 복호·클래스 복원을 포함한 전체 복호 | 32 | 20.277 | 9.471 |

Debian 13 x86-64, AMD EPYC 9V74, CPython 3.12.14의 한 프로세스를 논리 CPU 0에 고정했다. 준비 비용은 호출 시간과 분리했으며 fixture 생성, DGR1 직렬화 및 파싱, 독립 검산과 파일 기록은 표의 연산 시간에서 제외했다. 통합 전에는 A를 재사용하고 통합 후에는 같은 A를 패킹해 재사용했다. 두 복호 호출에는 같은 DGR1 암호문을 파싱한 값을 넣었다. [준비 원본](evidence/arithmetic32/benchmark/preparation.jsonl) · [요약 JSON](evidence/arithmetic32/benchmark/summary.json)

32회 모두 순방향 암호문 327,680개 계수와 가젯 변환 294,912개 계수가 일치했다. 비밀 벡터 24,576개 계수, 축소된 순환, 호몰로지 클래스 16,384개 계수가 두 경로 및 원래 fixture와 일치했다. 최대 유효 오차는 16이었다. 단위·형식 회귀 11개와 기존 OPT2 비교기 1회 확인은 모두 종료 코드 0이었다. OPT2 확인에 사용한 회차 0의 공개 파일 네 개는 이전 원본과 바이트 단위로 동일했다. [회귀 로그](evidence/arithmetic32/unit.stderr) · [기존 엔트리포인트 확인](evidence/arithmetic32/opt2-smoke-summary.json) · [증거 해시](evidence/arithmetic32/SHA256SUMS)

검증 소스 커밋 또는 이를 포함한 브랜치의 저장소 루트에서 다시 실행할 수 있다.

```bash
out=$(mktemp -d)
cpu=$(python3 -B -c 'import os; print(min(os.sched_getaffinity(0)))')
taskset -c "$cpu" python3 -B code/dgh_rrt/compare_arithmetic.py "$out/benchmark"
python3 -B -m unittest discover -s code/dgh_rrt -v
```

### Windows 물리 PC에서 재현

Windows PowerShell에 Git for Windows와 CPython 3.10 이상이 필요하다. 아래 명령의 `py -3`은 Windows Python 런처를 사용한다. 런처 대신 PATH에 Python을 등록했다면 같은 위치에서 `python`을 실행한다. Git의 LF 체크아웃 설정은 OPT2 기준 소스의 바이트 해시도 비교할 때 필요하다.

```powershell
$run = Join-Path $env:USERPROFILE ("Spiral-DGH-RRT-" + (Get-Date -Format "yyyyMMdd-HHmmssfff"))
$src = Join-Path $run "src"
$out = Join-Path $run "results"
New-Item -ItemType Directory -Path $run, $out | Out-Null

git clone -c core.autocrlf=false --branch research/dgh-rrt-windows --single-branch https://github.com/1xvn/Spiral-KEM.git $src
if ($LASTEXITCODE -ne 0) { throw "git clone failed" }
Set-Location -LiteralPath $src
git rev-parse HEAD | Set-Content (Join-Path $out "commit.txt")

py -3 -B -m unittest discover -s code/dgh_rrt -v 2>&1 | Out-File (Join-Path $out "unit.log") -Encoding utf8
$unitCode = $LASTEXITCODE
py -3 -B code/dgh_rrt/compare_arithmetic.py (Join-Path $out "benchmark") 2>&1 | Out-File (Join-Path $out "benchmark.log") -Encoding utf8
$benchCode = $LASTEXITCODE
"unittest=$unitCode", "benchmark=$benchCode" | Tee-Object -FilePath (Join-Path $out "exit-codes.txt")
if ($unitCode -ne 0 -or $benchCode -ne 0) { throw "실행 실패. 결과 폴더: $out" }
Get-Content -LiteralPath (Join-Path $out "benchmark\summary.json")
"결과 폴더: $out"
```

정상 결과는 회귀와 벤치마크 종료 코드가 모두 0이고, 요약 JSON에서 `passed=32`, `mismatches=0`이다. Windows에서는 이 실행 명령이 CPU 고정을 적용하지 않으므로 `cpu_affinity`는 JSON에 `null`로 기록된다. 통합 전후 비교는 같은 프로세스에서 실행 순서를 교대한다. 비교에 사용한 커밋과 원본 ns 표본은 결과 폴더의 `benchmark/environment.json`과 `benchmark/trials.jsonl`에 남는다.
