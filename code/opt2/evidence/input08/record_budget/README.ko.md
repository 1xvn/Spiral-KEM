# Rust record 실행 요청과 실제 콜백 수

검토 시작 HEAD는 [#57 병합 df038ef0a304b971318825b9b7cc1c942c3fb56e](https://github.com/1xvn/Spiral-KEM/commit/df038ef0a304b971318825b9b7cc1c942c3fb56e)이다. 관측 대상은 [#56 병합 912520aad978b53f5e16df47d2479518ecc9e543](https://github.com/1xvn/Spiral-KEM/blob/912520aad978b53f5e16df47d2479518ecc9e543/.github/workflows/rust-record-fuzz.yml#L34-L38)의 [push 작업](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855746/job/150656342129)이다. 이 작업은 정상 종료했고 **2,000회 이내라는 조건은 충족하지 않았다.** 아래 판정은 실행 횟수에 한정한다.

## 원본에서 카운터까지

[ZIP 16619947124](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855746/artifacts/16619947124)의 `rust-records.tar.gz` 안 `rust-records/` 기준이다. [ZIP 해시](../SHA256SUMS)와 내부 `SHA256.json`을 대조했다. `result.json` SHA-256은 `726eb6fc86881a94c6e6f6a247ef429ec95af4a4a5d577e6d5a0cd0de6ca6b62`, `record/engine.log`는 `9e9e65d04aa2ca7116c4822a21b84dceacde0d587eec7578119def0f8c7c88e8`이다. [줄 번호가 있는 로그 발췌](engine-lines.txt)를 함께 보존했다.

| 항목 | 근거와 의미 |
|---|---|
| 요청 2,000회 | [CI 38행](https://github.com/1xvn/Spiral-KEM/blob/912520aad978b53f5e16df47d2479518ecc9e543/.github/workflows/rust-record-fuzz.yml#L38)의 `--runs 2000 --seconds 10`을 [실행기](https://github.com/1xvn/Spiral-KEM/blob/912520aad978b53f5e16df47d2479518ecc9e543/protocol_rust/fuzzing/campaign.py#L296-L306)가 변환한다. JSON 92–105행의 argv와 923행의 `requested_runs_per_target`이 일치한다. [드라이버](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerDriver.cpp#L705-L722)가 `MaxNumberOfRuns`를 설정한다. |
| 초기화 578회 | 로그 5–7행의 비어 있지 않은 시드 577개와 [빈 입력 콜백 1회](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L810-L843)가 합쳐져 `#578 INITED`가 됐다. JSON 909행의 초기 파일 578개 중 빈 파일이 1개다. 초기화 횟수는 [카운터 스냅숏](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L330)에서 읽는다. 메모리에 채택된 `corp: 40`과도 구분한다. |
| 최종 2,140회 | 로그 65행 `#2140 DONE`, 71행 `Done 2140 runs`, 72행 `stat::number_of_executed_units: 2140`이 일치한다. [콜백 진입](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L594-L619)에서 증가한 같은 누적값이 [DONE](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L910-L915)·[요약](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerDriver.cpp#L914-L920)·[통계](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L368)에 나온다. [기존 판독](https://github.com/1xvn/Spiral-KEM/blob/912520aad978b53f5e16df47d2479518ecc9e543/protocol_rust/fuzzing/campaign.py#L35-L55)과 JSON 909–919행에서 초기화 578, 실행 2,140, 종료 0이다. |
| 별도 대조 | 최종 파일 629개와 `record/replay/batch-0000.log`부터 `0019.log`까지의 629행을 대조했다. [저장분 집계](../summary.json)의 레코드 명령은 2,545개, 그중 mutate 252개다. 엔진 전체 변이 연산 수는 확인 불가다. |

JSON에 기록된 명령의 공통 절대 경로를 `D`로 줄였다. 엔진의 정수 초 표기는 1초, 빌드와 재생 등을 포함한 실행기는 124.254691초, 외부 엔진 프로세스 제한은 70초였다. 아래는 당시 명령 기록이다.

```bash
D=/home/runner/work/Spiral-KEM/Spiral-KEM/fuzz-results/rust-records
"$D/build/cargo-target/x86_64-unknown-linux-gnu/release/record_target" "$D/record/corpus" \
  -runs=2000 -max_total_time=10 -seed=20261107 -max_len=258 -timeout=5 \
  -rss_limit_mb=1536 -print_final_stats=1 "-artifact_prefix=$D/record/artifacts/"
```

## 왜 상한을 넘을 수 있는가

[Cargo.lock](https://github.com/1xvn/Spiral-KEM/blob/912520aad978b53f5e16df47d2479518ecc9e543/protocol_rust/fuzz/Cargo.lock#L445-L448), `cargo-build.log` 88행과 `rustc-invocations.jsonl` 143행에 `libfuzzer-sys 0.4.10`이 나타난다. 실행기는 [외부 라이브러리 재지정을 제거](https://github.com/1xvn/Spiral-KEM/blob/912520aad978b53f5e16df47d2479518ecc9e543/protocol_rust/fuzzing/campaign.py#L124-L141)하며 컴파일 기록은 `link_libfuzzer`, `static=fuzzer`와 [번들 소스 빌드](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/build.rs#L22-L46)를 가리킨다. [crate](https://static.crates.io/crates/libfuzzer-sys/libfuzzer-sys-0.4.10.crate) SHA-256은 `5037190e1f70cbeef565bd267599242926f724d3b8a9f510fd7e0b540cfa4404`다. [vendoring 기록](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/update-libfuzzer.sh#L9-L11)은 LLVM `6146a88f60492b520a36f8f8f3231e15f3cc6082`을 지정한다. `rustc-version.log`의 rustc 1.101.0-nightly (c980177d8), LLVM 23.1.5는 컴파일러 정보다. JSON 1219–1222행의 CI 실행 파일 해시는 `0e81db74dc684999ae132d13c16ee9a9bc37580f03a7698f4791b8b8edc02228`이며 실행 파일 자체는 ZIP에 없다.

1. 초기화는 이미 578에서 끝났다. 일반 검색 루프의 [변이 직전](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L745-L768)과 [초기화 이후 누수 재검사](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L681-L696)는 횟수 한도를 확인한다.
2. [기본 재읽기 주기는 1초](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerFlags.def#L121-L123)다. [외부 루프](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L872-L895)는 횟수·시간을 검사하기 **전에** 주기가 되면 corpus를 다시 읽는다. [디렉터리](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerIOPosix.cpp#L55-L78)와 [파일](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerIO.cpp#L101-L120)의 수정 시각을 보고 후보를 고른다. [재읽기 루프](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L415-L443)는 메모리 corpus에 없는 입력마다 별도의 횟수 검사 없이 [RunOne](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L508-L516)을 호출한다.
3. 따라서 이 소스의 단일 일반 루프라는 조건에서 2,001–2,140번째 콜백은 재읽기로 설명된다. **140은 초과량이며 재읽기 총수의 하한이다.** 예컨대 마지막 재읽기가 2,000보다 앞서 시작할 수 있다. 재읽기에서 새 특징이 채택돼야 `RELOAD`가 출력되고 상세 목록은 높은 verbosity를 요구한다. 원본에는 회차별 진입 카운터나 재읽기 파일 목록이 없다. 실제 묶음의 시작점·파일·총수는 확인 불가다. `2140−578=1562`는 초기화 후 콜백 수다. 여기에 578을 다시 더하거나 1,562를 변이 수로 기록하지 않는다.

## 정상 시드만 사용한 로컬 대조

[시드 생성 코드](https://github.com/1xvn/Spiral-KEM/blob/912520aad978b53f5e16df47d2479518ecc9e543/protocol_rust/fuzzing/record_inputs.py#L211-L236)의 정상 DATA → deliver → CLOSE 입력 세 개를 사용했다. [해시와 실행 기록](probe.json)의 A·B·C는 #56 manifest와 재생 결과에서도 모두 수용됐다. [계수용 콜백](probe.cpp)은 입력 내용을 변경하지 않는다. 빈 입력과 A로 초기화한 뒤 한 번의 호출에서 1.15초 기다리고 B·C를 임시 corpus에 복사한다. 이때 A를 그대로 돌려준다. [실행 스크립트](probe.py)가 같은 엔진을 한 번 빌드한다. 각 회차의 사전 예산은 `-runs=3`, 콜백 최대 5회, 엔진 4초, 외부 8초다.

| 재읽기 간격 | 콜백 순서 | 초기화 / 최종 | 벽시계 초 | 종료 |
|---|---|---:|---:|---:|
| [60초](reload-60.log) | 빈 입력, A, A | 2 / 3 | 1.171045 | 0 |
| [1초](reload-1.log) | 빈 입력, A, A, C, B | 2 / 5 | 1.217215 | 0 |

Linux x86-64, glibc 2.41, g++ 14.2.0, Python 3.12.14에서 실행했다. 파일 열거 순서에 따라 B와 C의 순서는 달라질 수 있다. 두 로그에 sanitizer 함수 세 개를 찾지 못했다는 경고가 있다. 이 실험은 번들 엔진의 카운터만 대조한다. Rust 레코드 처리·sanitizer 동작·과거 CI 바이너리 재실행은 범위 밖이다. 최초 Python 준비 시 모듈 경로 오류(종료 1, 엔진 미실행)를 수정한 뒤 두 회차를 수행했다.

```bash
# 저장소 루트, Python 3.12 및 g++
set -eu
d=code/opt2/evidence/input08/record_budget
tmp=$(mktemp -d)
curl -fsSL https://static.crates.io/crates/libfuzzer-sys/libfuzzer-sys-0.4.10.crate -o "$tmp/f.crate"
python3 -B "$d/probe.py" "$tmp/f.crate" "$tmp/local"
python3 -B -S -m unittest discover -s protocol_rust/fuzzing -p 'test_*.py' -v
```

## 판독과 예산 판정

[기존 판독기](https://github.com/1xvn/Spiral-KEM/blob/912520aad978b53f5e16df47d2479518ecc9e543/protocol_rust/fuzzing/campaign.py#L35-L55)는 마지막 통계와 이전 coverage를 조합할 수 있었다. 원본 사본에서 `DONE` 삭제, `#2139 DONE`, `Done 2139 runs`, 최종 통계 중복을 각각 적용하면 모두 성공으로 읽었다. [수정한 판독기](../../../../../protocol_rust/fuzzing/campaign.py#L35-L71)는 초기화·DONE·요약·최종 횟수 통계를 순서대로 한 번씩 요구하고 마지막 세 수의 일치를 확인한다. 위 네 사본은 모두 거부했다. 최종 통계가 없는 사본은 수정 전후 모두 거부했다. [고정 시험](../../../../../protocol_rust/fuzzing/test_campaign.py#L17-L54)을 포함한 관련 회귀는 변경 전 67건, 변경 후 69건이 각각 종료 0이었다.

#56 원본을 다시 읽으면 record는 `run_budget.status=exceeded`, `excess=140`, frame·hello는 각 2,000회로 `within_request`다. 이는 [새 판독 결과](../../../../../protocol_rust/fuzzing/campaign.py#L313-L324)다. 과거 JSON은 변경하지 않았다. 기능·재생 성공 여부와 요청 준수 여부를 따로 보고한다. 강제 상한이 필요한 경우에는 모든 콜백 직전의 제한과 호출 원인별 계측이 추가로 필요하다.
