# 18번 인계 · 08번 입력 검증 근거 점검

## #60 병합 후 · 정상 입력으로 Rust record 계수 검증

**08번 전체는 미완료다.** 시험 전용 변이기를 쓴 한 실행에서는 시도·적용·상태 명령을 직접 구분했다. 기본 변이기의 전체 시도 횟수와 일반 캠페인의 실시간 상태 명령 총수는 확인 불가다. 착수 [main b3fa14cd119db784a26db163c95cd71b8f42a1ee](https://github.com/1xvn/Spiral-KEM/commit/b3fa14cd119db784a26db163c95cd71b8f42a1ee)와 로컬 시험 커밋 `30a331d955030de045dbebc0316a347dfd977fd5`을 분리했다.

| 원래 기준 | 판정 | 근거와 범위 |
|---|---|---|
| 경계 선정·최소 고정 입력 | 충족 | [#60](https://github.com/1xvn/Spiral-KEM/pull/60)의 공개키 1비트 차등과 #56 암호문 회귀를 유지했다. |
| 독립 기준 대조·공통 오류 검토 | 충족 | 이번에는 [Rust의 실제 Tx/Rx와 독립 모델](../../protocol_rust/fuzz/record_checks.rs#L64-L114)을 거쳤고 저장분 전체를 [Python 기준](../../protocol_rust/fuzzing/record_inputs.py)과 대조했다. 문법 공유 오류를 확인하려고 시드별 명령 수 3·3·4도 별도로 고정했다. |
| 실제 유한 실행·저장분 재생 | 충족 | 아래 단일 고정 대조와 기존 main CI를 별도 집계했다. 기본 엔진 탐색의 근거는 기존 CI에 한정한다. |
| 과거 Python CI 최종 corpus 재생 | 확인 불가 | 이전 로컬 재생 231건은 유지한다. 이번에는 Python 퍼징을 실행하지 않았다. |
| 명령·변이·시간 분리 | 미충족 | 고정 대조 한 건은 충족한다. 기본 엔진 전체와 다른 언어 경로의 미관측 수치는 그대로 남는다. |
| 오류·0회·계측 누락 거부, 오류 최소화 | 충족 | [고정 대조 회귀](../../protocol_rust/fuzzing/test_record_control.py), [기존 판독](../../protocol_rust/fuzzing/test_campaign.py), [계측 감사](../../protocol_rust/fuzzing/test_coverage_evidence.py) 범위다. 정상 대조 중 축소할 불일치가 없었다. |
| 범위별 원본과 검토 자료 | 충족 | [실행 결과](evidence/input08/record_control/result.json), [계측 감사 결과](evidence/input08/record_control/coverage.json), [보존 파일 SHA-256](evidence/input08/record_control/SHA256SUMS). |

**다음 최소 작업 한 가지** · 기본 Rust record 변이기를 유지한 유한 대조에서 디스패처 시도와 적용, 콜백별 완료 명령을 함께 계수하고 `-print_corpus_stats=1`의 입력별 `runs` 합계와 적용 수를 대조한다. 과거 로그의 총수는 소급해 채우지 않는다.

### 기본 경로의 계수 단위

[main 작업](https://github.com/1xvn/Spiral-KEM/actions/runs/49071746458/job/150946701163)의 [원본](https://github.com/1xvn/Spiral-KEM/actions/runs/49071746458/artifacts/16658337212)과 [공개 영수증](https://github.com/1xvn/Spiral-KEM/actions/runs/49071746458/artifacts/16658272361)을 착수 SHA의 별도 체크아웃에서 대조했다. 엔진은 초기화 578회를 포함해 2,000/2,000회, 1.418초/10초, 종료 0이다. 저장 635건을 20개 배치로 모두 재생했고 2,604명령 중 레코드 문법의 `mutate`는 251개다. [영수증 사본](evidence/input08/record_control/main_receipt.json)의 결과·로그 해시, 예산 이내, 재생 통과, 게시 후 ZIP 검증을 확인했다. 이 숫자는 아래 로컬 실행에 더하지 않는다.

- 콜백은 엔진의 대상 진입 한 번이다. `INITED`는 초기 누계이며 최종 `DONE`·`Done … runs`·`stat::number_of_executed_units`에 들어 있다. 재생은 종료 후 별도 프로그램이 처리한 파일별 결과 행이다.
- [libfuzzer-sys 0.4.10 디스패처](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerMutate.cpp#L541-L560)에서 변이 함수 한 번 호출을 **시도**로 센다. 여러 번 시도할 수 있다. **적용**은 [엔진이 변이 결과를 다음 실행으로 넘기며 계수를 올리는 단위](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L745-L769)다. [기본 최종 통계](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L358-L374)는 두 총수를 제공하지 않는다. [선택 출력](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerCorpus.h#L326-L334)의 입력별 `runs`는 적용 수이고 재시도를 포함하지 않는다. 기존 실행기는 이 옵션을 사용하지 않았다.
- 상태 명령은 동작과 상태 비교를 마치고 `record_checks::record`가 기록한 `steps` 원소 하나다. 기존 [실시간 대상](../../protocol_rust/fuzz/record_target.rs)은 일반 빌드에서 이 목록을 집계하지 않는다. 저장분만으로 전체 명령 수를 계산할 수 없다.

### 정상 자료 단일 대조

[시험 전용 기능](../../protocol_rust/fuzz/record_count.rs)은 [기존 시드](../../protocol_rust/fuzzing/record_inputs.py#L211-L236) 세 개와 초기 빈 입력만 허용한다. A·B는 역할이 다른 DATA → deliver → CLOSE, C는 DATA → deliver → CLOSE → deliver다. [Custom 등록 규칙](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerMutate.cpp#L53-L61)에 따라 이 빌드에서는 변이 함수 하나만 사용한다. 별도 crossover, 기본 변이기 위임, 마스크 입력이 없다. 홀수 호출은 길이 0을 반환해 재시도시키고 짝수 호출은 A를 B로, 나머지를 A로 바꾼다. 적용 이벤트마다 바뀐 입력의 다음 콜백을 확인했다. 이 제어는 일반 CI에 활성화되지 않는다.

| 대상 | 사전 기대 | 실제 |
|---|---:|---:|
| 엔진 콜백 / 그중 초기화 | 12 / 4 | 12 / 4 |
| 변이 함수 시도 / 길이 0 재시도 / 적용 | 16 / 8 / 8 | 16 / 8 / 8 |
| 초기화 명령 / 검색 명령 / 실시간 합계 | 10 / 24 / 34 | 10 / 24 / 34 |
| 실시간 레코드 `mutate` 명령 | 0 | 0 |
| 최종 corpus 파일 / 별도 재생 행 / 재생 명령 | 3 / 3 / 10 | 3 / 3 / 10 |

[원본 엔진 로그](evidence/input08/record_control/engine.log.gz)와 [사건별 발췌](evidence/input08/record_control/events.txt), [재생 원본](evidence/input08/record_control/replay.log)을 대조했다. `12−4`는 검색 콜백 수이며 변이 시도는 개별 사건으로 셌다. 신규 corpus 채택 0건, cov 374 → 374다. 고정 자료로 계수를 검증했으며 새 탐색 성과를 주장하지 않는다.

Linux x86-64, Python 3.12.14, nightly-2026-11-07, ASan과 누수 검사, 잠긴 libfuzzer-sys 0.4.10을 사용했다. 빌드 105.654초/420초, 엔진 0.065초/10초, 재생 0.032초/10초로 모두 종료 0이었다. 동작 시간은 단조 시계 기준이다. 사전 컴파일에는 엔진 실행이 없었다. [전체 생성 파일 해시](evidence/input08/record_control/SHA256.json)는 로컬 출력 기준이며 대용량 IR·어셈블리·컴파일 추적 원본은 저장소에 복제하지 않았다. 시험 실행 원본과 영수증 사본은 구분한다.

[네 고정 로그 결과](evidence/input08/record_control/fixed.jsonl)에서 2,000회는 실행기·검증기 모두 종료 0이었다. 2,140회는 엔진 종료 0과 재생 통과에도 두 종료 코드가 1이고 [영수증](evidence/input08/record_control/over_receipt.json)은 `failure / budget_exceeded`다. 누락과 모순은 각각 종료 1이다. 로컬 고정 자료에 GitHub 업로드를 가정하지 않는다. 실패 시 실제 게시 기록은 아래 #59 작업에 있다.

저장소 루트에서 실행한다. [검사기](../../protocol_rust/fuzzing/record_control.py)는 새 출력 디렉터리를 요구한다. 로컬 실행은 첫 오프라인 준비에서 캐시에 없던 crate를 `cargo fetch --locked`로 받은 뒤 진행했다.

```bash
set -eu
d=code/opt2/evidence/input08/record_control
(cd "$d" && sha256sum -c SHA256SUMS)
tmp=$(mktemp -d)
python3 -B -S protocol_rust/fuzzing/install_toolchain.py --prefix "$tmp/nightly"
python3 -B -S -m protocol_rust.fuzzing.record_control "$tmp/nightly" "$tmp/run"
mkdir "$tmp/fixed"
python3 -B -S ci/test_record_verdict.py --compare "$tmp/fixed" > "$tmp/fixed.jsonl"
python3 -B -S -m unittest discover -s protocol_rust/fuzzing -p 'test_*.py' -v
python3 -B -m unittest discover -s ci -p 'test_*.py' -v
```

Rust 검사기 71건과 CI 회귀 27건, 고정 로그 대조 모두 종료 0이다. [기존 CI](../../.github/workflows/rust-record-fuzz.yml)는 별도 캠페인을 실행한다.

## #59 병합 후 main · 이전 판정

**08번은 미완료다.** [main 066c13861f2433a1781294da4dfa2cba7300a100](https://github.com/1xvn/Spiral-KEM/commit/066c13861f2433a1781294da4dfa2cba7300a100)의 실행·재생·차등 검사는 확인했지만 실시간 엔진 전체의 변이 연산 수와 상태 명령 총수를 검증할 기록이 없다. 이 판정은 이번 요청에 다시 제시된 08번 기준을 따른다. 저장소 안의 별도 번호별 원문은 미확인이다.

| 완료 기준 | 판정 | 확인한 범위와 남은 한계 |
|---|---|---|
| 입력 경계 한 건의 선정 근거와 최소 고정 입력 | 충족 | [#56](https://github.com/1xvn/Spiral-KEM/pull/56)은 암호문 `u[1][255]`를 검증했다. 공개키의 [기존 C 시드](../../native_research/fuzz_pk.py#L110-L117)는 첫 다항식의 첫 계수를 바꾼다. 두 번째 다항식 첫 계수만 3329로 바꾼 직접 대조를 [기존 공개키 시험](../../native_research/test_native.py#L287-L342)에 추가했다. |
| 독립 기대값과 생산 파서 차등, 공통 오류 검토 | 충족 | 아래 1비트 대조와 [경계별 요구사항 표](#요구사항별-판정) 범위다. Rust의 프레임·레코드 검사를 SKW1 독립 파서 검증으로 확대하지 않는다. |
| 실제 유한 coverage 실행 및 차등 검사 | 충족 | 아래 main CI의 9개 대상별 2,000회, 엔진 시간 설정 10초, 종료 0. 저장분과 별도다. 새 고정 입력에 대한 검증은 로컬 Python·C 회귀다. 퍼저가 해당 입력을 생성했다는 증거는 없다. |
| 저장 corpus와 실제 재생 수 분리 | 충족 | C·Rust는 CI에서 852건, Python은 이번 로컬에서 231건을 재생했다. 각각 파일과 대조했다. |
| 당시 Python CI의 최종 corpus 재생 건수 | 확인 불가 | [실행기](../../fuzzing/campaign.py#L125-L138)의 `replay`는 명령 예시다. [CI](../../.github/workflows/coverage-fuzz.yml#L36-L48)의 `no_saved_regressions` 0건은 캠페인 전 회귀 폴더에 한정된다. |
| 시간·명령·변이 수의 독립 기록 | 미충족 | 실행기별 경과와 저장분의 명령은 아래에 있다. 실시간 엔진의 총 변이 연산과 전체 상태 명령은 **확인 불가**다. 초기화 이후 콜백, 신규 corpus 수, 저장분 `mutate` 수로 대체하지 않는다. |
| 실패 판정, 계측 증거, 오류 최소화 | 충족 | [#58](https://github.com/1xvn/Spiral-KEM/pull/58) 통계 대조와 [#59](https://github.com/1xvn/Spiral-KEM/pull/59) 최종 판정, [고정 로그](evidence/input08/record_budget/cap/fixed.jsonl), [진단·0건·패닉 거부](../../protocol_rust/fuzzing/test_campaign.py), [계측 누락 거부](../../protocol_rust/fuzzing/test_coverage_evidence.py)를 확인했다. 이번 입력 대조에서 예상 밖 불일치 0건으로 축소할 오류는 없었다. 과거 예산 초과 기록은 아래에 보존한다. |
| 범위별 근거와 검토 자료 | 충족 | [#57](https://github.com/1xvn/Spiral-KEM/pull/57)의 고정 ZIP 6개를 당시 판독기로 재집계해 [저장 결과](evidence/input08/summary.json)와 바이트 일치를 확인했다. 이번 main의 [별도 판독 결과](evidence/input08/main59/result.json)와 섞지 않는다. |

**당시 다음 작업** · Rust record 단일 대상의 유한 실행 한 건에서 엔진 변이 연산과 실제 처리한 상태 명령을 각각 직접 계수하고, 초기화·재생을 분리한 원본과 고정 입력의 알려진 횟수를 대조한다. 이 한 건으로 다른 엔진이나 과거 CI의 미관측 값을 소급해 채울 수 없다.

### main 실행과 이번 재생

아래 원본은 모두 같은 main push의 작업이다. 실행 수는 초기화를 포함한다. 시간은 각 `result.json`의 실행기 전체 경과 초다. 명령 수는 Python의 엔진 argv 수, 나머지는 빌드 등을 포함한 `commands[]` 길이다. 통일된 셸 명령 총수로 더하지 않는다.

| 작업 / 다운로드 파일 | 엔진 실행 (초기화) | 최종 파일 / CI 재생 / 배치 | 명령 수 / 경과 초 |
|---|---:|---:|---:|
| [Python](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648188/job/150923999658) [py.zip](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648188/artifacts/16655601011) | frame·hello·kem_pk·kem_ct·records 각 2,000 (43·12·10·10·29) | 58·31·27·25·90 / 확인 불가 / 확인 불가 | 5 / 1.785 |
| [C 암호문](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648178/job/150923999484) [c.zip](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648178/artifacts/16655243334) | 2,000 (53) | 52 / 52 / 2 | 10 / 16.557 |
| [Rust 파서](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648210/job/150923999596) [parse.zip](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648210/artifacts/16655272208) | frame·hello 각 2,000 (42·54) | 87·72 / 87·72 / 3·3 | 15 / 77.653 |
| [Rust 레코드](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648161/job/150923999473) [rec.zip](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648161/artifacts/16654753603) | 2,000 (578) | 641 / 641 / 21 | 28 / 96.500 |
| [채널·TLS](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648193/job/150923999487) [life.zip](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648193/artifacts/16655158952) | 별도 수명 주기 시험 | 루프 하위 27건, Rust TLS 6건, 독립 상대 6건 | 13 / 72.174 |

- [기능 작업](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648248/job/150923999568)과 [func.zip](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648248/artifacts/16654394620)은 32단계 성공과 `native-kem` 출력 해시를 확인한다. 잘못된 키·암호문, 헤더·버전, 절단·후행·과대·정규성은 구조 검사다. 순서·중복·CLOSE 이후 입력은 [상태 모델](../../protocol_rust/FUZZ_RECORDS.md)과 [요구사항 표](#요구사항별-판정)의 수신·종료 조건으로 판정한다. 정상 파싱으로 인증 성공을 주장하지 않는다.
- [receipt.zip](https://github.com/1xvn/Spiral-KEM/actions/runs/49064648161/artifacts/16654768715)의 `success / passed`, 예산 이내, 엔진 종료 0, 재생 통과, 결과·로그 해시와 업로드 검증 로그가 일치했다. 엔진은 1.367초 / 10초였다. Rust 저장분 2,925명령 중 `mutate`는 147개다. Python 저장분은 [재생 기록](evidence/input08/main59/replayed.txt)의 대상·입력 SHA-256·실행 명령 수로 확인했다. 231건 중 records 90건에서 607명령을 처리했다. 재생 루프는 0.022초였다. 두 명령 문법은 다르다.
- [계측 판독](evidence/input08/main59/review.py)은 Python 런타임 함수 목록, C 런타임 컴파일 옵션과 카운터, Rust 컴파일 추적·계측 판정과 원본 통계를 대조한다. CI에서 보고한 범위에 한정한다. 모든 라이브러리의 sanitizer 적용이나 모든 입력 조합을 보장하지 않는다.

### 새 고정 대조와 재현

[SKW1 명세](COMPACT_WIRE_SPEC.md#L25-L38)에서 프로필 6 공개키의 `t[1][0]`은 8 + 32 + 384 = 424바이트 오프셋의 하위 12비트다. [기존 Python 오라클](../../protocol_v01/validation/fuzz_campaign.py#L45-L51)과 fixture 생성기가 모두 큰 정수의 12비트 순서를 잘못 가정할 수 있어 고정 해시와 세 바이트 묶음 판독을 함께 썼다. `00 dd cf → 01 dd cf`는 3328 → 3329, 다음 계수 3325 유지다. 808바이트의 헤더·seed와 다른 511개 위치는 같다. [Python](spiral_kem_toy_v031_opt2.py#L297)·[C](../../native_research/spiral_native.c#L123)에서 정상 512개가 모두 일치했고 변경 입력은 각각 `InputValidationError`와 `SP_INPUT`이었다. 구현 간 일치만으로 명세 자체의 오류를 배제할 수 없다.

main에서 변경 전 12건, 시험 커밋 `a9b4d60097beb45e75eabed64d0d96347581d293`에서 [변경 후 12건](evidence/input08/main59/native-kem.stderr)이 각각 종료 0이었다. [원본 JSON 행](evidence/input08/main59/native-kem.jsonl)에 두 입력의 해시와 #56 결과를 남겼다. Linux x86-64, Python 3.12.14, cryptography 50.0.2, GCC 14.2.0에서 실행했다. 위 ZIP을 표의 파일명으로 한 폴더에 두고 저장소 루트에서 실행한다. Actions 보존 기간이 지나면 원본이 별도로 필요하다.

```bash
set -eu
d=code/opt2/evidence/input08/main59
read -r -p 'ZIP 7개를 저장한 폴더의 절대 경로: ' archives
tmp=$(mktemp -d)
timeout 60 make -C native_research check PYTHON="$(command -v python3)"
timeout 60 python3 -B "$d/review.py" "$archives" "$tmp/replayed.txt" > "$tmp/result.json"
cmp "$tmp/replayed.txt" "$d/replayed.txt"
```

[SHA-256 목록](evidence/input08/main59/SHA256SUMS)을 고정한 재판독과 재생은 종료 0이다. `result.json`의 로컬 경과 시간은 매번 달라진다. 별도로 CI 판독 27건, Rust 판독 69건, Python 24건, C 오라클·판독 18건, 과거 재집계 회귀 6건을 실행해 모두 종료 0이었다.

## 이전 판정과 실행 이력

**08번 전체는 미완료다.** 직전 예산 검토의 착수 HEAD는 [#57 병합 후 main df038ef0a304b971318825b9b7cc1c942c3fb56e](https://github.com/1xvn/Spiral-KEM/commit/df038ef0a304b971318825b9b7cc1c942c3fb56e)이고 계측 원본은 #56 병합 후 main `912520a`다. [#54 병합 후 main](https://github.com/1xvn/Spiral-KEM/commit/04ef492c3d065a22f16f86dca5f2e0c4b7703dee) `04ef492c3d065a22f16f86dca5f2e0c4b7703dee`의 과거 push 실행은 **M**으로 표기한다. 두 시점의 수치와 #56 로컬 고정 회귀를 서로 합산하지 않았다.

저장소에서 [기존 인계](CORRECTNESS.ko.md), [과거 릴리스 판정](../../docs/RELEASE_NOTES.ko.md#L20), [시험 대응표](../../protocol_rust/REGRESSION_MAP.md), [v0.1 필수 음성 시험](../../protocol_v01/SPEC_v0.1.md#L379-L396)을 확인했다. **번호가 붙은 08번 요구사항·완료 기준의 독립 원본은 저장소에서 찾지 못했다.** 각 행의 동작 근거는 아래 명세다. 단독 비정규 계수 한 위치는 아래의 고정 회귀로 확인했다. M의 실시간 변이·명령 총수는 여전히 확인 불가다. 이번 판독에서 예상 밖의 실패를 발견하지 않아 새 최소 실패 입력을 제시하지 않는다. 대화에 남은 08번의 유한 예산, 독립 대조, 실행·계측 근거, 실패 시 최소 회귀와 범위별 판정을 기준으로 보수적으로 인계한다. 대응표의 부분 대응 5건은 과거 분류다. API 차이도 있어 이를 현재 실패 건수로 세지 않았다.

## #59 후속 · Rust record 단일 실행기의 상한

착수 브랜치는 `fix/record-budget-verdict`, HEAD는 [d9eb82d](https://github.com/1xvn/Spiral-KEM/commit/d9eb82d48619fefdbc0495bab0fca732db4f34e5)다. 같은 PR head에 대해 GitHub는 PR 병합 시험 커밋과 push 커밋을 따로 실행했다. ZIP 해시를 Actions의 digest와 맞추고 내부 `SHA256.json` 전 항목, 영수증의 `result.json`·`record/engine.log` 해시, 저장 파일과 재생 행의 이름을 대조했다.

| 기존 실행 / checkout | 요청 / 초기화 포함 실제 | 엔진 초 / 종료 | 재생 | 영수증 |
|---|---:|---:|---:|---|
| [PR](https://github.com/1xvn/Spiral-KEM/actions/runs/49052380034/job/150884232301) [92f975c 원본](https://github.com/1xvn/Spiral-KEM/actions/runs/49052380034/artifacts/16650235790) | 2,000 / 2,154 | 1 / 0 | 630/630 | [failure](https://github.com/1xvn/Spiral-KEM/actions/runs/49052380034/artifacts/16649931823) |
| [push](https://github.com/1xvn/Spiral-KEM/actions/runs/49052334246/job/150884087581) [d9eb82d 원본](https://github.com/1xvn/Spiral-KEM/actions/runs/49052334246/artifacts/16650420697) | 2,000 / 2,414 | 1 / 0 | 633/633 | [failure](https://github.com/1xvn/Spiral-KEM/actions/runs/49052334246/artifacts/16650265777) |

두 로그의 `INITED`는 578회(빈 입력 1 + 비어 있지 않은 시드 577)이고 최종 카운터 세 개가 일치했다. 당시 엔진 시간은 정수 초 표기이고 외부 제한은 70초였다. [기존 분석](evidence/input08/record_budget/README.ko.md)처럼 초과량은 재읽기 총수가 아니다. [재읽기 진입 조건](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L415-L443)에 따라 [실행기](../../protocol_rust/fuzzing/campaign.py)는 단독으로 쓰는 record corpus에만 `-reload=0`을 적용한다. 입력 저장과 종료 후 전체 재생은 유지한다.

[초기화](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L810-L843)는 횟수 검사보다 앞선다. [누수 재검사](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L681-L696)를 시드당 최대 한 번 더 잡아 현재 1 + 2×577 + 검색 1 = 1,156회 미만 요청은 시작 전에 거부한다. 이는 보수적인 예약량이다. 실제 초기화는 `INITED`로 읽는다. CI의 2,000회와 10초 요청은 유지한다. 엔진 하위 프로세스에도 10초 제한을 적용하고 단조 시계로 시작부터 대기 종료까지 잰 `engine_elapsed_seconds`가 한도를 넘으면 실패한다. 프로세스 생성·종료 지연까지 물리적으로 막는 보장은 없다. 빌드와 별도 재생은 이 시간에 포함하지 않는다.

[기존 정상 입력 세 개를 쓰는 계수 대조](evidence/input08/record_budget/probe.py)에서 빈 입력과 A로 초기화하고 A를 그대로 한 번 더 처리할 때 B·C를 디렉터리에 추가했다. [Linux x86-64, g++ 14.2.0, libfuzzer-sys 0.4.10 기록](evidence/input08/record_budget/cap/probe.json)에서 3회 요청, 4초 제한, 콜백 안전 상한 5회로 [1초 재읽기](evidence/input08/record_budget/cap/reload-1.log)는 2 → 5회, 1.167초, [재읽기 끄기](evidence/input08/record_budget/cap/reload-0.log)는 2 → 3회, 1.219초였다. 둘 다 종료 0이다. 이 대조는 C++ 카운터 전용이며 sanitizer 훅 경고가 있어 Rust 계측이나 기능 통과로 집계하지 않는다.

```bash
set -eu
tmp=$(mktemp -d)
curl -fsSL https://static.crates.io/crates/libfuzzer-sys/libfuzzer-sys-0.4.10.crate -o "$tmp/f.crate"
python3 -B -S code/opt2/evidence/input08/record_budget/probe.py "$tmp/f.crate" "$tmp/local" --check-cap
mkdir "$tmp/fixed"
python3 -B -S ci/test_record_verdict.py --compare "$tmp/fixed" > "$tmp/fixed.jsonl"
python3 -B -m unittest discover -s ci -p 'test_*.py' -v
python3 -B -S -m unittest discover -s protocol_rust/fuzzing -p 'test_*.py' -v
```

로컬에서는 SHA-256이 일치한 기존 crate를 사용했다. 대조·[고정 로그 4건](evidence/input08/record_budget/cap/fixed.jsonl)·CI 27건·Rust 판독 69건 모두 종료 0이다. 시험 커밋 `44ac4a0`에서 2,140회 사례의 실행기와 검사기는 각각 종료 1, [실패 영수증](evidence/input08/record_budget/cap/over-receipt.json)은 `budget_exceeded`였다. 고정 자료는 로컬 ZIP 바이트까지 확인했고 실제 실패 게시 근거는 위 두 Actions 실행이다. **08번은 미완료다.** Python 최종 corpus 재생 건수와 전체 실시간 변이 수는 확인 불가다.

## #58 이후 Rust record 최종 판정 (후속 실행 제어 전)

착수 HEAD는 [#58 병합 d09d663cedd0d484187f21b31ef0c02551d8d847](https://github.com/1xvn/Spiral-KEM/commit/d09d663cedd0d484187f21b31ef0c02551d8d847)이다. 이 커밋의 [main 작업](https://github.com/1xvn/Spiral-KEM/actions/runs/49051733115/job/150882157970)은 요청 2,000회에 2,330회(초기화 578회 포함)를 실행했다. 엔진 종료 0, 저장 입력 재생 638/638, `run_budget.status=exceeded`인데도 전체 `status=passed`, 작업 `success`였다. [기존 원본 ZIP](https://github.com/1xvn/Spiral-KEM/actions/runs/49051733115/artifacts/16649098468)의 SHA-256은 `d7ded60b275360200be54951cdc8a4b690d45bea9592cdeb524989f3ab34c540`이다. 내부 `rust-records.tar.gz`의 `rust-records/SHA256.json`과 파일을 대조했다. 과거 판정과 파일은 변경하지 않았다.

- **기존 경로** · [기존 실행기](https://github.com/1xvn/Spiral-KEM/blob/d09d663cedd0d484187f21b31ef0c02551d8d847/protocol_rust/fuzzing/campaign.py#L313-L390)는 `record/engine.log`에서 읽은 수치와 `targets[0].engine_exit`, `run_budget`, `differential.status`를 `result.json`에 기록했다. 재생 성공 뒤 예산을 검사하지 않고 최종 성공을 반환했다. [기존 워크플로](https://github.com/1xvn/Spiral-KEM/blob/d09d663cedd0d484187f21b31ef0c02551d8d847/.github/workflows/rust-record-fuzz.yml#L37-L51)는 원본만 게시했다. 기능·메모리 작업의 영수증은 이 작업을 포함하지 않아 기존 네 경우 모두 레코드 영수증이 없었다.
- **수정 경로** · [레코드 실행기](../../protocol_rust/fuzzing/campaign.py)는 재생을 마친 뒤 초과 시 재생 판정을 보존하고 대상과 전체를 `failed`, 종료 코드를 1로 둔다. 통계 누락·모순은 기존처럼 예산 미판정 상태에서 실패한다. 파서 suite의 정책과 엔진 설정은 그대로다. [레코드 영수증 검사](../../ci/record_receipt.py)는 같은 요청값, 원본 로그와 결과 해시, 커밋, 계측, 재생 집계와 작업 상태를 다시 확인한다. [워크플로](../../.github/workflows/rust-record-fuzz.yml#L39-L68)는 실패해도 원본과 별도 `rust-record-receipt-<run_id>-<attempt>/receipt.json`을 게시하고 업로드 바이트를 확인한다. 영수증의 `outcome`은 작성 시점까지의 판정이다. 이후 업로드·검증 실패는 GitHub 작업의 최종 결론에서 확인한다.

### 같은 고정 로그의 전후 대조

[시험 코드](../../ci/test_record_verdict.py)에서 컴파일러·계측·엔진·재생 하위 프로세스 응답을 고정하고 실제 실행기와 영수증 CLI를 호출했다. 네 엔진 종료 코드는 모두 0으로 설정했다. 저장 입력 대조는 수용·거부 한 건씩을 모의했다. 아래 수치는 실제 퍼징 집계에 더하지 않는다.

| 고정 로그 | 예산 / 재생 판독 | 실행기 종료 전 → 후 | 수정 후 영수증 검사 종료 | 영수증 outcome / classification |
|---|---|---|---:|---|
| [범위 내 2,000회](evidence/input08/record_verdict/within.log) | within_request / passed | 0 → 0 | 0 | success / passed |
| [초과 2,140회](evidence/input08/record_verdict/over.log) | exceeded (+140) / passed | **0 → 1** | 1 | failure / budget_exceeded |
| [최종 통계 누락](evidence/input08/record_verdict/missing.log) | 미판정 / incomplete | 1 → 1 | 1 | failure / incomplete_or_tool_error |
| [2,000과 1,999 모순](evidence/input08/record_verdict/conflict.log) | 미판정 / incomplete | 1 → 1 | 1 | failure / incomplete_or_tool_error |

[변경 전 출력](evidence/input08/record_verdict/before.jsonl), [변경 후 출력](evidence/input08/record_verdict/after.jsonl), [고정 로그의 영수증 사본](evidence/input08/record_verdict/receipts.json)을 보존했다. 비교 기준은 위 착수 SHA와 시험 커밋 `ef0b3b1762cf4276e1678fba7442239c32df959b`다. 아래 명령은 Linux 저장소 루트에서 실행한다. 두 비교 명령은 사례별 자식 종료 코드를 JSONL로 기록하며 자체 종료 코드는 각각 0이었다. CI 회귀 26건과 Rust 검사기 회귀 69건도 각각 종료 0이었다.

```bash
set -eu
tmp=$(mktemp -d)
script="$PWD/ci/test_record_verdict.py"
for rev in d09d663cedd0d484187f21b31ef0c02551d8d847 ef0b3b1762cf4276e1678fba7442239c32df959b; do
  git worktree add --detach "$tmp/src" "$rev"
  mkdir "$tmp/$rev"
  (cd "$tmp/src" && python3 -B -S "$script" --compare "$tmp/$rev") > "$tmp/$rev.jsonl"
  git worktree remove "$tmp/src"
done
python3 -B -m unittest discover -s ci -p 'test_*.py' -v
python3 -B -S -m unittest discover -s protocol_rust/fuzzing -p 'test_*.py' -v
```

원본은 `$tmp/<SHA>/<사례>/campaign.log`, `rust-records/{result.json,record/engine.log,SHA256.json}`, 수정 후 `public/receipt.json`이다. 경로와 시간이 달라지면 결과 JSON의 해시도 바뀐다. 당시에는 초과를 실패로 판정하고 실행 제어는 변경하지 않았다. **08번은 미완료다.** Python 최종 corpus의 실제 재생 건수와 전체 실시간 변이 수는 새 근거가 없어 확인 불가로 유지한다.

## #56 병합 후 실행 계측

확인한 main HEAD와 아래 6개 push 작업의 checkout은 모두 [912520aad978b53f5e16df47d2479518ecc9e543](https://github.com/1xvn/Spiral-KEM/commit/912520aad978b53f5e16df47d2479518ecc9e543)이다. 2026-12-12 UTC에 실행된 여섯 작업의 결론은 모두 `success`다. 이번에는 원본만 다시 읽었다. [#56](https://github.com/1xvn/Spiral-KEM/pull/56)의 `u[1][255]` 경계는 **완료**다. [개별 실행 원본](evidence/skw1-u1/native-kem.stderr)은 로컬 시험 커밋 `a388836`에서 나왔다. 병합 후 [기능 작업](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855690/job/150656341755)은 13:50:52 UTC에 `native-kem PASS`를 기록했다. [12건 요구](../../ci/validate.py#L147)와 [시험명 대조](../../ci/evidence.py#L81-L99)를 거친 묶음 통과다. 공개 영수증에는 하위 시험별 원문 대신 출력 해시가 있다.

### 실행과 재생

| 대상 | 요청 `-runs` | 실행 / 초기화 | 최종 저장 파일 | 재생 행 / 배치 | 재생 결과 | 엔진 초 | engine.log 줄¹ |
|---|---:|---:|---:|---:|---|---:|---|
| Python frame | 2,000 | 2,000 / 43 | 64 | 확인 불가 | 확인 불가 | 0 | 9·47·56 |
| Python hello | 2,000 | 2,000 / 12 | 27 | 확인 불가 | 확인 불가 | 0 | 9·39·44 |
| Python kem_pk | 2,000 | 2,000 / 10 | 27 | 확인 불가 | 확인 불가 | 0 | 9·27·29 |
| Python kem_ct | 2,000 | 2,000 / 10 | 25 | 확인 불가 | 확인 불가 | 0 | 9·25·30 |
| Python records | 2,000 | 2,000 / 29 | 80 | 확인 불가 | 확인 불가 | 0 | 9·79·94 |
| C 암호문 | 2,000 | 2,000 / 53 | 52 | 52 / 2 | 정규 25, 비정규 27 | 4 | 7·9·11 |
| Rust frame | 2,000 | 2,000 / 42 | 76 | 76 / 3 | 수용 13, 거부 63 | 0 | 7·55·64 |
| Rust hello | 2,000 | 2,000 / 54 | 68 | 68 / 3 | 수용 8, 거부 60 | 0 | 7·24·29 |
| Rust record | 2,000 | **2,140 / 578** | 629 | 629 / 20 | 명령 오류 없음 95, 오류 포함 534 | 1 | 7·65·72 |

¹ 각 대상의 `engine.log`에서 `INITED`, `DONE`, `stat::number_of_executed_units` 순서의 줄 번호다. 마지막 두 수를 `Done … runs` 및 `result.json`의 `feedback.executed`와 대조했다. 9개 엔진의 종료 코드는 모두 0이다. `-runs`는 요청 상한이며 `-max_total_time=10`은 대상별 초 예산이다. Rust record의 최종 기록은 요청보다 140회 많다. [엔진 코드와 정상 시드 대조](evidence/input08/record_budget/README.ko.md)에서 예산 검사 전 corpus 재읽기 경로를 확인했다. 과거 재읽기 총수는 확인 불가다. 실행 수에는 초기화가 들어가며 고유 입력 수나 변이 횟수를 뜻하지 않는다. 엔진 초는 `Done` 줄의 정수 표기다. 0초 표기도 실제 소요 시간이 0임을 보장하지 않는다.

- **저장과 재생** · `final_corpus_files`를 실제 `corpus/` 파일 수와 맞췄다. [Python 작업](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855678/job/150656341738)의 `no_saved_regressions` 0건은 별도 회귀 폴더에 대한 결과다. 최종 223개 파일에 관한 `replay` 필드는 명령 예시다. C·Rust는 `corpus-manifest.json`의 파일·크기·SHA-256과 `replay/batch-NNNN.log`의 JSON 행 및 `differential.checked_files`를 대조했다. C는 입력 해시, Rust는 파일명으로 연결해 각 대상에서 한 파일당 한 행을 확인했다. 총 **825건**이다. 거부·오류 포함은 기대 판정과 일치한 사례로, 인증 성공 건수가 아니다.
- **상태 명령과 변이** · Rust record 저장분의 `result.steps`를 [입력 문법](../../protocol_rust/fuzz/RECORD_GRAMMAR.md)으로 복원한 명령 순서와 비교했다. 2,545개 중 data 899, close 250, deliver 486, mutate 252, craft 617, raw 41개다. 빈 프레임에 대한 mutate는 바이트를 그대로 둘 수도 있다. **9개 엔진 각각의 전체 변이 연산 수는 확인 불가**다. 일부 이벤트의 `MS:`, 실행 수와 초기화 수의 차이, 저장분의 mutate 중 어느 것도 전체 변이 계수가 아니다. Python·Rust의 실시간 상태 명령 총수도 확인 불가다.

**계측 경고** · Python 5개 대상 모두 `engine.log` 2–4행에 `__sanitizer_acquire_crash_state`, `__sanitizer_print_stack_trace`, `__sanitizer_set_death_callback` 함수를 찾지 못했다는 경고가 있다. [Atheris 범위](../../fuzzing/README.md#L1-L6)에서 `instrumentation.json`과 결과 JSON의 계측 함수 수는 표 순서대로 4·23·59·59·17개로 일치했다. Python 실행 기록으로 네이티브 sanitizer 동작을 보증하지 않는다.

### #57 이후 Rust record 예산 판정

| 판정 단위 | 결과와 한계 |
|---|---|
| 엄격한 2,000회 이내 | **초과**. [원본 발췌](evidence/input08/record_budget/engine-lines.txt)에서 2,140회는 초기화 578회를 포함한다. 초과량 140회와 초기화 후 1,562회를 구분한다. |
| 기능과 저장분 | 엔진 종료 0, 629개 재생과 2,545개 상태 명령 대조 완료. mutate 252개는 저장분에 한정한다. 전체 변이 연산 수는 확인 불가다. |
| [로컬 계수 대조](evidence/input08/record_budget/probe.json) | 동일한 정상 입력, 요청 3회에서 재읽기 간격 60초는 3회, 1초는 5회로 종료했다. 엔진 내부 재읽기는 종료 뒤 별도 재생과 구분한다. |
| [판독 규칙](../../protocol_rust/fuzzing/campaign.py#L35-L71) | 필수 횟수 통계 누락·중복·모순은 실패다. 통계가 일치해도 요청을 넘으면 `run_budget.status=exceeded`로 기록한다. [재현 명령·종료 코드와 원본 경로](evidence/input08/record_budget/README.ko.md)를 함께 보존했다. |

### 명령과 시간

| 작업 | 확인한 명령 단위 | 경과 초 |
|---|---|---:|
| Python | 대상별 `targets[].command` 및 엔진 로그 5쌍 | 1.987842 |
| C | 준비·기타 7 + 엔진 1 + 재생 2 = 10 | 9.667446 |
| Rust 파서 | 준비·기타 7 + 엔진 2 + 재생 6 = 15 | 62.720943 |
| Rust 레코드 | 준비·기타 6 + 엔진 1 + 재생 20 = 27 | 124.254691 |
| 수명 주기 | 기록된 명령 13개. 루프 8개 메서드·27개 하위 사례, 인증 TLS 6건·독립 상대 6건 | 82.243091 |
| 기능 | 영수증 검사 32단계. 하위 명령 총수 확인 불가 | 105 |

C·Rust와 수명 주기는 `commands[].name`별 argv와 대응 로그 파일을 셌다. 모든 자식 프로세스의 실제 호출 총수는 확인 불가다. Rust 파서·레코드의 `rustc-invocations.jsonl`은 각각 146·145행이며 `coverage.trace`상 계측 호출은 각 1회다. 이를 실행기 명령과 더하지 않았다. 시간은 빌드·재생 등 각 실행기가 포함한 범위의 `elapsed_seconds`를 소수 여섯 자리로 반올림했다. 기능은 Actions 단계 시각 13:50:38–13:52:23 UTC의 차이다. 각 작업 전체의 수치 종료 코드는 확인 불가다.

### 원본 및 재집계

| 작업 로그 | 원본 ZIP | 저장할 이름 | ZIP 내부 경로 |
|---|---|---|---|
| [Python](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855678/job/150656341738) | [16620480101](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855678/artifacts/16620480101) | `py.zip` | `result.json`, `<대상>/{engine.log,instrumentation.json,corpus/}` |
| [C](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855665/job/150656341668) | [16620520122](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855665/artifacts/16620520122) | `c.zip` | `native-ct.tar.gz` → `native-ct/` |
| [Rust 파서](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855692/job/150656341835) | [16620295628](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855692/artifacts/16620295628) | `parse.zip` | `rust-parsers.tar.gz` → `rust-parsers/{frame,hello}/` |
| [Rust 레코드](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855746/job/150656342129) | [16619947124](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855746/artifacts/16619947124) | `rec.zip` | `rust-records.tar.gz` → `rust-records/record/` |
| [수명 주기](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855671/job/150656341600) | [16619981172](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855671/artifacts/16619981172) | `life.zip` | `channel-lifecycle.tar.gz` → `channel-lifecycle/result.json`, `loops/`, `*-tls.log` |
| [기능](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855690/job/150656341755) | [16620316374](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855690/artifacts/16620316374) | `func.zip` | `receipt.json`의 `checks.native-kem`, 작업 로그의 `Run functional acceptance checks` |

C·Rust는 내부 tar의 최상위 디렉터리에 `result.json`이 있다. 표의 대상 디렉터리 아래에 `engine.log`, `corpus/`, manifest와 재생 로그가 있다. [ZIP SHA-256](evidence/input08/SHA256SUMS) 여섯 개를 GitHub 메타데이터와 대조했고 내부 tar 네 개의 `SHA256.json`도 확인했다. Python은 작업 로그의 checkout과 소스 16개 해시, C·Rust와 수명 주기는 커밋 및 소스 해시까지 확인했다. ZIP 열람은 로그인이 필요할 수 있고 조회 시 만료 예정일은 2026-12-26 UTC다. 만료 후 [집계 JSON](evidence/input08/summary.json)만으로 원본을 재검증할 수 없다.

표의 ZIP을 풀지 않고 한 폴더에 지정된 이름으로 저장한다. 아래 재집계는 소스 해시도 대조하므로 실행기 변경 전의 #57 병합 커밋에서 수행한다. Python 3.12.14로 [고정 로그 시험](evidence/input08/test_readback.py) 6건, [오프라인 재집계](evidence/input08/readback.py), 저장 결과 비교가 각각 종료 0이었다. 시험은 알려진 7회 실행·초기화 2회·종료 0과 필수 항목 누락, 0회·초기화만 실행, 비정상 종료·시간 초과, 모순된 건수, 누락·중복 재생을 다룬다. 이 판독기는 위 고정 ZIP만 대상으로 하며 보존 결과의 `null`은 확인 불가를 뜻한다.

```bash
set -eu
read -r -p 'ZIP 6개가 있는 폴더의 절대 경로: ' archives
old=$(mktemp -d)
git worktree add --detach "$old/source" df038ef0a304b971318825b9b7cc1c942c3fb56e
cd "$old/source"
d=code/opt2/evidence/input08
python3 -B -m unittest discover -s "$d" -p test_readback.py -v
tmp=$(mktemp)
python3 -B "$d/readback.py" "$archives" > "$tmp"
cmp "$tmp" "$d/summary.json"
cd - >/dev/null
git worktree remove "$old/source"
```

**당시 남은 완료 조건** · 08번의 원래 완료 기준과 검사 범위를 대조하고, 실시간 변이·상태 명령 총수와 Python 최종 corpus의 별도 재생 여부를 확인할 근거가 필요하다. 엄격한 실행 한도가 필요하면 초기화·재읽기 등 모든 콜백의 상한과 실제 호출 이유도 검증해야 한다. 로컬 대조는 카운터에 한정했고 전체 입력 경계는 재검증하지 않았다. #56 한 위치의 완료와 08번 전체 판정을 분리한다.

## 요구사항별 판정

M의 [기능 로그][func]에서 `python-protocol`, `native-kem`, `rust-unit`, `rust-tls` 단계 통과를 확인했다. [공개 영수증](../../ci/public_receipt.py#L36-L61)은 단계별 출력 해시를 남긴다. [필수 시험명](../../ci/test_inventory.json)과 [판독 규칙](../../ci/evidence.py#L81-L99)으로 연결한 항목은 **묶음 통과**로 표시한다. M의 시험별 원시 stdout·stderr와 하위 프로세스별 종료 코드는 영수증만으로 확인 불가다.

| 입력과 명세상 동작 | 실제 비교 대상과 관측 | 실행 커밋과 원본 · 판정 |
|---|---|---|
| [정상 SKW1 공개키](COMPACT_WIRE_SPEC.md) 808바이트, seed 뒤 두 다항식 | 독립 수열과 Python·C 실제 파서의 seed 32바이트 및 512개 위치 비교. `t[0][255] → t[1][0]`은 765 → 3328 | [6920acd01ac6d06519c7804e9488e85f5de739e8](evidence/skw1-p6/verification.json) [재실행 출력](evidence/skw1-p6/native-kem.stdout) · 순서 일치. 첫 상위 도구 종료 1은 [기존 인계](CORRECTNESS.ko.md)에 보존 |
| [정상 SKW1 암호문](COMPACT_WIRE_SPEC.md) 1,160바이트, u 두 개 뒤 v | 독립 수열과 양쪽 파서의 768개 위치 비교. `u[1][255] → v[0]`은 1789 → 3328. 같은 실행에서 공개키도 재확인 | [c27e5a9be5db75aed6ffe0d941661705203f82b1](evidence/skw1-c6/verification.json) [출력](evidence/skw1-c6/native-kem.stdout) · 순서 일치. M의 두 회귀는 [묶음 통과][func] |
| [프로필 6 암호문 계수 범위](../../protocol_v01/SPEC_v0.1.md#L86-L93) · `u[1][255]` | 3328은 Python·C 각각 768/768 일치. 3329는 Python `InputValidationError`, C `SP_INPUT`. 새 키의 C API 거부·출력 초기화·소거·재사용 거부도 확인 | [a388836764b0cbb2e8f0b7f723a362ecc988e669](evidence/skw1-u1/verification.json) [관측값](evidence/skw1-u1/native-kem.stdout) [시험별 결과](evidence/skw1-u1/native-kem.stderr) · #56 완료, [병합 후 기능 묶음 통과](https://github.com/1xvn/Spiral-KEM/actions/runs/48981855690/job/150656341755) |
| [SKW1 종류·프로필·예약 바이트와 계수 범위](../../protocol_v01/SPEC_v0.1.md#L78-L93) 위반 시 거부 | [Python](../../fuzzing/targets.py#L75-L95)은 독립 형식 판정 및 수용 시 바이트 왕복. [C 공개키](../../native_research/test_native.py#L198-L212)는 잘못된 prefix·계수에 오류와 출력 0 확인. [C 암호문](../../native_research/fuzz_ct.c#L74-L104)은 독립 정규성, 반환값, 출력, 키 소거·재사용 거부 검사 | M [Python][py] [C][c] [기능][func] · 검사 입력에서 통과. C 저장분은 정규 25건, 거부 27건. 모든 위치·종류 혼동 조합의 직접 대조는 확인 불가 |
| [프레임 헤더](../../protocol_v01/SPEC_v0.1.md#L95-L122) magic·버전 1·형식·방향·suite·flags 검사. [제안 목록](../../protocol_v01/SPEC_v0.1.md#L126-L145)은 0·중복·역순 거부, 필수 ID 없으면 종료 | [Rust와 독립 Python](../../protocol_rust/fuzzing/inputs.py#L55-L153)의 프레임 수용 및 필드, ClientHello 수용 및 이름·서비스 대조. [중복 제안](../../protocol_rust/fuzzing/inputs.py#L227-L233) 포함 | M [파서][parse] · frame 수용 13/거부 74, hello 8/64, 불일치 없음. 인증·협상 완료 판정은 별도 |
| [길이·절단·후행·과대](../../protocol_v01/SPEC_v0.1.md#L109-L122) 정확한 크기 강제, 잘못된 길이는 본문 읽기 전 거부 | [Python 절단·길이 폭탄](../../protocol_v01/tests/test_adversarial.py#L35-L130), [Rust 절단](../../protocol_rust/src/wire.rs#L207-L230) 및 [읽기 차단](../../protocol_rust/src/transport.rs#L777), [C 키·암호문](../../native_research/test_native.py#L178-L212)의 짧은 입력·추가 바이트·1 MiB 추가 등 | M [기능][func] · 묶음 통과. [C 재생][c]은 정확한 바이트 길이·정규성 대조. 메모리 할당 상한 전반은 미판정 |
| [변조·인증·상태 전이](../../protocol_v01/SPEC_v0.1.md#L388-L391) 잘못된 Finished·변경된 암호문으로 수립 금지, 조기 DATA 금지, 중복 ClientKey로 재역캡슐화 금지 | 정규 변조는 [C와 Python의 대체키 대조](../../native_research/test_native.py#L155-L177). [별도 TLS 시험](../../protocol_rust/adversarial.py#L120-L175)은 내부 출력 없이 종료·작업 수 확인 | M [기능][func] · 묶음 통과. 형식 수용이나 `SP_OK`로 인증 성공을 판정할 수 없음 |
| [DATA 태그·순서·중복](../../protocol_v01/SPEC_v0.1.md#L303-L326) 오류 시 평문 전달 금지, 재시도 금지 | [Rust Rx](../../protocol_rust/src/records.rs#L401-L426)와 [저장 명령 재생 모델](../../protocol_rust/FUZZ_RECORDS.md#L111-L128)의 결과·카운터·키 상태 비교. 아래 재생 행에서 태그 오류, 중복, 순서 위반 후 수신 닫힘과 키 해제 확인 | M [레코드][rec] · 오류 상태 일치. [실제 TLS 건너뛰기 시험](../../protocol_rust/adversarial.py#L169)은 [묶음 통과][func] |
| [CLOSE 이후](../../protocol_v01/SPEC_v0.1.md#L332-L342) 같은 방향의 후속 DATA·중복 CLOSE 금지. 로컬 CLOSE 뒤 상대 CLOSE 전의 정상 반대 방향 DATA는 허용 | [Python 양방향 상태](../../protocol_v01/tests/test_records.py#L65-L105)와 Rust 단방향 Rx를 구분. 아래 저장분의 유효 CLOSE 뒤 수신 명령 16개는 모두 `Closed`, 수신 닫힘·키 없음. [독립 TLS 상대][life]는 인증된 echo와 CLOSE 뒤 추가 1바이트를 보냄 | M [기능][func] [레코드][rec] [수명 주기][life] · 해당 사례 통과. TLS의 추가 1바이트를 완성된 DATA로 세지 않음 |

### M 원본에서 다시 센 수치

각 엔진의 `feedback.executed`에는 초기화가 포함된다. `checked_files`는 저장한 최종 corpus의 별도 대조 수다. 시간은 각 `result.json`의 전체 실행기 `elapsed_seconds`를 소수 여섯 자리로 반올림했다. 빌드·재생을 포함할 수 있다. 명령 열은 실행기의 `commands` 항목과 대응 로그 수다. Python은 각 target의 명령과 엔진 로그를 셌다. 셸 명령, 컴파일러 호출, 레코드 명령은 합산하지 않았다.

| M 원본 | 커버리지 유도 실행 / 초기화 | 저장 입력 재생 | 실행기 명령 | 경과 초 | 종료 근거 |
|---|---|---|---:|---:|---|
| [Python][py] frame, hello, kem_pk, kem_ct, records 순 | 각 2,000 / 43·12·10·10·29 | 별도 회귀 입력 0, `no_saved_regressions`. 최종 파일 64·27·27·25·80개의 재생 수는 확인 불가 | 5 | 1.987106 | 엔진별 `exit=0` |
| [C 암호문][c] | 2,000 / 53 | 52/52 | 10 | 7.897080 | `engine_exit=0` |
| [Rust 파서][parse] frame, hello | 각 2,000 / 42·54 | 87/87, 72/72 | 15 | 60.747698 | 두 엔진 모두 0 |
| [Rust 레코드][rec] | 2,414 / 578 | 633/633, 전체 명령 성공 95건·오류 포함 538건 | 27 | 109.661030 | 엔진 0 |
| [수명 주기][life] | 고정 시나리오 | 루프 8개 메서드·27개 하위 사례, 인증 TLS 6건·독립 상대 6건 | 13 | 90.133194 | `passed`, 전체 수치 종료 코드 확인 불가 |
| [기능 검사][func] | 고정 시험 | corpus 재생 수 확인 불가 | 영수증 32단계, 실제 명령 총수 확인 불가 | Actions 기능 단계 106초 | 12:19:53–12:21:39 UTC, `success`. 수치 종료 코드 확인 불가 |

- **Mutation** · M의 엔진 내부 변이 연산 총수는 확인 불가다. 실행 수에서 초기화를 뺀 값이나 새 corpus 이벤트로 대체하지 않았다. [Python](../../protocol_v01/tests/test_adversarial.py#L72-L102)과 [Rust](../../protocol_rust/src/wire.rs#L232-L260)의 고정 루프는 각 4,096건으로 설정돼 있다. M의 별도 실측 변이 계수는 확인 불가다.
- **과거 고정 시험** · [보존 JSON](../../protocol_v01/validation/results/fuzz.json)은 정상 입력도 포함한 변이·속성 사례 100,268건, 12.360100초, `passed`다. 주 대상 5개 각 20,000건, 과대 12건, 대체키 256건이다. [목록](../../protocol_v01/validation/RESULTS.json)의 `660014afea4e8353b6e5bfbfd91c845b06a35c29`는 base다. 정확한 실행 HEAD·순수 변이만의 수·프로세스 종료 코드는 확인 불가다. M과 합산하지 않았다.
- **계측** · Python은 대상별 `instrumentation.json`, C는 [별도 컴파일 경로](../../native_research/fuzz_ct.py#L178-L206), Rust는 `coverage.status=verified`와 컴파일 추적을 대조했다. Rust 파서 146회, 레코드 145회 컴파일러 호출 중 각각 1회가 계측 대상이었다. 전체 코드 커버리지 백분율이 아니다. Python·Rust 실시간 상태 명령 총수는 확인 불가다.

9개 엔진 로그의 `stat::number_of_executed_units`를 대조했다. 초기화만 한 실행은 없었다. C의 ASan·UBSan 옵션을 확인했다. 보존된 엔진 로그에서 sanitizer 오류·panic·libFuzzer 오류 보고를 발견하지 못했다. [Python의 계측 범위](../../fuzzing/README.md#L1-L21)와 [Rust의 계측 범위](../../protocol_rust/FUZZ_RECORDS.md#L129-L140)는 다르다. 이 결과로 진단 범위 밖의 메모리 안전성을 승인하지 않는다.

### M 레코드 재생 검산

[문법](../../protocol_rust/fuzz/RECORD_GRAMMAR.md)에 따라 [레코드 ZIP](https://github.com/1xvn/Spiral-KEM/actions/runs/48973352646/artifacts/16616501941) 내부 `rust-records.tar.gz`를 푼 디렉터리에서 확인한다. 각 `record/replay/batch-NNNN.log`의 줄은 1부터, `steps` 인덱스는 0부터 센다. 입력 SHA-256은 `record/corpus-manifest.json`과 대조했다. 아래 코드는 Python 3의 일반 모드에서 실행한다.

| 배치 / 줄 / 인덱스 | 관측 |
|---|---|
| 0000 / 8 / 2 | DATA 한 번 수신 후 같은 프레임 재전달. `Input`, sequence 1 유지 |
| 0001 / 1 / 51 | sequence 0을 기다리며 저장된 두 번째 DATA 수신. `Input`, sequence 0 유지 |
| 0000 / 24 / 0 | 손상된 태그의 DATA. `Authentication`, sequence 0 유지 |
| 0000 / 21 / 4 | 받은 CLOSE를 재전달. `Closed` |
| 0014 / 21 / 1 | CLOSE 수신 직후 다음 sequence로 구성한 DATA. `Closed` |

```python
from collections import Counter
from pathlib import Path
import json

ops, after, files = Counter(), Counter(), set()
for log in Path("rust-records/record/replay").glob("batch-[0-9][0-9][0-9][0-9].log"):
    for line in log.read_text().splitlines():
        row = json.loads(line)
        name = Path(row["file"]).name
        assert name not in files
        files.add(name)
        closed = False
        for step in row["result"]["steps"]:
            op, result, rx = step["op"], step["result"], step["rx"]
            ops[op] += 1
            if closed and op in {"deliver", "craft", "mutate", "raw"}:
                after[result.get("error"), rx["closed"], rx["key_live"]] += 1
            if result["ok"] and result.get("kind") == 17:
                closed = True
assert len(files) == 633 and sum(ops.values()) == 2649 and ops["mutate"] == 254
assert after == {("Closed", True, False): 16}
print(ops, after)
```

재생 명령 2,649개는 data 949, craft 617, deliver 488, close 300, mutate 254, raw 41개다. 이때의 mutate는 레코드 문법의 한 명령이다. [수명 주기][life]의 `channel-lifecycle/independent-tls.log`에서 `independent_trailing_after_close`는 서버 종료 1, `live_keys=0`, 사례 판정 `passed`다. 예상한 거부에 해당한다.

## #56 고정 회귀 완료 · u[1][255] 단독 비정규 계수 거부

[명세 §2.1](../../protocol_v01/SPEC_v0.1.md#L86-L93)과 [§8.1](../../protocol_v01/SPEC_v0.1.md#L385-L389)은 3329를 거부하도록 요구한다. [기존 단위 시험](../../native_research/test_ct_oracle.py#L102-L107)은 위치 511의 3329를 **독립 형식 검사기**에 넣는다. [C 초기 corpus](../../native_research/ct_oracle.py#L82-L93)는 이 위치를 정규 범위에서 바꾸며, [Python 단일 다항식 시험](verify_opt2.py#L90-L101)은 전체 암호문의 양쪽 파서를 대조하지 않는다. M에서 공개 헤더와 길이가 맞는 C 저장 입력 37개와 Python kem_ct 저장 입력 11개를 확인했다. `int.from_bytes(wire[774:776], "little") >> 4 == 3329`인 입력은 양쪽 모두 0건이었다. 실시간 생성 여부는 확인 불가다.

**실행 근거** · 착수 HEAD는 [#55 병합 커밋 64c1a11](https://github.com/1xvn/Spiral-KEM/commit/64c1a11c905253d035dbd662a7a800280c0c4970)이다. [#54 공개 입력과 비교 함수](../../native_research/test_native.py#L345-L393)를 재사용했다. [새 시험](../../native_research/test_native.py#L395-L441)은 `wire[773:776]`을 아래처럼 바꾸고, 생산 직렬화기와 독립적으로 세 바이트씩 두 계수로 풀어 위치 511을 제외한 767개를 원래 수열과 대조한다. 두 입력은 헤더 8바이트와 길이 1,160바이트가 같고, `wire[774]`의 0x10 비트만 다르다. 각 입력을 그대로 Python과 [시험 빌드에서 노출한 C parse_ct](../../native_research/testing.c#L21-L33)에 전달했다.

| 위치 511 · 512 | 세 바이트 | 입력 SHA-256 | Python / C 파서 |
|---|---|---|---|
| 3328 · 3328 | `fa 06 d0` | `661f63b8fba6348ebc2b1bc9d36ec0c30848e4cc999eabe557f2dd452add534b` | 양쪽 모두 768개 일치 |
| 3329 · 3328 | `fa 16 d0` | `2e5d98c9a5109721a5c10df664f6de50b07cf678f239cc1732f9e99691e8e295` | `InputValidationError` / `SP_INPUT` (1) |

**C 공개 API** · 새 시험 키로 [sp_decaps_once](../../native_research/spiral_native.c#L336-L378)에 거부군을 주면 `SP_INPUT` (1), 같은 핸들에 대조군을 주면 `SP_USED` (3)였다. 매번 0xff로 채운 출력 32바이트가 모두 0이 됐다. [sp_test_cleared](../../native_research/spiral_native.c#L397-L403)는 최초 호출 전 0, 각 호출 후 1이었다. 소비 상태와 키 구조체의 data 영역만 확인했다.

**로컬 재현** · 저장소 루트에서 [기능 검사 환경](../../.github/workflows/validation.yml#L16-L44)을 준비한 뒤 실행한다. 출력 디렉터리는 새 경로를 쓴다.

```bash
out=$(mktemp -d)
RUSTUP_TOOLCHAIN=1.99.1 python ci/validate.py --cargo cargo --output "$out/functional"
```

[시험 커밋 a388836](https://github.com/1xvn/Spiral-KEM/commit/a388836764b0cbb2e8f0b7f723a362ecc988e669)에서 기능 검사 32단계와 [native-kem](../../ci/validate.py#L147)은 각각 종료 0이었다. [필수 목록](../../ci/test_inventory.json#L144-L157)의 기존 11건과 `native_research.test_native.NativeTests.test_skw1_profile6_ciphertext_u1_canonicality` 1건이 모두 통과했다. 위 표의 원본은 `$out/functional/native-kem.stdout`과 `native-kem.stderr`이며, 검증 JSON은 해당 단계와 해시를 발췌한 기록이다.

**남은 범위** · 다른 위치와 비정규 값의 모든 조합은 미확인이다. 형식 대조군 수용으로 역캡슐화나 인증 성공을 판정하지 않는다. 이번 고정 회귀에서 새 퍼징은 실행하지 않았고 M의 집계 공백도 남아 있어 08번은 미완료다.

## M의 원본 색인

GitHub Actions의 2026-12-12 UTC push 작업이다. ZIP은 로그인이 필요할 수 있으며 조회 당시 만료 예정일은 2026-12-26 UTC였다. 다운로드한 여섯 ZIP의 SHA-256이 GitHub 메타데이터와 일치했다. Python은 실행 로그의 checkout SHA와 소스 해시 16개로 연결했다. C·Rust·수명 주기는 내부 `result.json`의 커밋과 소스 해시, 기능 검사는 `receipt.json`의 커밋을 확인했다. 해시 대조는 작성자 신원 확인을 보장하지 않는다.

| 작업 로그 | ZIP ID | SHA-256 |
|---|---|---|
| [채널·TLS][life] | [16616109628](https://github.com/1xvn/Spiral-KEM/actions/runs/48973352660/artifacts/16616109628) | `499b9e07393b4162959ade53d19d2758d8b75f00d0d71ee8a9a85f8a4e48f520` |
| [Rust 레코드][rec] | [16616501941](https://github.com/1xvn/Spiral-KEM/actions/runs/48973352646/artifacts/16616501941) | `f6a099d65e29bb52638966e9916ac5479ac9e30f2489b16aa0b77c29f8d7ec0d` |
| [기능][func] | [16616830152](https://github.com/1xvn/Spiral-KEM/actions/runs/48973352653/artifacts/16616830152) | `300abb76a033057ec04d83e507e00d6dd981c34827ff36dfef187f3fcc23a9a1` |
| [Python][py] | [16616233375](https://github.com/1xvn/Spiral-KEM/actions/runs/48973352673/artifacts/16616233375) | `e25135933323d1212315b1dbb9719a51e9d1400716fc1bcc3f37918aee78581a` |
| [C 암호문][c] | [16616173721](https://github.com/1xvn/Spiral-KEM/actions/runs/48973352686/artifacts/16616173721) | `6460ed7de4a8f20c35bffec23d973ac00e8982cc12de8b54330a73a363cc2e32` |
| [Rust 파서][parse] | [16616407796](https://github.com/1xvn/Spiral-KEM/actions/runs/48973352701/artifacts/16616407796) | `9cdb6192548076a4d0d1af7ae2ff365aa2412889fcf4d936053f1c713bbb521c` |

[life]: https://github.com/1xvn/Spiral-KEM/actions/runs/48973352660/job/150629020511
[rec]: https://github.com/1xvn/Spiral-KEM/actions/runs/48973352646/job/150629020563
[func]: https://github.com/1xvn/Spiral-KEM/actions/runs/48973352653/job/150629020714
[py]: https://github.com/1xvn/Spiral-KEM/actions/runs/48973352673/job/150629020769
[c]: https://github.com/1xvn/Spiral-KEM/actions/runs/48973352686/job/150629020552
[parse]: https://github.com/1xvn/Spiral-KEM/actions/runs/48973352701/job/150629020618
