# Spiral-KEM 연구 검증 후보

**후보 SHA** `0950ecb629a9da413b40e06450a16a626f4ead3c` · **기준일** 2026-12-14 JST. 이 커밋은 PR #62 병합 직후의 main이며 공개 fixture와 임시 자격 증명을 쓰는 연구 검증 대상으로 고정한다. `2605059a9545741d0f1764966408c30dfa3a1048`의 기존 릴리스 초안과 배포 판단표는 당시 기록으로 보존한다. 운영 승인은 별도 판단이다. [후보 커밋][candidate] · [이전 연구 릴리스](RELEASE_NOTES.ko.md) · [이전 배포 판단표](DEPLOYMENT_DECISION.ko.md)

## 공개 범위 판정

**격리된 연구용 소스·결과 공개를 권고한다. 실제 데이터 보호 배포는 승인 보류다.** 기능과 재현성은 아래 범위에서 확인했다. 엄격 메모리 검사가 실패했고 후보의 상수 시간과 암호 강도는 미확정이다. 태그 게시와 운영 배포는 각각 별도 승인이 필요하다. [외부 검토용 영문 판정표·재현 명령·담당별 질문](RESEARCH_RELEASE_REVIEW.md)에 후보의 Actions 원본 7개와 공개 가능한 근거를 연결했다.

## 프로필과 플랫폼

| 범위 | 설정 |
| --- | --- |
| 기본 OPT2 | Python v0.3.1 OPT2 및 대응 C KEM. 환은 F₃₃₂₉[x]/(x²⁵⁶+1), n=256, k=2, q=3329, η=1(CBD₁), 메시지와 공유키 각각 32바이트. 무손실 SKW1 프로필 6의 공개키는 808바이트, 암호문은 1,160바이트다. Rust 및 Python 연구 채널의 기준 스위트는 `0xF001`이고 TLS 암호군은 별도로 협상한다. [기본값](../code/opt2/spiral_kem_toy_v031_opt2.py#L81) · [SKW1](../code/opt2/COMPACT_WIRE_SPEC.md) · [채널 명세](../protocol_v01/SPEC_v0.1.md#L54) |
| DGH-RRT | 독립 Python 연구 프로필 `quotient-m6-shake256-v1`. 같은 n·q, 가젯 블록 3개와 길이 12, m₀=6. 공개 몫 관측은 41개 다항식, 정규 클래스는 768바이트, 정규 암호문은 15,744바이트, 공유키는 32바이트다. 참조 기본값은 무계 SHAKE256 표본화 및 복호 반경 416이다. 유계 접두어 10,028바이트와 반경 475는 별도 연구 결과다. 네트워크 연결 없이 실행한다. m₀=4의 DGR1 프로필 1은 별도 산술 비교 실험이다. [참조 명세](../code/dgh_rrt/QUOTIENT_SHAKE256.ko.md) · [유계 표본화](../code/dgh_rrt/QUOTIENT_BOUNDED_XOF.ko.md) · [반경 실험](../code/dgh_rrt/QUOTIENT_DECODER_RADIUS.ko.md) · [DGR1](../code/dgh_rrt/README.ko.md) |
| 주 검증 플랫폼 | Linux x86-64. 공개 Python fixture는 Python 3.12.14에서 재현했고, GitHub Actions의 기능·퍼징 검사는 Ubuntu 24.04 x86-64에서 성공했다. Rust 기능 빌드는 잠긴 1.99.1을 사용하고 Rust 커버리지 시험은 격리된 nightly-2026-11-07을 사용한다. [도구체인](../rust-toolchain.toml) · [레코드 워크플로](../.github/workflows/rust-record-fuzz.yml) |
| 교차 환경 검증 대상 | Ubuntu 24.04 OCI AArch64 서버 및 Ubuntu 24.04 WSL2 x86-64 클라이언트. 로컬 파이썬과 호스팅 CI 증거는 아래 적용 범위에 한정한다. 네이티브 Windows Rust–C/TLS는 지원 판정 범위 밖이다. [교차 호스트 절차](../protocol_rust/CROSS_HOST.md) |

## 증거와 후보 적용 범위

[외부 검토용 암호 근거와 재현 절차](CRYPTO_EVIDENCE.ko.md)에서 OPT2의 정상 복호 조건과 DGH-RRT의 조건부 이점 상계를 구분한다. 반경 475의 계산은 유계 표본화 실험에 한정한다.

| 범위 | 실제 실행 소스와 원본 | 후보 적용 여부 | 후보 변경 시 확인할 항목 및 남은 범위 |
| --- | --- | --- | --- |
| 기능 CI | `0950ecb629a9da413b40e06450a16a626f4ead3c`의 main push 6/6 성공. 기능 영수증 32개 검사. [기능][func] · [영수증][funcartifact] · [Python][py] · [C][c] · [Rust 파서][parser] · [Rust 레코드][records] · [채널 수명주기][life] | **직접 적용.** 후보 Linux CI에서 실행한 범위다. | 새 SHA에서 동일 작업과 공개 영수증을 확인한다. |
| 기본 OPT2 및 DGH-RRT 공개 벡터 | `0950ecb629a9da413b40e06450a16a626f4ead3c`. 동등성 65,536바이트 쌍 및 종단 간 24건, 별도 SKW1 교환 24건과 비정규 compact 입력 828건. DGH-RRT 공개 벡터의 JSON은 보존 원본과 바이트 일치. 세 명령 모두 종료 0. [실행 로그와 SHA-256](evidence/research-candidate-0950ecb/SHA256SUMS) · [DGH-RRT 원본](../code/dgh_rrt/evidence/quotient_shake256/check.json) | **직접 적용.** Linux x86-64 공개 시험의 기능 범위다. | 구현·인코딩·의존성 변경 시 문서 아래 명령과 고정 벡터를 재확인한다. |
| 입력 검증과 실행 예산 | `0950ecb`의 [Python·C 관측 세 줄](evidence/release-0950ecb/skw1.jsonl)은 [후보 로컬 실행의 native.out 해시](evidence/memory-0950ecb/summary.json)를 확인해 발췌했다. 깨끗한 후보에서 12/12 통과, 종료 0, 세 줄이 바이트 단위로 일치했다. 프로필 6 공개키 `t[1][0]`과 암호문 `u[1][255]`에서 3328 수용 시 각각 512·768개 위치 일치, 3329 거부. C 암호문 API에서 출력 영 초기화·키 정리·재사용 거부도 확인했다. | **후보 직접 확인.** 일반 Rust 레코드 CI는 2,000콜백(초기화 578), 저장분 641/641 재생 및 2,987 재생 명령. [후보 Rust 원본][recordartifact] · [영수증][recordreceipt]. 파서 수용과 인증은 별도다. | 일반 CI의 실시간 명령·전체 변이 시도와 Python 최종 corpus 재생 건수는 미확인이다. 파서·실행기 변경 시 경계와 재생을 재확인한다. |
| 입력 검증 과거 참고 | [암호문](../code/opt2/evidence/skw1-u1/verification.json) `a388836` · [공개키](../code/opt2/evidence/input08/main59/native-kem.jsonl) `a9b4d60` · [예산 초과 실패 영수증][budget] · [별도 계측](../protocol_rust/fuzzing/evidence/record-live/result.json) `40443a2` | **과거 실행.** 별도 계측에서 2,000콜백, 변이 시도 2,972, 실시간 명령 5,720, 재생 166명령. | 다른 입력 묶음과 빌드의 수치를 후보 CI로 옮기지 않는다. |
| 교차 호스트 TLS·세션 격리 | `0950ecb`에서 WSL2 x86-64 클라이언트와 OCI AArch64 서버가 Hold·Release·Timeout 각 1회 통과. 정체 중 정상 연결 3개가 각각 17·11·202회 인증 왕복을 완료했다. [실행 결과와 해시](../protocol_rust/SESSION_ISOLATION.md#cross-host-results-for-0950ecb) · [과거 단일 호스트 기록](../protocol_rust/SESSION_ISOLATION.md#historical-local-results) | **후보 기능 3/3 통과.** 원본 46개 파일과 OCI 백업의 출처 지문을 대조했다. 세 경우 모두 슬롯·키 회수와 교체 연결을 확인했다. | 별도 OCI 보고서는 다른 준비 회차에 속한다. 같은 회차의 OCI 컴파일러 버전과 리프 인증서 지문은 미확인이다. 후보 변경 시 양쪽 빌드 기록과 세 시나리오를 다시 확인한다. |
| 메모리 | `0950ecb` 로컬 Linux x86-64에서 std/libtest 6개 중 4개에 48 B 경고, release 정상·Finished 거부에서 각각 Memcheck 오류 4·1건. [후보 진단과 정리 범위](CANDIDATE_MEMORY.ko.md) · [판정과 해시](evidence/memory-0950ecb/summary.json). 호스팅 [진단 #10][mem]의 `da98b8e`와 [#6][mem6]의 `cbaf58d`도 엄격 실패. [#10 영수증][memartifact] · [기존 대조](../protocol_rust/LIBTEST_MEMORY.md) | **후보 로컬 엄격 실패.** 표준 대조 게이트와 release 루프백 판독기 모두 종료 1. C·Rust 정리 시험은 관측한 소유 버퍼에 한정한다. | TLS 경고의 원인, 과거 Finished 2 및 64 B 경고의 귀속은 미확정이다. 후보의 호스팅·OCI·WSL 메모리 진단은 미확인이다. 새 빌드마다 바이너리와 원본을 다시 대조한다. |
| 상수 시간 | `9d8e8a7d3d422804a22cd3ef967bfc67900beea0`의 OCI·WSL release 표식 추적에서 Finished 비교 반환까지 새 분기·주소 진단 0, 이후 인증 결과 분기에서 각 1건. 별도 계측 시간과 release 추적은 각 빌드 범위에 귀속된다. [바이너리 해시 및 판독](../protocol_rust/RELEASE_TRACE.md) | **후보 미확인.** 정확한 release 구간의 시간 비교는 과거 기록에서도 미실행이다. | 후보 ELF에서 동일 공개 조건과 인증 결과로 분기·주소·시간을 재검증한다. |
| 암호 근거 | 개별 OPT2 키의 `W≤830` 결정적 충분조건, 독립 CBD₁ 모델의 상계, `9312a32cda6495498ed68cc1d849baa1af9daf70`에 고정된 계획의 SHAKE 시드 2,995개 관측(보존 커밋 `47d43e4a73cfb32e923cad451cda7a5576f7340b`, 실행 HEAD 미기록, OPT2 소스 해시 일치)을 별도 유지한다. 그 관측에서 정상 교환은 0회였다. DGH-RRT 42행 가정 검토 `0746e962fd746b161bac9e67a958fb9cc30b0a8a`는 혼합 오차 조건 불일치를 기록했다. [OPT2 정확성](../code/opt2/DECRYPTION_FAILURE.md) · [표본 요약](../results/key_weight/summary.json) · [비용 모델](../code/opt2/LATTICE_COST_REVIEW.md) · [DGH-RRT 검산](../code/dgh_rrt/evidence/mlwe42_crt/check.json) | **조건부 참조.** 후보의 공개 벡터를 확인했다. 고정 SHAKE 실패율, 구체 난이도와 독립 보안 평가는 미확정이다. | 파라미터·표본화·환원 전제를 다시 연결하고 독립 검토를 확보한다. |
| 부하·staging | [후보 로컬 원본과 판독](CANDIDATE_LOAD.ko.md)에서 `0950ecb`의 Linux x86-64 10초 smoke·300초 교체와 계획 중단을 확인했다. OCI·WSL 30분 결과는 보존 재판독에 귀속된다. 재판독 문서에 정확한 실행 SHA가 없어 이번에는 미확인으로 남긴다. WSL 시계 근거는 부족하다. 별도 로컬 부하의 실행 기준 `d611077b2c08662b2cc2e63673bb5ea0081ce9be`와 일치 파일의 커밋 `04ce7d7a7deaea1ca8e6c215bd735fd83e88fd23`은 구분한다. 과거 staging은 `fd58d62fb2b4e9c6ae673a74b2f93365fd00b1ae`와 `e09e63111f91182a52efe26df48a15507dfcb655`로 보고됐다. [30분 판독](../ci/REVIEW_15.md#보존된-30분-자료) · [로컬 부하 원본](../protocol_rust/evidence/load_20261111/README.md) · [staging 보존 식별자](RELEASE_NOTES.ko.md#작업공간-보존-근거) | **후보 로컬 부하 통과.** 본 실행에서 64쌍을 한 번 교체하고 384,000회 왕복, 134/134쌍 인증 종료, 최종 활성·대기·보유 키 0을 확인했다. SIGINT 대조는 수집기 실패와 프로세스 정리만 확인했다. | [별도 로컬 staging 롤백 1건](evidence/rollback-0950ecb/README.md)에서 새 인증키 권한 오류로 시작이 거부된 뒤 이전 시험 세대로 재시작해 기존 CA·핀으로 왕복과 인증 종료를 확인했다. **[통신 후 교차 호스트 롤백 1건 완료](evidence/post-traffic-rollback/README.md).** OCI에서 `0950ecb`가 통신을 마치고 종료한 뒤 `2605059`로 복귀했다. WSL은 각 세대의 CA·핀으로 64바이트 왕복과 인증된 CLOSE를 확인했다. [종료 코드와 자원 회수](evidence/post-traffic-rollback/replay.txt). 후보의 OCI·WSL 장시간 부하, 30분·24시간 지속, 무중단 전환과 데이터 복구는 미확인이다. |
| 키 운영·복구 | 과거 양쪽 플랫폼의 운영 `0b0db39d36b9a6f243486615ca2624a6b76ce02b`와 복구 `d4c46bc81012e095ab8c78ac6e362ce2b6a63798`. 과거 `d98cefe9eae26b02fc0d9297d7ca4a611e1c395b`의 release 리허설과 별도 로컬 발행 실패 영수증은 각각의 실행 소스에 귀속된다. [키 운영 원본](../protocol_rust/evidence/key_operations_platforms_20261109/README.md) · [복구 원본](../protocol_rust/evidence/key_recovery_20261110/README.md) · [발행 실패 영수증](../protocol_rust/evidence/recovery_publication_20261124/receipt.txt) | **후보 CI 기능 확인.** [후보 작업 로그][func]에서 rust-key-operations와 rust-key-recovery가 각각 PASS다. [영수증](evidence/release-0950ecb/functional-receipt.json)에 양쪽 결과의 해시가 있다. 개별 원본과 CI 실행 파일 해시는 영수증에서 확인할 수 없다. [OCI 시험 키 복원과 WSL 재접속](evidence/restore-0950ecb/README.md)에서 기존 CA·핀으로 인증, 64바이트 왕복과 인증 종료를 확인했다. | [후보 로컬 발행 실패 훈련](evidence/recovery-publication-0950ecb/README.md)에서 두 release 빌드 모두 부모 디렉터리 동기화 오류로 복원 명령이 1로 종료됐다. 시험 절차가 부분 세대를 비활성으로 두고 새 경로에 복원했다. [판독 결과](evidence/recovery-publication-0950ecb/replay.txt). 실제 전원 장애 후 영속성, 자동 격리, 계정 분리와 운영 승인은 미확인이다. |
| 성능 비교 | 후보 `0950ecb`의 동일 CPU에서 OPT2·ML-KEM-512·FrodoKEM-1344-SHAKE 네이티브 KEM 각 300표본과 OPT2·Frodo의 인증된 루프백 DATA 왕복 각 300표본을 수집했다. DGH-RRT는 기초 산술 32회로 별도 집계했다. [방법과 원본](CANDIDATE_PERFORMANCE.ko.md) | **후보 로컬 연구 측정.** 네이티브, Python, Rust 프로토콜, DGH 산술의 범위를 구분한다. | ML-KEM-512 Spiral 프로토콜 경로와 다른 호스트의 동등 프로필 성능은 미측정이다. |

## 후보의 공개 fixture 재현

```bash
git checkout --detach 0950ecb629a9da413b40e06450a16a626f4ead3c
python3 -B code/opt2/verify_equivalence.py
python3 -B code/opt2/verify_opt2.py
tmp=$(mktemp)
python3 -B code/dgh_rrt/check_quotient_shake256.py > "$tmp"
cmp "$tmp" code/dgh_rrt/evidence/quotient_shake256/check.json
```

출력과 환경, 종료 코드, 해시 목록을 함께 보존했다. [OPT2 동등성](evidence/research-candidate-0950ecb/verify_equivalence.stdout) · [SKW1](evidence/research-candidate-0950ecb/verify_opt2.stdout) · [DGH-RRT](evidence/research-candidate-0950ecb/check_quotient_shake256.stdout) · [환경](evidence/research-candidate-0950ecb/environment.txt) · [종료 코드](evidence/research-candidate-0950ecb/exit-codes.txt)

[candidate]: https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c
[func]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044146/job/151293765088
[funcartifact]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044146/artifacts/16704246598
[py]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044209/job/151293765043
[c]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044188/job/151293765013
[parser]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044163/job/151293764998
[records]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044277/job/151293765354
[life]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044200/job/151293765166
[recordartifact]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044277/artifacts/16704371559
[recordreceipt]: https://github.com/1xvn/Spiral-KEM/actions/runs/49181044277/artifacts/16704092713
[budget]: https://github.com/1xvn/Spiral-KEM/actions/runs/49052380034/artifacts/16649931823
[mem]: https://github.com/1xvn/Spiral-KEM/actions/runs/47810631108/job/146599804956
[memartifact]: https://github.com/1xvn/Spiral-KEM/actions/runs/47810631108/artifacts/16054374318
[mem6]: https://github.com/1xvn/Spiral-KEM/actions/runs/45623074577
