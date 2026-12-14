# Spiral-KEM 연구용 릴리스 노트 초안

**대상 main** `2605059a9545741d0f1764966408c30dfa3a1048` · **검토일** 2026-11-29 JST

> 이 문서는 `2605059`의 2026-11-29 검토 기록이다. 후속 검증과 환경별 적용 범위는 [연구 검증 후보](RESEARCH_VALIDATION_CANDIDATE.ko.md)에 있다.

Spiral-KEM은 격자형 산술, 무손실 직렬화, 인증 채널, 비밀 상태 소유권을 연구하기 위한 실험 구현이다. 이번 초안은 Python v0.3.1 OPT2, C KEM, Python TLS 채널과 C KEM을 호출하는 Rust/Tokio/rustls 연구 채널을 다룬다. 기본 프로필은 n=256, k=2, q=3329, η=1, 공유키 32바이트다. SKW1은 기본 공개키 808바이트와 암호문 1,160바이트에 계수를 무손실로 담는다. 실험은 공개 fixture, 합성 데이터와 임시 시험 자격 증명으로 수행한다. 독립 암호 설계 평가와 운영 승인은 미완료다. 원본 자료의 공개 이용에는 저장소 이용 조건이 적용된다. [대상 커밋][pin] · [README][readme] · [SKW1 명세][skw] · [이용 조건][license]

## 지원 및 재현 환경

| 경로 | 환경과 확인 범위 |
| --- | --- |
| Python OPT2 | Python 3.10 이상. 대상 커밋의 두 검증 스크립트를 Linux x86-64의 Python 3.12.14에서 다시 실행했다. Windows 네이티브 Python 사용법과 역사적 벤치마크는 README와 결과 문서에 있다. [환경][readme] · [벤치마크 문서][optresults] |
| Rust–C와 TLS | 소스 빌드는 Rust 1.99.1, C11 컴파일러, OpenSSL 개발 헤더, Python venv를 사용한다. 기록된 환경은 Debian 13 x86-64 및 Ubuntu 24.04 OCI AArch64·WSL2 x86-64다. 검증된 작업과 빌드의 커밋은 아래에 개별 표시한다. 네이티브 Windows Rust–C 빌드 상태는 미검증이다. [환경 및 빌드][rust] · [도구체인][toolchain] |
| Linux 키 관리 | 유효 UID·권한·링크를 검사하는 Linux 전용 경로. WSL에서는 Linux 홈 파일시스템을 사용한다. 복구 발행 오류 훈련에는 자식 추적과 장애 주입을 지원하는 strace, `NOREPLACE`와 디렉터리 fsync를 지원하는 로컬 파일시스템이 추가로 필요하다. [키 운영][ops] · [복구 절차][recovery] |

## 확인한 결과와 남은 판정

| 범위 | 확인한 결과 | 후속 검증과 확인 주체 |
| --- | --- | --- |
| 기본 OPT2 기능 | 대상 SHA에서 동등성·SKW1 검사 모두 종료 0. 동등성 검사는 바이트 쌍 65,536개, 시드·레이블·프로필 864건, 종단 간 24건을 확인했다. SKW1 검사는 결정적 교환 24건과 잘못된 compact 입력 828건을 확인했다. 두 스크립트의 시험 수는 별개다. [동등성 스크립트][equiv] · [SKW1 검증기][verify] | 릴리스 담당자가 제공할 소스·바이너리의 커밋과 환경을 고정하고 지원 플랫폼별 결과를 확인한다. |
| 기능 CI와 08 입력 검증 | 대상 커밋의 기능, Python 퍼징, C 암호문 퍼징, Rust 파서·레코드 퍼징, 채널/TLS 생명주기 Actions 6개가 성공으로 기록됐다. **08 미완료.** SKW1 공개키의 두 다항식 경계에서 Python·C 생산 파서가 읽은 계수 값과 순서의 직접 대조의 완료 원본 확보가 남아 있다. [기능][runfunc] · [Python][runpy] · [C][runc] · [Rust 파서][runparser] · [Rust 레코드][runrecord] · [채널][runlife] · [검증 범위][regression] | 파서 담당자와 독립 검토자가 같은 공개키 입력에서 양쪽 출력 계수와 순서를 확인하고 대상 SHA·원본을 남긴다. |
| 교차 호스트 세션 격리 | **단일 호스트 3/3 통과.** `786bf0a`가 보존한 아카이브에서 실행 범위는 `local`, 실제 소스는 `e09e631`으로 확인했다. Hold·Release·Timeout이 통과했다. **과거에 보고된 OCI↔WSL 교차 실행과 두 호스트의 실행 SHA는 별도 원본이 없어 미확인이다.** [시험 절차][iso] · [단일 호스트 원본][isolocal] | 검증 담당자가 과거 원본을 확보하면 46개 항목과 시나리오 판정을 재대조한다. 릴리스 대상의 교차 시험에서는 양쪽 SHA·ELF 해시, 시나리오 진행, 리소스 회수와 교체 연결 기록을 확인한다. |
| 키 운영과 복구 | OCI·WSL 각각 `0b0db39` 키 운영 11개 및 `d4c46bc` 복구 20개가 통과했다. 별도 `d98cefe` release 제출은 각 운영 11, 복구 20, 발행 오류 훈련 1개를 완료했다. 임시 키로 승인 지문 대조, 잘못된 키·핀 거부와 cold rotation을 확인했다. 로컬 발행 오류 훈련에는 디렉터리 fsync EIO 뒤 auth 파일만 보이는 실패도 포함된다. [키 운영 원본][opsraw] · [복구 원본][recraw] · [발행 오류 영수증][pubraw] · [발행 훈련 변경][publication] | 운영 보안·플랫폼 담당자가 실제 서비스 계정 격리, 보관 영역과 복구 승인, 운영 핀 배포, 저장장치 장애 시 동작을 별도 증거로 확인한다. |
| 장기 부하와 staging | 보존한 OCI·WSL 30분 부하 원본을 재판독했다. WSL 호스트 시계 검증 근거는 부족하다. 24시간 실측 통과는 미확인이다. 후보 `fd58d62`와 이전 `e09e631`의 staging은 로컬·OCI 각각 8개 시나리오 통과. 잘못된 핀, 시작 실패, SIGKILL, 승인된 이전 세대 재시작 및 인증된 왕복을 포함한다. [부하 원본 재판독][loadread] · [보존 증거 식별자](#작업공간-보존-근거) | SRE가 운영 토폴로지와 예상 부하에서 용량, 장애·정리, 경보, 롤백 시각을 확인한다. |
| 메모리 진단 | **엄격 판정 실패.** 호스팅 워크플로 최신 확인은 이전 커밋 `cbaf58d`의 #6 실패. `9d8e8a7` 로컬 std/libtest 대조에서 6개 중 4개에 48 B 경고, `diagnostic_warning / failed`, 게이트 종료 1. 대상 `2605059`의 호스팅 메모리 실행은 확인되지 않았다. 보존 64 B 경고의 원인은 미확정이고 Finished 2는 근거 부족이다. [호스팅 원본][memrun] · [보존 증거 식별자](#작업공간-보존-근거) · [진단 설명][mem] | 진단 담당자와 독립 구현 검토자가 동일 대상 release의 원본, 엄격 게이트, 경고 출처 및 대상 경로에 미치는 영향을 확인한다. |
| 상수 시간 | **전체 판정 미확정.** `9d8e8a7` OCI·WSL release의 정상·fallback 표식 회차에서 C 진입부터 Finished 비교 반환까지 새 분기·주소 진단 0. 다음 인증 결과 분기에서 각 1건. 별도 계측 빌드 연결 구간의 동일 거부 비교는 호스트별 36,000표본으로 기준 초과가 없었다. 요청한 경계의 실제 release 시간 비교는 미실행이다. [release 판독][ct] · [보존 증거 식별자](#작업공간-보존-근거) | 독립 구현 검토자가 동일 공개 조건과 인증 결과에서 비밀을 바꾼 정확한 release 구간의 측정과 대조를 확인한다. |
| 암호 설계 | **독립 평가 미완료.** 기본 OPT2의 W≤830인 개별 키는 모든 정상 메시지 복호를 보장한다. 고정 SHAKE 표본에서 기준 초과는 0/2,995. 균일·독립·복원 추출을 가정한 단측 95% 신뢰상한은 약 0.0999744%다. 별도 이상 모델 상계와 일반 LWE 비용은 해당 모델의 결과다. 실제 고정 SHAKE의 정확한 실패율, 보안 수준과 IND-CCA 증명은 미확정이다. [복호 실패][dfr] · [고정 SHAKE 표본][weight] · [격자 비용][cost] | 독립 암호 검토자가 구조·고정 샘플러·구체 KEM 변환의 가정과 결과를 검토하고 범위를 서명한다. |

## 공개 fixture로 재현

대상 커밋의 전용 체크아웃에서 실행한다. 첫 두 OPT2 검증 스크립트는 위 결과처럼 재실행했다. 이어지는 세 명령은 앞선 검토에서 보존 자료와 바이트 단위로 일치했다. [구현 안내][readme] · [복호 실패 재현][dfr] · [가중치 재생][weight] · [격자 비용][cost]

```bash
git clone https://github.com/1xvn/Spiral-KEM.git spiral-research-2605059
cd spiral-research-2605059
git checkout --detach 2605059a9545741d0f1764966408c30dfa3a1048
python3 -B code/opt2/verify_equivalence.py
python3 -B code/opt2/verify_opt2.py
python3 -B code/opt2/recheck_failure.py
python3 -B code/opt2/key_weight.py review results/key_weight/seeds.csv.gz
python3 -B code/opt2/review_lwe_costs.py
```

Rust·TLS는 의존성을 준비한 Linux에서 `bash protocol_rust/run_local.sh`로 재현한다. 스크립트가 루프백 전용 시험 CA·인증서·Ed25519 키를 새 임시 디렉터리에 만든다. 키 운영과 발행 오류는 `KEY_RECOVERY.md`의 release 빌드 및 세 Python 하니스 명령을 따른다. 양쪽 리허설 SHA 재현에는 해당 문서와 아카이브의 원래 pin을 사용한다. 기록에는 소스 SHA, 바이너리 해시, 플랫폼, 종료 상태와 공개 시험 로그를 남긴다. [Rust 실행][rust] · [키·복구 명령][recovery] · [교차 실행 절차][cross]

같은 폴더의 [운영 배포 판정표](DEPLOYMENT_DECISION.ko.md)는 표준 TLS 1.3 서비스의 승인 조건과 연구 환경의 범위를 담고 있다.

## 작업공간 보존 근거

아래 해시는 작업공간에 보존된 근거를 식별한다. 검토자가 원본을 확보하면 SHA-256을 대조할 수 있다.

| 범위 | SHA-256 |
| --- | --- |
| 로컬 staging 시험 | `544b677138c3ddf52d4a18bc572d06034c9efe88797af96b7c208a21ee8974f0` |
| OCI staging 시험 | `bef66e23392889c0e88278799a64460be911ff3f40de03b71d21ac4811b0543e` |
| 로컬 메모리 진단 | `035f2423b14e7cac8b6024ad32645afc01d5bc477aefffc515f11d29f7c8e3de` |
| 상수 시간 구간 판독 JSON | `aa38931b2008cda68c501666468f727a0bab66999b95e3aec6181a4daea21e9c` |


[pin]: https://github.com/1xvn/Spiral-KEM/commit/2605059a9545741d0f1764966408c30dfa3a1048
[readme]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/README.md
[skw]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/COMPACT_WIRE_SPEC.md
[license]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/LICENSE
[optresults]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/RESULTS.md
[rust]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/README.md
[toolchain]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/rust-toolchain.toml
[ops]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/KEY_OPERATIONS.md
[recovery]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/KEY_RECOVERY.md
[equiv]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/verify_equivalence.py
[verify]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/verify_opt2.py
[runfunc]: https://github.com/1xvn/Spiral-KEM/actions/runs/46241475742
[runpy]: https://github.com/1xvn/Spiral-KEM/actions/runs/46241475733
[runc]: https://github.com/1xvn/Spiral-KEM/actions/runs/46241475764
[runparser]: https://github.com/1xvn/Spiral-KEM/actions/runs/46241475798
[runrecord]: https://github.com/1xvn/Spiral-KEM/actions/runs/46241475758
[runlife]: https://github.com/1xvn/Spiral-KEM/actions/runs/46241475766
[regression]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/REGRESSION_MAP.md
[cross]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/CROSS_HOST.md
[iso]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/SESSION_ISOLATION.md
[isolocal]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/evidence/session_isolation_20261118/local-linux.tar.gz
[opsraw]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/evidence/key_operations_platforms_20261109/README.md
[recraw]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/evidence/key_recovery_20261110/README.md
[pubraw]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/evidence/recovery_publication_20261124/receipt.txt
[publication]: https://github.com/1xvn/Spiral-KEM/pull/20
[loadread]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/ci/REVIEW_15.md
[memrun]: https://github.com/1xvn/Spiral-KEM/actions/runs/45623074577
[mem]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/LIBTEST_MEMORY.md
[ct]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/RELEASE_TRACE.md
[dfr]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/DECRYPTION_FAILURE.md
[weight]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/KEY_WEIGHT.md
[cost]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/LATTICE_COST_REVIEW.md
