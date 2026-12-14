# Spiral-KEM 운영 책임자용 배포 판정표

**판정 대상** main `2605059a9545741d0f1764966408c30dfa3a1048` · **판정일** 2026-11-29 JST

> 이 문서는 `2605059`의 2026-11-29 검토 기록이다. 후속 검증과 환경별 적용 범위는 [연구 검증 후보](RESEARCH_VALIDATION_CANDIDATE.ko.md)에 있다.

| 사용 계획 | 현재 판정 | 보호 경로와 적용 범위 |
| --- | --- | --- |
| 연구 릴리스·격리 시험 | **연구 범위 적합** | 합성·공개 데이터, 임시 인증서·키, 루프백 또는 운영자가 통제하는 SSH 포워딩에서 OPT2·SKW1·C KEM·Rust/Python 채널을 시험한다. [저장소 범위][readme] · [릴리스 노트](RELEASE_NOTES.ko.md) |
| 실제 데이터용 표준 TLS 1.3 서비스 | **조건부 검토 대상. 승인 보류.** | 운영 조직이 승인·유지보수하는 **표준 TLS 1.3 클라이언트·서버 경로**가 전송 중 기밀성·무결성과 서버 인증을 맡는다. 클라이언트·사용자 인증 및 리소스별 인가는 서비스 정책으로 시행한다. TLS 종료점에서 평문이 생기는 위치와 신뢰 경계를 문서화하고, 별도 호스트를 지나는 내부 전송도 승인된 TLS 경로로 보호한다. 저장 데이터와 종료점 내부 접근은 운영 보관·접근 정책에 따라 보호한다. Spiral 기능은 위 연구 환경에서 사용한다. [TLS 1.3 표준][rfc] · [연구 TLS 경로][rust] |
| Spiral-KEM에 실제 데이터 보호 책임 부여 | **승인 보류** | 독립 암호 설계 검토와 대상 구현·환경의 검증 결과를 아래 판정표와 함께 승인권자가 확인해야 한다. 현재 연구 채널은 TLS 1.3 위에서 별도 실험 KEM, 서명, Finished, 레코드를 수행한다. [연구 범위][readme] · [복호 실패][dfr] · [격자 비용][cost] |

아래 담당자는 운영 조직이 실제 이름으로 지정할 역할이다. 제출 결과에는 대상 서비스·환경, 소스와 배포 바이너리 SHA, 설정 버전, 증거 위치, 검토자, 승인 시각을 남긴다.

## 공통 운영 승인 항목

| 항목 | 확인된 연구 근거 | 현재 판정과 책임자가 확인할 결과 |
| --- | --- | --- |
| 데이터 경로와 네트워크 경계 | Rust 구현은 루프백에서 TLS 1.3, 인증서 체인·정확한 DNS SAN·ALPN, exporter를 사용했다. 테스트 서버와 키의 reachability는 통제된 연구 환경으로 제한했다. [Rust 환경 및 검증][rust] · [교차 실행 설계][cross] | **운영 미확인.** 서비스·네트워크 담당자가 실제 배포 구성도와 TLS 종료점, 인증서 검증, 라우팅과 각 홉의 TLS 버전을 증빙한다. 보안 담당자가 실제 데이터의 경로와 별도 연구망의 분리를 검토한다. |
| 인증·인가 및 폐기 | 일반 연구 채널은 서버 인증을 수행한다. 등록 클라이언트 랩은 mTLS와 정확한 leaf DER 지문 기반 `status-reader` 권한으로 공개 상태 읽기 한 가지를 시험했다. `713c882`의 OCI·WSL 각각 연결 20개와 시작 4개 기록이 있다. [신뢰 계약과 원본][auth] | **운영 정책 미확인.** IAM 담당자와 데이터 소유자가 발급·승인·갱신·폐기 흐름, 역할별 리소스·작업, 기본 거부, 감사 주체를 승인한다. 서비스 검증 담당자가 만료·폐기 자격 증명, 권한 없는 계정과 세션 종료를 운영에 준하는 환경에서 시험한다. |
| 운영 키 보관과 접근 통제 | Linux FD 검사로 유효 UID의 단일 링크 정규 파일과 0400/0600, 전용 부모 경로를 검사했다. 연구 백업은 auth, TLS, recovery 키의 역할을 구분하고 외부 승인 지문을 대조했다. 로컬 훈련은 임시 경로를 사용했다. [키 운영][ops] · [복구와 보관 경계][recovery] · [플랫폼 원본][recraw] | **실제 키 보관 미확인.** 키 관리자와 플랫폼 담당자가 승인된 KMS·HSM·vault 또는 승인된 동등 보관소의 권한과 감사 기록, 실제 서비스 UID와 관리자 경계, 복구 키와 백업의 별도 접근 통제, 보존·폐기 정책을 제시한다. 플랫폼 담당자가 다중 계정으로 허용 및 거부를 검증한다. |
| 키 교체와 신뢰 자료 배포 | 연구용 단일 핀의 cold rotation에서 새 핀 연결 및 인증 CLOSE, 이전 핀 거부를 확인했다. 인증키 닫힘과 기존 세션 종료에는 별도의 확인이 필요하다. [교체 절차와 운영 시험][ops] · [플랫폼 원본][opsraw] | **운영 절차 미확인.** PKI·서비스 담당자가 실제 TLS 발급·갱신, 승인된 CA·인증서·핀의 배포와 기한, 세션 drain 및 폐기 전파를 검증한다. 연구 채널을 교체할 경우 서비스 담당자가 다시 시작한 새 세대의 왕복과 이전 핀 거부를 확인한다. |
| 모니터링·경보·용량 | staging은 인증 왕복·CLOSE와 정리를 확인했고, 별도 보존 OCI·WSL 부하는 30분 원본이 있다. WSL 시계 검증은 근거 부족이다. [보존 근거](RELEASE_NOTES.ko.md#작업공간-보존-근거) · [부하 재판독][loadread] | **운영 감시 미확인.** SRE가 TLS 협상·인증/인가 거부, 만료, 비정상 종료, 응답 시간, 큐·자원 사용량과 백업·복구 실패에 대한 로그·알림·당직 대응을 시험한다. 실제 토폴로지에서 부하 예산과 복구 후 정상 서비스를 측정한다. 로그에는 키·복구재료·평문을 제외한다. |
| 장애 복구와 롤백 | 잘못된 복구 키·지문·역할·손상·기존 경로 거부를 시험했다. 발행 뒤 디렉터리 fsync 실패에서 한 파일만 보이는 경우 실패가 드러났다. staging은 시작 실패·SIGKILL 뒤 유효한 이전 세대 재시작을 확인했다. [복구 시험 범위][recovery] · [발행 오류 영수증][pubraw] · [보존 근거](RELEASE_NOTES.ko.md#작업공간-보존-근거) | **운영 복구 미확인.** 사고 대응 책임자와 복구 승인자가 운영 백업·신뢰 자료·설정·서비스 데이터의 복원 훈련과 RTO/RPO를 확인한다. 재시작 전 서비스·역할·세대별 승인, TLS 인증서와 키의 일치, 핀 및 정상 왕복을 검증한다. 부분·내구성 미확인 세대는 비활성으로 두고, 이전 세대 재시작은 유효·미폐기·비침해 및 별도 승인 기록이 있을 때 허용한다. 스토리지 담당자가 물리 장애에서의 복구와 보존·폐기를 검증한다. |

## Spiral-KEM에 실제 데이터 보호 책임을 부여하기 전 추가 판정

| 항목 | 현재 증거와 판정 | 확인 책임과 제출 결과 |
| --- | --- | --- |
| 독립 암호 설계 검토 | **미완료.** 기본 OPT2의 개별 키 정확성, 고정 SHAKE 표본, 이상 모델의 상계와 일반 LWE 작업량을 확인했다. 실제 고정 SHAKE 실패율·구조를 포함한 보안 수준·IND-CCA 증명은 미확정이다. [복호 정확성][dfr] · [샘플러][weight] · [비용 모델][cost] | 설계 구현과 독립된 암호 검토자가 대상 파라미터·인코딩·구현 SHA, 위협 모델, 구조·실제 샘플러·실패 조건·보안 가정과 KEM 변환의 검토 결론을 서명한다. |
| 대상 구현과 08 입력 검증 | **미완료.** 대상 SHA의 기능 및 퍼징 Actions 성공. SKW1 공개키 다항식 경계에서 Python/C 생산 파서의 계수 값·순서 직접 대조 원본은 미확인. [기능 CI][runfunc] · [검증 범위][regression] | 독립 구현 검토자와 파서 담당자가 대상 배포 빌드의 상호운용·실패 처리, 차등 파서, 인증·인가 경계, FFI·동시 종료·비밀 소유권 검증 결과를 제출한다. |
| 메모리와 상수 시간 | **엄격 메모리 실패, 전체 상수 시간 미확정.** 로컬 `9d8e8a7` 결과가 엄격 실패를 기록했다. OCI/WSL 추적의 비교 전 정상·fallback 표식 경로에는 진단이 없었고, 최종 인증 분기에서 진단이 추가됐다. 대상 구간의 실제 release 시간 측정은 미실행이다. [호스팅 진단 실패][memrun] · [release 추적][ct] · [보존 근거](RELEASE_NOTES.ko.md#작업공간-보존-근거) | 독립 구현·플랫폼 검토자가 실제 대상 바이너리와 CPU별 엄격 메모리 결과, 경고 원인과 정리 범위, 동일 공개 조건에서의 release 시간·분기·주소 대조를 확인한다. |
| 서로 다른 호스트와 운영 토폴로지 | **단일 호스트 3/3 통과.** `786bf0a`가 보존한 아카이브에서 실행 범위는 `local`, 실제 소스는 `e09e631`으로 확인했다. Hold·Release·Timeout이 통과했다. **과거에 보고된 OCI↔WSL 교차 실행과 두 호스트의 실행 SHA는 별도 원본이 없어 미확인이다.** [세션 격리 절차][iso] · [교차 실행 절차][cross] | 운영 검증 담당자가 대상 릴리스 및 운영 구조에서 양쪽 빌드·호스트 증거, 정상·거부·중단·회수·회복을 검토한다. |

운영 승인권자는 대상 서비스의 증거와 담당자 서명을 근거로 실제 데이터 처리 여부를 결정한다. 표준 TLS 1.3 서비스의 승인에는 첫 표의 경로와 공통 운영 항목의 확인이 필요하다. Spiral-KEM에 보호 책임을 부여하려면 추가 판정표의 설계 및 구현 검토까지 완료해야 한다.

[readme]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/README.md
[rfc]: https://www.rfc-editor.org/rfc/rfc8446
[rust]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/README.md
[dfr]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/DECRYPTION_FAILURE.md
[cost]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/LATTICE_COST_REVIEW.md
[cross]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/CROSS_HOST.md
[auth]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/CLIENT_AUTH_LAB.md
[ops]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/KEY_OPERATIONS.md
[recovery]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/KEY_RECOVERY.md
[recraw]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/evidence/key_recovery_20261110/README.md
[opsraw]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/evidence/key_operations_platforms_20261109/README.md
[loadread]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/ci/REVIEW_15.md
[pubraw]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/evidence/recovery_publication_20261124/receipt.txt
[weight]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/code/opt2/KEY_WEIGHT.md
[runfunc]: https://github.com/1xvn/Spiral-KEM/actions/runs/46241475742
[regression]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/REGRESSION_MAP.md
[memrun]: https://github.com/1xvn/Spiral-KEM/actions/runs/45623074577
[ct]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/RELEASE_TRACE.md
[iso]: https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/SESSION_ISOLATION.md
