# DGH-RRT m₀=6을 대신할 비구조화 격자 KEM

**첫 연구 후보는 표준형 FrodoKEM-1344-SHAKE다.** 이 선택의 기준은 같은 32바이트 공유 비밀을 반환하는 KEM에서, DGH-RRT의 미확정 결정형 가정을 어떤 공개 근거로 교체할 수 있는가이다. Frodo에는 실제 오차표에 대한 정확성 분석, 균일 행렬 게임에서 KEM까지의 조건부 환원, 형식 크기와 알려진 정답 시험(KAT)을 대조할 구현이 있다. Scloud⁺-256은 더 작은 전송량을 연구할 비교 대상이다. 다만 저자 구현과 논문의 파라미터가 달라 두 판본을 연결하는 검증이 먼저 필요하다. 두 후보의 Spiral 통합 및 배포 판정은 미확정이다. [Frodo 논문 §§6–8][frodo] · [정확성 독립 연구 §5][correct] · [Scloud⁺ 논문 §§4–7][scloud] · [Scloud⁺ 참조 구현][sh]

검토 기준은 Spiral-KEM `main`의 `17ba24b4b3b0323053a31682395dda61706e6015`다. **정리**는 출처가 명시한 가정 아래의 결과, **문헌값**은 저자가 보고한 계산 또는 측정, **재계산**은 명세나 구현 상수에서 검산한 값이다. **내부 참고**는 로컬 원본에서 확인했지만 공개 검증에는 사용하지 않은 관측이다. 두 후보 모두 이번 검토에서 **KAT·Spiral 통합·동일 환경 성능 비교는 미실행**이다. [Spiral-KEM 검토 기준][baseline]

## 1. 교체할 가정과 보존할 기능

DGH-RRT의 환은 차수 256의 음순환 다항식 환이고 모듈러스는 3329다. 공개키 오른쪽 블록을 균일화할 때, 같은 균일 행렬 `M`에 조건부로 독립인 36개 열에서 단일 열의 결정형 이점 `ε_key`를 사용한다. 비밀·오차는 각 3개 CBD₂ 다항식이며 하이브리드 손실은 최대 `36 ε_key`다. 그다음 균일 블록 게임에서 대표 좌표를 분리하면 클래스 부분은 2개의 CBD₁ 비밀과 39개 관측을 가진다. 앞 3개 오차는 CBD₁, 뒤 36개는 계수별 균일 정수 −4…4다. 이 혼합 오차 표본의 결정형 이점 `ε₂`가 가장 큰 문헌 검토 과제다. [OW-PCA §1][ow]

두 표본 모두 Anthropic 탐색형 Theorem 9.1과 Theorem C(a)의 모듈러스 필요조건 `20^((d+m)²) ≤ 3329^(d·m)`을 위반한다. 두 정리에서 `t₀=10(ln(256)+2)>20`이고, C(a)에서는 `ω≥1`과 아이디얼 수가 1 이상이라는 조건도 쓴다. 아래 검산은 정리의 적용 조건을 확인한다. 결정형 구별 비용은 두 표본 모두 미확정이다. [OW-PCA §4][ow-mod] · [Lean Theorem 9.1][mlwe-91] · [Lean C(a)의 모듈러스 조건][mlwe-c]

```python
q = 3329
assert 20**36 > q**9       # d=3, m=3
assert 20**1681 > q**78    # d=2, m=39
```

원래 클래스 복원 확률의 상계는 `36 ε_key + ε₂ + 3^(77n)/q^(39n)`이다. 병합 문서의 단일키 QROM 상계에는 이 식의 제곱근, 해시 질의 예산, 복호 실패와 결정적 암호화의 충돌 항이 들어간다. 유효 오차의 모든 중심 계수가 ±416 이내이면 구간 복호로 복원된다. 기초 암호 실패율 상계 `δ < 2⁻¹⁴²`는 두 독립 분포를 명시한 이상 표본에서 성립한다. 실제 해시의 표본 매핑, 정규 인코딩과 암시적 거부는 후속 구현 검증 항목이다. [병합 IND-CCA §§3–5][cca] · [구간 복호기][dgh-decoder]

대안의 교체 단위는 **전체 KEM 제공자**다. 두 후보는 정수 행렬 LWE를 사용하며 각자의 결정형 LWE 분포, 시드 확장, 정확성, CCA 변환에 대한 근거가 필요하다. Scloud⁺의 Barnes–Wall 격자는 공개 메시지 부호에 사용된다. 두 후보에 공통으로 적용한 Spiral 계약과 검증 범위는 §4에 적었다. [Frodo 논문 §§5–7][frodo] · [Scloud⁺ §§3–5][scloud]

## 2. 같은 질문으로 본 두 대안

두 프로파일은 4단계의 `Secret32`를 그대로 충족하도록 골랐다. 키 길이가 같다는 사실로 후보들의 보안 강도를 같다고 둘 수는 없다.

| 항목 | 표준형 FrodoKEM-1344-SHAKE | Scloud⁺-256, ePrint 2024/1306 검토본 |
|---|---|---|
| 실제 표본과 난제 | (A)는 16바이트 공개 시드에서 SHAKE128로 생성하는 1344×1344 정수 행렬, q=65536. `B=AS+E`, `B′=S′A+E′`, 메시지 쪽에 추가 오차 `E″`. 작은 행/열 수는 각각 8. 비밀·오차는 같은 유한 대칭 분포 χ₁₃₄₄(지지 −6…6)다. 표 3의 정수 확률표를 쓰며 비교용 rounded Gaussian의 σ=1.4다. [§§5–6, 표 3][frodo] | (A)는 공개 시드에서 생성하는 1136×1120 정수 행렬, q=4096. S의 11개 열은 각각 +1과 −1이 280개씩, S′의 12개 행은 각각 284개씩인 고정 무게 균일 삼진 표본이다. 한 벡터 안 좌표는 종속이다. 키 오차는 CBD₃, 캡슐화 오차는 CBD₂, 두 CT 블록은 q₁=1024, q₂=128로 반올림한다. [알고리즘 4–6, 표 2][scloud] |
| 조건부 환원 | **정리** 3은 균일 A에서 normal-form 결정형 LWE(차원 1344, 관측 1344 및 1352)의 두 이점에 각각 8을 곱해 PKE IND-CPA를 상계한다. 정리 4는 균일 비밀과의 표본 손실, 정리 5는 관련 파라미터의 worst-case BDDwDGS에서 rounded-Gaussian 결정형 LWE로의 비긴밀 환원을 다룬다. 공개 시드로 A를 생성하는 SHAKE의 모델은 RO다. salted FO의 정리 1은 고전 ROM, 정리 2와 부록 C의 복호 오라클 모사는 QROM에서 정확성·spread·질의 예산을 요구한다. 저자는 QROM KEM의 구체 비트값을 제시하지 않는다. [§7.1, 부록 C][frodo] | **문헌 정리** 2는 균일 A와 두 고정 무게 결정형 LWE 표본을 전제로 PKE IND-CPA를 상계하며 열·행 하이브리드 계수는 11과 12다. 아래 차원 대조가 남는다. 정리 3(ROM)·4(QROM)는 δ-correct PKE와 이상 해시를 전제로 한 암시적 거부 FO 상계다. 본문은 이 두 정리의 증명을 생략한다. 실제 AES 행렬 생성·해시와 정확한 표본을 잇는 손실 및 통합 빌드의 IND-CCA는 **미확정**이다. [정의 7–8, 정리 2–4, 알고리즘 9–11][scloud] |
| 구체 난이도 | **문헌 모델값** 1344의 beyond-core-SVP C-LSF-Sieve/PBKZ 행은 log₂ 비용 266.8. 표 4의 단일 사용자·단일 CT에서 같은 B 모델 IND-CPA 262, 고전 ROM IND-CCA 258. 서로 다른 대상·환원 단계를 센 값이다. [§7.2 및 표 4][frodo] | **문헌 모델값** 표 4의 core-SVP 추정에서 세 모델 중 고전 최소 263.11(hybrid), 양자 최소 242.21(primal). 실제 실행 비용이나 QROM KEM 이점은 **미확정**. 두 논문의 비용 단위·모델에 맞춘 공동 추정도 미실행이다. [§6 표 4][scloud] |
| 복호 실패 | `S′E + E″ − E′S`의 계수로 인해 4비트 복호 경계를 넘으면 실패할 수 있다. 중심 간격 4096에서 모든 중심 오차의 절댓값 <2048은 충분조건이다. 정직한 표본의 **문헌값** 2⁻²⁵²·⁵. 독립 연구의 식 (2)·표 1은 FrodoPKE 이상 분포에 대한 **증명 가능한 상계** 2⁻²⁵²를 별도로 제시한다. [표 4][frodo] · [Barbosa 외 §5.5, 표 1][correct] | 유효 오차 `S′E + (E₂+F₂) − (E₁+F₁)S`에는 두 반올림 오차 F₁,F₂가 들어간다. 32차원 부호 블록이 보장 복호 반경을 벗어나면 원 메시지 복원이 보장되지 않는다. 정리 1 식 (9)로 계산한 **문헌 추정** 2⁻²⁶⁵·⁷⁴는 가우시안 근사와 블록 성분 독립 가정을 쓴다. 저자도 성분 간 의존을 명시한다. 동일 분포의 엄밀한 수치 상계는 **미확정**. [정리 1 직후 논의 및 표 4][scloud] |

**Scloud⁺의 두 번째 LWE 차원에는 확인할 차이가 있다.** 정의 8은 첫 인자를 비밀 차원, 둘째를 관측 수로 둔다. 알고리즘 5에서 S′의 한 행은 길이 1136이고, 균일 블록 게임에서 `[A | B]`의 열은 1120+11=1131개다. 그런데 정리 2의 두 번째 항은 `(m+m̄,n)` 즉 (1148,1120)으로 인쇄돼 있다. 이 차원이 실제 표본을 상계하는 환원을 확인하기 전까지 표 4의 값을 해당 게임의 구체 비용으로 채택할 수 없다. [Scloud⁺ 정의 8, 정리 2, 표 2][scloud]

## 3. 전송량과 측정 범위

바이트는 KEM 객체 단위이며 TLS·Spiral 프레임·서명은 제외한다.

| 후보·판본 | 공개키 B | 암호문 B | 공유 비밀 B | 근거 수준과 해석 |
|---|---:|---:|---:|---|
| DGH-RRT m₀=6, DGR2 연구 코덱 제안 | 44,936 | 16,136 | 미구현 | **재계산**. PK는 고정 단위행렬을 생략하고 `M` 9개와 `B` 108개 다항식을 저장한다. CT는 `3+3+36=42`개를 저장한다. 각각 8바이트 헤더와 다항식당 `256×12/8=384`바이트를 적용한다. 병합 문서는 행렬 차원의 근거다. [OW-PCA 후보 정의][ow] |
| 표준형 FrodoKEM-1344-SHAKE | 21,520 | 21,696 | 32 | **문헌값 + 구현 상수 확인**. ePrint 2025/1861 표 5와 Microsoft 참조 소스 `e1edeb3`의 API 상수가 일치한다. PK는 시드 16바이트, CT는 salt 64바이트를 포함한다. eFrodo의 CT는 21,632바이트다. [표 5][frodo] · [고정 C API][fh] |
| Scloud⁺-256 논문판 | 18,744 (표 6), 18,760 (알고리즘에서 재계산) | 16,916 | 32 | 표의 PK는 `1136×11×12/8`과 같다. 알고리즘 4·9의 PK는 여기에 공개 시드 16바이트를 더한다. CT는 `ceil((12×1120×10+12×11×7)/8)`와 일치한다. 논문판 실제 PK 전송 길이는 **미확정**. [알고리즘 4·9, 표 6][scloud] |
| Scloudplus-256 저자 참조 소스 `088920a` | 16,296 | 17,925 | 32 | **재계산**. m=n=1184, log₂q=10, m̄=12, n̄=11. 헤더식으로 `16+1184×11×10/8`, `ceil(12×1184×10/8)+ceil(12×11×10/8)`. 이 판본의 실제 직렬화, 정확성·구체 난이도는 **미확정**. 논문판의 DFR·속도와 결합할 수 없다. [고정 헤더][sh] |

| 자료 | 환경·표본 | 센 연산과 관측 |
|---|---|---|
| FrodoKEM-1344-SHAKE **문헌 실측** | i7-8700 3.2 GHz, Ubuntu 22.04.2, GCC 15.0.1, `-O3 -march=native`, Turbo off, 4-way SHAKE/AVX2 | 표 8의 keygen/encaps/decaps는 10,725/10,643/10,497 **천 cycles**. Spiral 워커·전송 제외. [§8 표 8][frodo] |
| Scloud⁺-256 논문판 **문헌 실측** | i9-10980XE 3.00 GHz, Fedora 33, GCC 7.2.0, `-O3 -march=native -lm`, HT·Turbo off. 1,000회 중앙값 | 표 5의 같은 KEM API는 3,564/3,738/3,884 **천 cycles**. 같은 논문의 Frodo 비교군(표 7–8)은 CT 21,632바이트 판본이다. 위 표준형 Frodo와의 동일 호스트 대조는 **미실행**. [§7, 부록 A][scloud] |

**내부 참고.** 5단계의 `PERFORMANCE_M6.ko.md`와 `evidence/m6-local/`은 Python 기초 암호의 준비·순방향·코덱·복원을 측정했다. 6단계의 `research/dgh_rrt_rai/COST_REVIEW.ko.md`와 `evidence/cost-review/`는 복원 전체와 가젯 구간의 영향을 구분했다. 이 로컬 관측은 DGH-RRT의 비용 범위를 설명하는 데만 사용했다. 실측 지연·불일치 수·속도 개선량을 인용하려면 해당 원본과 환경 기록이 필요하다. 두 논문은 서로 다른 호스트와 빌드의 C KEM API를 측정했다. 두 후보의 동일 환경 비교는 **미실행**이다.

## 4. 제공자 연결과 최소 판정 시험

아래 표는 논문의 KEM을 Spiral에 연결할 때 적용할 4단계 설계 요약이다. 공개 v0.1은 40바이트 헤더, 고정 SH·CK 길이, 서명·Finished, 일회성 KEM 비밀키를 정의한다. 새 후보가 들어가는 연구 프로파일에서는 길이 접두부와 선택된 프로파일에 따른 상한을 사용한다. 프레임 수치는 이 연구 설계의 예산이다. [공개 Spiral v0.1 §§3–5][proto]

| 변경 경계 | 최소 시험과 판정에 필요한 결과 |
|---|---|
| 등록·협상 | `(suite_id,kem_id,kem_revision)`에 표준형·파라미터·행렬 PRG·정규 형식을 고정한다. CH·SH 전체 제안과 선택, PK는 서명에 결합하고, CT를 포함한 트랜스크립트를 Finished에 결합한다. 미등록 선택, 개정 불일치, 강제 하향 선택은 키 사용 전에 종료한다. |
| 프레임·길이 예산 | SH 본문은 버전 2, 제안 개수 1, 제안당 6, 선택 6, 난수 32, 인증 키 ID 32, PK 길이 4, PK, 서명 64바이트를 합한다. Frodo의 제안 1개에서는 `141+6+21520=21667` B다. CK 본문은 CT 길이 4, CT, Finished 32바이트를 합한 `36+21696=21732` B다. 송수신 상한은 선택된 프로파일로 계산하고, 절단·후행 바이트·다른 튜플을 거부한다. Scloud⁺는 판본별 실제 패킹과 논문판의 패딩 비트를 확인한다. [Frodo PK·CT 상수][fh] |
| 제공자 계약·정확성 | `keygen → (pk,lease)`, `encaps → (ct,Secret32)`, `decaps_once → Secret32` 어댑터를 둔다. 동일 KAT로 참조 구현과 연동 빌드의 PK·CT·공유 비밀을 대조한다. 형식은 유효하되 재암호화가 불일치할 때 KEM의 대체 키와 상대 Finished 거부를 확인한다. 길이·RNG·자원 오류, 중복 호출, 취소에서 종료 및 키 회수를 확인한다. 포인터 기반 Frodo C API는 호출자가 버퍼 길이를 보장한다. [C API][fh] · [SHAKE-1344 KAT 실행기][kat] |
| 공정한 성능 측정 | 같은 호스트·코어·컴파일러·기능 플래그에서 워밍업 30회와 여러 키의 본측정 300회를 제안한다. 처음 호출(keygen 포함)과 준비된 키 재사용, keygen/encaps/decaps, PK·CT 바이트, 중앙값·p95를 기록한다. 단계별 시간과 할당량은 별도 실행에서 수집한다. 프로토콜 측정은 일회용 키를 사용하는 별도 루프백에서 TLS·서명·Finished·인증된 CLOSE까지 센다. |

**판정.** 먼저 표준형 FrodoKEM-1344-SHAKE의 고정 참조 KAT와 정확한 길이를 연구 제공자 경계에서 재현한다. 32바이트 반환과 표준형 wire를 처음부터 검증할 수 있고, 남은 불확실성을 QROM 수치 손실·실제 구현·통신 비용으로 구체화할 수 있기 때문이다. Scloud⁺는 같은 판본에서 분포·두 번째 환원의 차원·복호 실패 상계·실제 PK 길이가 연결되고, 동일 호스트에서 확인한 대역폭 또는 지연 절감이 서비스 예산에 중요할 때 우선순위를 재검토한다. 운영 채택에는 별도로 빌드별 구현 검증과 프로토콜 상호운용 근거가 필요하다.

[frodo]: https://opencryptology.org/2025/1861/versions/20260428T172000Z.pdf
[correct]: https://opencryptology.org/2025/1562/versions/20260428T172000Z.pdf
[scloud]: https://opencryptology.org/2024/1306/versions/20260428T172000Z.pdf
[fh]: https://github.com/microsoft/PQCrypto-LWEKE/blob/e1edeb3af1fae0d5727683bd2f5465280ec2437a/FrodoKEM/src/api_frodo1344.h
[kat]: https://github.com/microsoft/PQCrypto-LWEKE/blob/e1edeb3af1fae0d5727683bd2f5465280ec2437a/FrodoKEM/tests/PQCtestKAT_kem1344_shake.c
[sh]: https://github.com/scloudplus/scloudplus/blob/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation/Scloudplus-256/kem/parameters.h
[baseline]: https://github.com/1xvn/Spiral-KEM/commit/17ba24b4b3b0323053a31682395dda61706e6015
[ow]: https://github.com/1xvn/Spiral-KEM/blob/17ba24b4b3b0323053a31682395dda61706e6015/code/dgh_rrt/OW_PCA_REVIEW.ko.md#L5-L37
[ow-mod]: https://github.com/1xvn/Spiral-KEM/blob/17ba24b4b3b0323053a31682395dda61706e6015/code/dgh_rrt/OW_PCA_REVIEW.ko.md#L73-L77
[cca]: https://github.com/1xvn/Spiral-KEM/blob/17ba24b4b3b0323053a31682395dda61706e6015/code/dgh_rrt/IND_CCA_REVIEW.ko.md#L28-L86
[dgh-decoder]: https://github.com/1xvn/Spiral-KEM/blob/17ba24b4b3b0323053a31682395dda61706e6015/code/dgh_rrt/dgh_rrt.py#L159
[mlwe-91]: https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/PaperDefs/P01/PartTwo.lean#L463-L480
[mlwe-c]: https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/PaperDefs/P01/PartTwo.lean#L242-L272
[proto]: https://github.com/1xvn/Spiral-KEM/blob/17ba24b4b3b0323053a31682395dda61706e6015/protocol_v01/SPEC_v0.1.md#L95-L281
