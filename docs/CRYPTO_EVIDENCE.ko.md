# Spiral-KEM 후보의 암호 근거와 검토 질문

검토 대상은 [`0950ecb629a9da413b40e06450a16a626f4ead3c`](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)이다. 두 설계는 $n=256$, $q=3329$를 사용한다. 공통 환은 $R=\mathbb F_{3329}[X]/(X^{256}+1)$이다. **OPT2에서 확인한 것은 정상 복호의 충분조건이다. DGH-RRT에서 확인한 것은 특정 이상 모델의 이점 상계를 얻기 위한 조건이다.** 한쪽의 정확성이나 난이도 근거를 다른 쪽에 적용할 수 없다.

| 대상 | 확인한 명제 | 결론에 남은 조건 |
|---|---|---|
| [기본 OPT2](../code/opt2/CORRECTNESS.ko.md) · Python v0.3.1 및 대응 C, $k=2,\eta=1$ | 무손실 SKW1 프로필 6에서 공개키 808 B, 암호문 1,160 B. $W\le830$인 키는 정상 32 B 메시지를 모두 복원한다. | 고정 SHAKE256의 전체 실패율과 [구체 보안 강도](../code/opt2/LATTICE_COST_REVIEW.md)는 미확정이다. |
| [DGH-RRT `quotient-m6-shake256-v1`](../code/dgh_rrt/QUOTIENT_SHAKE256.ko.md) · 독립 Python 연구 구현 | $m_0=6$, 가젯 3블록, 길이 12, 클래스 768 B, 몫 암호문 15,744 B, 공유키 32 B. **기본값은 무계 표본화와 반경 416**이다. | 공개 벡터에서 바이트·키 일치를 확인했다. 이 프로필은 Spiral 채널의 기본 스위트 `0xF001`에 연결되지 않았다. |
| [같은 몫 KEM의 별도 실험](../code/dgh_rrt/check_quotient_radius.py#L118-L156) | **유계 표본화와 반경 475**를 함께 쓰면 아래 질의 예산에서 $a_{42}\le2^{-334}$가 목표 이점 $2^{-128}$에 충분하다. | $a_{42}$의 실제 상한과 고정 SHAKE256에 대한 환원은 미확정이다. 이 수치로 보안 등급을 부여할 수 없다. |

## 1. OPT2에서 한 키의 보장과 모집단 추정을 가르는 기준

정상적으로 생성한 키 쌍, 같은 파라미터와 메시지 규칙, 손실 없는 전송, 정상 연산, C에서는 미사용 키를 전제한다. [Python](../code/opt2/spiral_kem_toy_v031_opt2.py#L175-L248)과 [C](../native_research/spiral_native.c#L336-L370)는 $t=As+e$, $u=A^\top r+e_1$, $v=t^\top r+e_2+\mathrm{Encode}(m)$을 사용한다. $v-s^\top u$에서 행렬 항이 상쇄되어 $E=e^\top r-s^\top e_1+e_2$만 신호에 더해진다. 이 항등식에는 행렬의 균일성이 필요 없다.

메시지 실패는 $\hat m\ne m$, 공유키 불일치는 $K_{\rm dec}\ne K_{\rm enc}$이다. 메시지를 복원하면 같은 공개키와 메시지로 난수를 다시 유도해 같은 암호문을 얻는다. Python은 정규 16비트 직렬화, C는 SKW1 바이트로 재암호화를 비교한다. 두 표현 모두 단사이고 양쪽의 정상 키 유도에 쓰는 공개키·암호문 해시 입력은 같은 16비트 정규 형식이다. 따라서 공유키 불일치 확률은 메시지 실패 확률 이하이다. 메시지 실패 시 공유키가 반드시 다르다는 역방향은 가정하지 않는다. [인코딩](../code/opt2/COMPACT_WIRE_SPEC.md) · [Python 난수·키 유도](../code/opt2/spiral_kem_toy_v031_opt2.py#L419-L453) · [C 연산](../native_research/spiral_native.c#L223-L301)

| 근거의 종류 | 계산과 판정 |
|---|---|
| **독립 난수 모델의 상계** | $m$을 고정해도 $s,e,r,e_1,e_2$의 모든 계수가 독립 CBD₁이라고 가정한다. 한 출력 위치에서 1,024개 곱은 서로 겹치지 않는 입력 쌍을 쓰므로 $E_i+1025$의 생성함수는 $(1+6x+x^2)^{1024}(1+x)^2/2^{3074}$이다. 비트 0·1의 실패 질량을 각각 $p_0,p_1$이라 하면 $\log_2(256\max(p_0,p_1))\simeq-1855.062787$이다. 비트 간 독립은 쓰지 않는다. [유도와 별도 체르노프 상계](../code/opt2/DECRYPTION_FAILURE.md) · [정수 분자](../results/opt2_dfr_recheck.json) |
| **개별 키의 결정적 보장** | 중심은 0과 1664이며 잉여류 833–2496만 1로 읽는다. 가능한 정수 오차 범위 $[-1025,1025]$에서 성공 구간은 0에 $[-832,832]$, 1에 $[-831,832]$다. $W$를 $s,e$ 네 다항식의 비영 계수 수로 두면 각 계수가 위치당 한 번씩 나타나므로 $\lvert E_i\rvert\le W+1$. 따라서 $W\le830$은 모든 정상 난수에 충분하다. $W\ge831$은 판정이 남는 영역이다. [잔여류·경계 회귀](../code/opt2/test_recheck_failure.py) |
| **고정 SHAKE256의 모집단** | $\Pr[\hat m\ne m]\le\Pr_\sigma[W(\sigma)\ge831]$. [보존 시드](../results/key_weight/seeds.csv.gz) 2,995개를 다시 읽어 $W=457$–$584$, 문턱 이상 0건을 확인했다. 이 자료의 KEM 교환 수는 0회다. 균일 독립 복원추출일 때 무거운 키 비율의 단측 95% 신뢰상한은 $1-0.05^{1/2995}\simeq0.0009997444$다. [표본 설계](../code/opt2/KEY_WEIGHT.md) · [원본 요약](../results/key_weight/summary.json) |

[표본 계획](https://github.com/1xvn/Spiral-KEM/commit/9312a32cda6495498ed68cc1d849baa1af9daf70)과 [보존 커밋](https://github.com/1xvn/Spiral-KEM/commit/47d43e4a73cfb32e923cad451cda7a5576f7340b)은 구별한다. 수집 당시 HEAD는 미기록이며 후보의 OPT2 소스 SHA-256은 요약과 일치한다. 고정 함수에 독립 균일 32 B 행렬 시드·비밀 시드·메시지를 넣으면 복호 실패율은 $2^{-768}$의 정수배다. 대체 시드는 복호에 관여하지 않는다. 따라서 이 모집단에 $2^{-1855}$ 상계를 증명하면 즉시 전 입력 무실패가 따라온다. 보존 표본은 그 결론을 뒷받침하기에 부족하다.

## 2. DGH-RRT에서 정확히 어떤 문제가 어려워야 하는가

$C_i$는 멱기저 계수마다 독립 공정 비트 $i$개의 합에서 새 $i$개의 합을 빼는 CBD 법칙, $U_9$는 계수마다 독립인 균일 정수 $-4,\ldots,4$의 법칙이다. 다음 게임마다 **하나의** 균일 행렬 $A$와 독립 비밀 $s$, 독립 오차 $e$를 뽑는다. 구별 이점은 $(A,As+e)$와 $(A,u)$에서 1을 출력할 확률 차이의 절댓값이다. $u$는 독립 균일 벡터다.

| 이점 | 행렬 | 같은 표본의 모든 행이 공유하는 비밀 | 행별 오차 | 쓰임 |
|---|---|---|---|---|
| $\epsilon_{\rm key}$ | $3\times3$ | $C_2^3$ | $C_2^3$ | 공개키의 36개 열 중 하나를 교체 |
| $\epsilon_2$ | $39\times2$ | $C_1^2$ | $C_1^3\times U_9^{36}$ | 교체 후 원래 클래스의 복원 성공을 판정 |
| $a_{42}$ | $42\times2$ | 균일 $R^2$ | $C_1^6\times U_9^{36}$ | 위 두 구별자를 각각 실행할 자원에서 공통으로 가정하는 상한 |

[공통 환원 #50 · `048260a`](https://github.com/1xvn/Spiral-KEM/blob/048260a706dac836173058742f9a1a75d0c58542/code/dgh_rrt/QUOTIENT_MLWE42.ko.md)의 방향은 42행 도전을 받아 목표 구별자에게 줄 표본을 만드는 것이다.

* 공개키 경로는 앞 6행만 취하고 새 균일 열 $c$와 독립 균일 좌표 $v$를 뽑아 응답에 $cv$와 새 $C_1^6$ 오차를 더한다. 여섯 행에서 같은 $v$를 사용한다. 비밀의 랭크는 3이 되고 두 독립 CBD₁의 합은 CBD₂다. 균일 대조는 이 평행이동 아래 균일하다.
* 클래스 경로는 첫 행을 버려 5개 CBD₁ 행과 36개 $U_9$ 행을 남긴다. 앞 2행을 피벗으로 쓰면 39행의 혼합 오차가 남는다.

각 경로에서 위 $d$행(각각 3행, 2행)을 $P_0$, 아래 행을 $D$로 쓰자. $P_0$가 가역이면 $W'=-DP_0^{-1}$는 조건부 균일이고, 변환한 응답 $b_{\rm low}+W'b_{\rm top}$은 실제 쪽에서 $W'e_{\rm top}+e_{\rm low}$, 대조 쪽에서 독립 균일이다. 비가역이면 두 쪽이 동일하게 중단한다. 환은 크기가 $q^2$인 체 128개의 곱이므로 균일 피벗이 모든 성분에서 가역일 확률과 총 손실은

$$
\gamma_d=\left[\prod_{i=1}^d(1-q^{-2i})\right]^{128},\qquad
\Sigma=36\epsilon_{\rm key}+\epsilon_2
\le L_{42}a_{42},\qquad L_{42}=36/\gamma_3+1/\gamma_2\simeq37.00042735.
$$

조건부로 정확한 표본을 주므로 구별 차이는 각 피벗의 가역 확률만큼 줄어든다. 따라서 $\epsilon_{\rm key}\le a_{42}/\gamma_3$, $\epsilon_2\le a_{42}/\gamma_2$이다. 두 성공 확률을 곱할 필요가 없다. 이상 균일 추출과 피벗 역산을 별도로 두면 전처리의 환 곱은 각각 72회·240회다. $a_{42}$는 각 경로의 전처리, 36열 중 최악의 모의 또는 클래스 검사, 뒤의 양자 추출·가역 계산까지 합한 비용 중 큰 쪽을 시간·고전 공간·큐비트별로 포함해야 한다. [분포와 피벗 검산](../code/dgh_rrt/evidence/quotient_mlwe42/check.json)

### CRT와 문헌에서 확인한 한계

[CRT 검토 #51 · `dcfdff4`](https://github.com/1xvn/Spiral-KEM/blob/dcfdff4e26611ec98cc642427a44fe0c492c6993/code/dgh_rrt/MLWE42_CRT_REVIEW.ko.md)에서 $q=3329$는 512를 법으로 위수가 2다. $r_j=17^j$인 홀수 $j=1,3,\ldots,255$에 대해 $X^{256}+1=\prod_j(X^2-r_j)$이고 각 인수가 기약이다. 중국인의 나머지 정리(CRT)의 전단사로 균일 행렬·균일 비밀·균일 대조는 성분별 독립이다. 각 오차 다항식은 성분마다 **같은 계수열**을 쓴다.

$$
E_j=\sum_{i=0}^{127} c_{2i}r_j^i+t_j\sum_{i=0}^{127}c_{2i+1}r_j^i,\qquad t_j^2=r_j .
$$

한 성분의 두 합은 짝·홀 입력이 분리된다. 성분 전체를 독립으로 대체할 수는 없다. 예컨대 [축소 검산](../code/dgh_rrt/evidence/mlwe42_crt/check.json)의 $\mathbb F_{13}[X]/(X^4+1)$에서 CBD₁의 성분쌍 $(0,1)$은 결합확률 0, 주변확률의 곱은 $1/512$이다. 본 크기에서도 한 행의 지지 크기 $3^{256}$ 또는 $9^{256}$와 각 성분의 최대 질량으로 [독립 곱과의 차이](../code/dgh_rrt/MLWE42_CRT_REVIEW.ko.md#L46-L75)에 대한 총변동거리 하한을 얻는다. CBD₁은 $1-2^{-2589}$, 균일 9값은 $1-2^{-2183}$보다 크다. 이 차이는 숨은 오차의 분포에 관한 값이다. 공개 표본의 구별 이점에는 같은 하한을 줄 수 없다.

[Peikert–Regev–Stephens-Davidowitz, 정리 6.2·따름정리 7.3](https://web.eecs.umich.edu/~cpeikert/pubs/rlwe-anyring.pdf#page=24)과 [Peikert–Pepin, 정리 6.1·따름정리 6.2](https://web.eecs.umich.edu/~cpeikert/pubs/structured-lwe.pdf#page=30)는 부분 분해와 차수 512의 랭크 1에서 차수 256의 랭크 2로 가는 42표본 경로를 허용한다. **처음 어긋나는 전제는 오차 법칙이다.** 전자는 점근적 폭 조건을 두고 후자의 구형 가우스 경우에는 매 행에 같은 연속 가우스가 온다. 공통 반올림을 해도 행 교환 대칭이 남는다. 목표에서 앞 6행만 삼진 지지에 속할 확률은 $(1-3^{-256})^{36}$, 교환 대칭인 법칙에서는 최대 $1/\binom{42}{6}$이다. [별도의 짝·홀 이산 확장](../code/dgh_rrt/MLWE42_CRT_REVIEW.ko.md#L139-L166)은 $a_{42}\le a_{\rm ext}$를 주지만 그 출발 가정의 유한 이점도 미확정이다.

## 3. 클래스 복원에서 단일키 KEM 구별까지

### 어느 암호문과 성공 사건을 쓰는가

[42좌표 기초 게임](../code/dgh_rrt/OW_PCA_REVIEW.ko.md)에서 $A_0=[I_3\mid M]$, $T=[T_e;T_s]\in R^{6\times36}$, $G=I_3\otimes(2^0,2^1,\ldots,2^{11})$로 둔다. $P=[A_0\mid G-A_0T]$와 $C=P^\top(\alpha,h)^\top+(e_I,e_M,e_1)$를 쓴다. $M$은 균일 $3\times3$ 행렬이다. $(\alpha,h)$는 균일 $R\times R^2$이고 $T$와 오차는 각각 $C_2^{6\times36}$, $C_1^3\times C_1^3\times U_9^{36}$에서 독립 추출한다.

1. $M$을 고정하면 $T$의 열들은 조건부 독립이다. 도전 열을 해당 가젯 열에서 빼고, 나머지 실제 열은 같은 $M$과 새 난수로, 교체한 열은 균일하게 만든다. 36개 인접 게임의 차이를 더해 $36\epsilon_{\rm key}$를 쓴다.
2. 교체 후 $P=[I_3\mid J]$, $C=(u,v)$라 놓으면 $u=(\alpha,h)^\top+e_I$는 오차와 독립 균일이고 $v-J^\top u=J^\top(-e_I)+(e_M,e_1)$이다. 첫 비밀 좌표와 그 열을 직접 뽑으면 나머지가 39행 게임이다. 복원 후보에서 $u$의 뒤 두 좌표를 빼고 비밀·잔차의 지지를 검사한다. 실제 정답은 반드시 통과한다. 균일 표본에서 해가 하나라도 존재할 확률은 지지 크기의 합집합 상계 $\nu=3^{77\cdot256}/3329^{39\cdot256}$ 이하다. 따라서 **균일하게 뽑은 원래 클래스**의 복원 확률은 $p_{\rm cls}\le\Sigma+\nu$다. 이 명제는 선택한 두 클래스의 IND-CPA를 보장하지 않는다.
3. [몫 게임 #41 · `7fc0728`](https://github.com/1xvn/Spiral-KEM/blob/7fc0728ecb19e4480866272f82289a51a8201b3f/code/dgh_rrt/QUOTIENT_QROM_IND_CCA.ko.md)에서 $f=P^\top(1,0,0)^\top=(1,f_*)$, $X=\rho C=C_*-f_* C_{[1]}$이다. 여기서 $C_{[1]}$은 관측의 첫 좌표다. $\rho f=0$이므로 대표 난수 $\alpha$를 생략해도 된다. 기초 도전을 투영해 같은 $h$를 채점한다. 반대로 $(0,X)+f\alpha'$에 새 균일 $\alpha'$를 쓰면 확률적 표본의 결합법칙을 회복한다. 결정화 후에는 임의 리프트로 같은 해시나 재암호화 바이트를 복원할 수 없다.

복호자는 $S=[T;I_{36}]$로 $S^\top(0,X)^\top$를 계산한다. $PS=G$이므로 첫 좌표를 0으로 바꾸는 리프트 차이는 첫 가젯 블록에만 남는다. 뒤 두 블록에서 클래스 신호와 유효 오차를 읽는다. [복호식과 호환 조건](../code/dgh_rrt/HOMOLOGY_QUOTIENT_TRAPDOOR.ko.md)

**OW-PCA의 역할.** [Hofheinz–Hövelmanns–Kiltz(HHK), 정오표와 정리 3.1·3.4·4.4](https://opencryptology.org/2017/604/versions/20260829T052201Z.pdf)에서 실제 복호 출력과의 일치를 채점하면 원래 클래스 복원 상계에 복호 실패 $\delta$를 더할 수 있다. 평문 확인은 결정화·재암호화 검사까지 거친 복호값이 지정한 클래스와 같은지 한 비트로 답한다. $q_F$회 해시, $q_P$회 고전 평문 확인, 별도 유효성 질의 0회에서 $p=\Sigma+\nu$, $l=q_F+q_P$라 두면 다음 두 식을 얻는다. $\delta$는 그 기초 암호의 실패 항이다. $N=3329^{512}$는 클래스 수다.

| 경로 | OW-PCA 성공 상계 |
|---|---|
| 고전 ROM, 정리 3.1 | $l\delta+(l+1)(p+\delta)$ |
| 양자 $F$와 고전 평문 확인, 정리 4.4 | $8(l+1)^2\delta+(1+2q_F)\sqrt{p+\delta}$ |

정리 3.4의 고전 IND-CCA 경로는 $q_H/N$을 더한다. 아래 QROM 계산은 **원래 클래스의 OW-CPA에서 직접 출발**한다. 두 경로의 손실을 중복 적용하지 않는다.

### 몫 KEM의 조건부 QROM 상계

공개키 하나에서 상대는 일관된 독립 랜덤 오라클 $F,H$에 양자로 질의하고 도전 암호문을 제외한 역캡슐화에는 고전적으로 질의한다. 도전 하나에 대해 실제 키와 독립 균일 키 중 어느 쪽을 받았는지 맞히면 승리한다. 가공된 $F(h)$는 클래스별로 대표 좌표, CBD₁ 매핑 전의 공정 비트, 9값 오차의 독립 표본을 고정한다. $N=3329^{512}$이다. [Bindel 등, 정리 2 증명 pp. 11–13](https://opencryptology.org/2019/590/versions/20200417T103614Z.pdf#page=11)의 게임을 정규 몫 바이트 $x$ 위에서 읽는다. [정의 12](https://opencryptology.org/2019/590/versions/20200417T103614Z.pdf#page=21)의 $a=\lvert\Pr[\mathrm{win}]-1/2\rvert$와 여기서 쓰는 $A_2=2a$를 구분한다. $Q_i,D_i$는 각 환원의 오라클 질의 수와 깊이의 상한, $d$는 고전 역캡슐화 질의 상한이다.

| 전환 | 필요한 사실과 손실 |
|---|---|
| 기초 도전 → $F(h)$로 결정화 | 도전 클래스에서 오라클을 재설정하고 질의 주소를 추출하는 O2H(one-way to hiding)로 결정적 복원 성공률 $\eta$에 $\sqrt\eta\le(1+2Q_1)\sqrt p$를 얻는다. 서로 다른 두 클래스에서 한쪽 난수 전부와 다른 쪽 앞 오차를 고정해도 뒤 9,216개 독립 좌표가 남는다. 투영 후에도 각 좌표에서 일치할 값은 최대 하나다. 전역 충돌 상계는 $\iota=\binom N2/9^{9216}$이다. |
| 게임 0 → 1 | 독립 균일 비밀 클래스 $z$로 만든 대체 함수 $H(z,x)$를 독립 랜덤 함수로 바꾼다. 따름정리 1의 구별 손실은 $2\sqrt{D_3 Q_3/N}$ 이하다. |
| 1 → 2 → 3 → 4 | 충돌 또는 질의한 이미지의 복호 실패에서 점수 1/2을 주고, 유효한 쌍의 $H$를 대체 함수에 맞춘 뒤 모든 허용 질의에 그 함수로 답한다. 실패 암호문 탐색(FFC)은 제출 목록에 실제 결정화 이미지이면서 원래 클래스로 복호되지 않는 항목이 있는 사건이다. 보조정리 6의 상계는 $\phi=((4D_2+1)\delta_B+\sqrt{3\iota})(Q_2+d)+\iota$다. |
| 4 → 5 → 추출 | 도전 키를 균일하게 주고 도전 원상에 해당하는 해시를 재설정한다. 양면 O2H와 [p. 13의 중간식](https://opencryptology.org/2019/590/versions/20200417T103614Z.pdf#page=13)에서 $a\le\sqrt\eta+(\phi+\iota)/2+2\sqrt{D_3Q_3/N}$를 쓴다. |

[보조정리 6의 증명 마지막 부분, p. 28](https://opencryptology.org/2019/590/versions/20200417T103614Z.pdf#page=28)은 부등호 방향에 주의해야 한다. 두 원상 모두 잘못 복호되는 사건은 충돌 사건의 부분집합이다. 그 조건부 확률을 $\epsilon'$라 하면 $\mathbb E\epsilon'\le\iota$이고 오목성으로 $\mathbb E\sqrt{\epsilon'}\le\sqrt{\mathbb E\epsilon'}$이다. 인쇄된 두 부등호를 이 방향으로 읽어야 위 상계가 나온다.

[복호 반경 분석](../code/dgh_rrt/QUOTIENT_DECODER_RADIUS.ko.md)에서 $\delta_B=\mathbb E_{\rm key}\max_h\Pr_{\rm coins}[\mathrm{Dec}_{0,B}\ne h]$는 결정화 **전**의 확률이다. $6B<3329$, $2B<2^{11}$이면 역순 구간 판정이 유일하고, 실패는 $T^\top(e_I,e_M)^\top+e_1$의 뒤 24개 다항식 중 중심 계수 절댓값이 하나라도 $B$를 넘는 사건과 동치다. 키를 고정해도 그 확률은 클래스에 무관하다. 따라서 키와 난수를 평균한 한 위치의 모듈러 꼬리에 6,144를 곱한 합집합 상계 $U_B$가 유효하다. 한 위치의 정수합은 독립인 CBD₂·CBD₁ 곱 1,536개와 균일 9값 하나이므로 아래 검산의 공통 분모가 $9\cdot 32^{1536}$이다. 위치 간 독립은 요구하지 않는다. FFC에는 질의 손실이 별도로 든다.

### 바이트 구현과 이상 오라클 사이

[Python 참조 구현](../code/dgh_rrt/quotient_shake256.py)과 [공개 벡터](../code/dgh_rrt/evidence/quotient_shake256/check.json)는 다음 대응을 확인하는 자료다.

* 계수는 다항식·차수 순으로 0–3328만 허용하고 하위 비트부터 12비트씩 채운다. `Spiral-KEM/DGH-RRT-m6/v1/F\x00`와 `Spiral-KEM/DGH-RRT-m6/v1/H\x00`의 끝은 각각 NUL 한 바이트다. $F$ 입력은 태그와 클래스(합계 795 B), $H$ 입력은 태그와 클래스와 수신한 정규 $x$(합계 16,539 B)다. $H$ 출력은 32 B다.
* $F$의 처음 384 B는 낮은 비트쌍부터 첫 비트에서 둘째 비트를 뺀다. 다음 바이트부터 252–255는 건너뛰고 수락값의 9에 대한 나머지에서 4를 뺀다. 각 값의 원상은 28개다. 이상 독립 스트림에서 수락 위치를 고정해도 값은 독립 균일하다. [유계 옵션](../code/dgh_rrt/QUOTIENT_BOUNDED_XOF.ko.md)은 뒤 9,644 B 안에 9,216개를 요구한다. 이상 모델의 [입력당 소진 확률](../code/dgh_rrt/evidence/quotient_bounded/check.json)은 $p_L=\Pr[\mathrm{Bin}(9644,63/64)<9216]\simeq 4.2265\times10^{-78}$이다.
* 형식 오류는 해시 전에 거부한다. 유계 캡슐화 소진은 `None`이다. 원시 오라클 게임에서는 도전을 한 번만 시도하며 소진되면 기대 점수 1/2로 종료한다. 정규 입력의 기초 거부·재암호화 소진·바이트 불일치는 $H(z,x)$로, 재암호화 일치는 $H(\hat h,x)$로 간다. [공개 시험](../code/dgh_rrt/check_quotient_shake256.py)에서 정상 벡터는 9,737 B를 소비했고 137 B를 건너뛰었다. 같은 입력을 재사용하는 결정적 SHAKE256에 이상 스트림의 독립성이 증명된 것은 아니다.

[원시 접두어 모의](../code/dgh_rrt/QUOTIENT_RAW_PREFIX_QROM.ko.md)와 [다항식 상계](../code/dgh_rrt/QUOTIENT_RAW_PREFIX_POLYNOMIAL.ko.md)를 적용한다. $(r,t,d)$는 직접 질의한 원시 10,028 B 접두어, $H$, 고전 역캡슐화 횟수의 상한이다. 각 주소의 성공 행과 교체 행을 먼저 뽑고 그 두 행과 독립인 표지를 주소마다 한 번만 뽑는다. 반복 질의는 같은 행을 읽는다. 소진 행의 밀도는 $p_L$, 두 보조 시도가 모두 실패하는 행의 밀도는 $p_L^2$이다. 표지에 접근하는 슬롯 수가 $T$면 진폭의 차수가 최대 $T$이므로 제곱한 뒤 평균한 승률은 밀도에 대해 차수 최대 $2T$인 다항식이다. 마르코프 부등식과 두 배 척도로 각 밀도 $\theta$에 $8T^2\theta$를 쓴다. 첫 전환은 도전·재암호화의 계산과 역계산을 포함해 $T_R=r+2(d+1)$, 둘째는 직접 질의 $r$만 센다.

원시 질의 하나를 모의할 때 가공된 $F$를 두 번 쓴다. 두 버전의 $H$ 모의, 도전 생성, 정상 응답 비용을 포함한 [직렬 예산](../code/dgh_rrt/QUOTIENT_QROM_IND_CCA.ko.md#L81-L89)은 $Q_1=2r+4t$, $Q_2=2r+2t+1$, $Q_3=t+d+1$, 깊이 $D_i\le Q_i$다. $K=2(1+2Q_1)$로 두면

$$
\begin{aligned}
C_B&=((4Q_2+1)U_B+\sqrt{3\iota})(Q_2+d)+4Q_3/3329^{256}+2\iota\\
&\quad+8T_R^2p_L+8r^2p_L^2,\\
A_2&\le\min\{1,K\sqrt{\Sigma+\nu}+C_B\}.
\end{aligned}
$$

[이상 순열로의 확장](../code/dgh_rrt/QUOTIENT_IDEAL_SPONGE.ko.md)은 [Alagic 등, v2 정리 7.22](https://arxiv.org/pdf/2504.16887v2#page=71)의 숨은 상수와 시뮬레이터의 추가 질의·시간·공간을 요구한다. 아래 값은 원시 이상 XOF에 한정한다. 고정 Keccak 순열의 성질과 실제 구현의 부채널은 이 게임 바깥에 있다.

## 4. 수치로 확인할 수 있는 경계

$(r,t,d)=(2^{32},2^{20},2^{20})$이면 $K=34\,376\,515\,586$이다. [반경 139개의 정수 분자](../code/dgh_rrt/evidence/quotient_radius/sweep.tsv)와 [판정 원본](../code/dgh_rrt/evidence/quotient_radius/check.json)을 재계산했다. 세 행 모두 같은 **유계** 실험에서 복호 반경만 바꾼다.

| 반경 $B$ | $U_B$ 근삿값 | $C_B/2^{-129}$ | 목표 $2^{-128}$에 대한 판정 |
|---:|---:|---:|---|
| 416 | $7.27184\times10^{-46}$ | $1.46157\times10^{14}$ | 가산항만으로 목표 초과 |
| 474 | $8.91686\times10^{-60}$ | 1.792199 | 절반 배분은 초과하나 $\Sigma\le2^{-333}$이면 충분 |
| 475 | $4.96481\times10^{-60}$ | 0.997877 | 가산항을 목표 절반 이하로 만드는 첫 반경. $\Sigma\le2^{-328}$이면 충분 |

**공통 가정까지 합친 교차 검산.** 중간 예산으로 반올림하지 않고 $\Sigma=L_{42}\,2^{-j}$를 직접 대입했다. $B=475$에서 $K\sqrt{\Sigma+\nu}+C_B$를 목표 $2^{-128}$로 나눈 비율은 다음 구간에 든다.

| 가정한 $a_{42}$ 상한 | 목표 대비 상계의 비율 | 판정 |
|---|---:|---|
| $2^{-334}$ | $[0.879298828,0.879298829)$ | 충분 |
| $2^{-333}$ | $[1.036849300,1.036849301)$ | 이 환원식으로 인증 불가 |

두 번째 행에서는 계산한 상계가 목표를 넘는다. 실제 상대가 목표 이점을 달성한다는 결론은 나오지 않는다. 첫 번째 행도 모의 비용을 포함한 자원이 조건이다. 예를 들어 원시 접두어 모의에서 최대 $2r$개 주소의 값이 서로 독립이도록 두 꼬리를 만드는 표의 한 구성은 계수 시드만 $2^{33}\cdot154304$비트(150.6875 TiB)를 쓴다. 이 크기는 [그 구성](../code/dgh_rrt/QUOTIENT_RAW_PREFIX_QROM.ko.md#L48-L54)에 한정된다.

<details>
<summary>비율을 독립 계산하는 Python 3 코드와 출력</summary>

아래 재현 절차로 만든 후보 작업 트리 루트에서 이 코드를 `python3 -B`로 실행한다. 표의 반경 475 분자만 읽는다. 두 제곱근을 각각 폭 $1/2^{384}$의 구간으로 감싸고 나머지는 유리수로 계산한다. 출력은 $j$와 비율의 하단·배타적 상단을 $10^9$배 한 정수다.

```python
from fractions import Fraction as F
from math import comb, isqrt, prod

q, n, L = 3329, 256, 9644
r, t, d = 2**32, 2**20, 2**20
Q1, Q2, Q3 = 2*r+4*t, 2*r+2*t+1, t+d+1
N, K, T = q**(2*n), 2*(1+2*Q1), r+2*(d+1)
nu = F(3**(77*n), q**(39*n))
iota = F(comb(N, 2), 9**9216)
p = 1 - F(sum(comb(L,j)*63**(L-j) for j in range(L-9216+1)), 64**L)
def gamma(k):
    return prod(1-F(1, q**(2*i)) for i in range(1,k+1))**128

loss = 36/gamma(3) + 1/gamma(2)
# U475 from the stored numerator. Recompute all other terms.
with open("code/dgh_rrt/evidence/quotient_radius/sweep.tsv") as rows:
    count, = [int(row.split()[1]) for row in rows if row.startswith("475\t")]
U = F(6144*count, 9*32**1536)
C = (4*Q2+1)*U*(Q2+d) + F(4*Q3,q**256) + 2*iota + 8*T*T*p + 8*r*r*p*p
D = 2**384
def root(x):
    return F(isqrt(x.numerator * D**2 // x.denominator), D)

for j in (334, 333):
    lo = 2**128 * (C + (Q2+d)*root(3*iota) + K*root(loss/2**j + nu))
    hi = lo + F(2**128 * (Q2+d+K), D)
    print(j, int(lo*10**9), int(hi*10**9)+1)
```

```text
334 879298828 879298829
333 1036849300 1036849301
```

</details>

## 5. 재현 범위

깨끗한 후보 체크아웃에서 Debian 13 x86-64, CPython 3.12.14, OpenSSL 3.5.7로 실행했다. OPT2 복호 4건과 키 무게 4건이 통과했고 JSON 11개, 암호문 1개, 반경 표 1개가 보존본과 각각 바이트 일치했다. 위 비율 계산과 아래 명령은 모두 종료 코드 0이다. OPT2 C는 소스와 [`dcfdff4`의 기존 대조 기록](../code/opt2/evidence/opt2-verify-dcfdff4.txt)을 읽었다. 이번 재현에 신규 키 모집단 추출, C 재빌드, 양자 회로 실행은 포함하지 않았다.

<details>
<summary>보존 결과와 대조하는 Bash 명령</summary>

해당 커밋의 이력이 있는 저장소 루트에서 실행한다. 아래 명령은 새 작업 트리에 후보를 고정한다. 새 임시 폴더 경로를 출력하고 첫 오류에서 멈춘다. 결과는 [OPT2 실패 계산](../results/opt2_dfr_recheck.json)·[키 무게](../results/key_weight/summary.json)와 [DGH-RRT 검산 자료](../code/dgh_rrt/evidence)에서 확인할 수 있다.

```bash
set -eu
work=$(mktemp -d)
git worktree add --detach "$work/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
cd "$work/src"
test "$(git rev-parse HEAD)" = 0950ecb629a9da413b40e06450a16a626f4ead3c
out=$(mktemp -d)
echo "$out"
d=code/dgh_rrt
python3 -B -m unittest discover -s code/opt2 -p test_recheck_failure.py -v
python3 -B -m unittest discover -s code/opt2 -p test_key_weight.py -v
python3 -B code/opt2/recheck_failure.py > "$out/dfr.json"
cmp "$out/dfr.json" results/opt2_dfr_recheck.json
python3 -B code/opt2/key_weight.py review results/key_weight/seeds.csv.gz > "$out/weight.json"
cmp "$out/weight.json" results/key_weight/summary.json
for name in quotient_qrom quotient_bounded raw_prefix_qrom prefix_polynomial quotient_mlwe42 mlwe42_crt; do
  python3 -B "$d/check_$name.py" > "$out/$name.json"
  cmp "$out/$name.json" "$d/evidence/$name/check.json"
done
python3 -B "$d/check_quotient_shake256.py" --emit "$out/vector" > "$out/shake.json"
cmp "$out/shake.json" "$d/evidence/quotient_shake256/check.json"
cmp "$out/vector/ciphertext.bin" "$d/evidence/quotient_shake256/ciphertext.bin"
python3 -B "$d/check_quotient_radius.py" --sweep "$out/sweep.tsv" > "$out/radius.json"
cmp "$out/radius.json" "$d/evidence/quotient_radius/check.json"
cmp "$out/sweep.tsv" "$d/evidence/quotient_radius/sweep.tsv"
python3 -B "$d/check_quotient_sponge_cost.py" > "$out/sponge.json"
cmp "$out/sponge.json" "$d/evidence/quotient_sponge/cost.json"
```

</details>

## 독립 암호 검토자에게 묻는 세 가지

1. **OPT2** — 고정 SHAKE256의 32 B 비밀 시드 전체에서 $W\ge831$의 비율을 표본 신뢰구간보다 강하게 상계할 수 있는가? 그 영역에서 같은 키와 메시지가 정하는 암호화 난수의 의존성을 어떻게 반영할 것인가?
2. **Module-LWE** — 부분 분해 $q=3329$에서 공통 비밀과 균일 대조를 보존하며 42행의 서로 다른 이산 오차로 옮기는 결정형 환원이 있는가? 그 통계 손실과 양자 시간·공간을 포함해 $a_{42}\le2^{-334}$를 정당화할 수 있는가?
3. **몫 KEM** — FFC 비교 게임에서 제출 목록의 실패 여부를 원래 $F$로 채점하고 p. 28의 기대값 부등호를 바로잡으면 같은 손실이 남는가? 두 해시 모의와 역계산의 질의·공간을 모두 반영한 뒤, 고정 SHAKE256까지 이전하려면 어떤 추가 가정이 필요한가?
