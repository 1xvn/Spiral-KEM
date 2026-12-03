# 공개 경계 마스크를 더한 표본에서의 호몰로지류 복원

검토 기준은 `main`의 `1cec1e7b74d36ad87d61846c1aa6e501cc79460b`이다. 질문은 공개 관측에서 출력 경계를 지웠을 때 **원래 뽑은 입력 클래스의 복원 성공률**이 보존되는가이다. 투영은 항상 한 방향의 알고리즘 변환을 준다. 반대 방향의 정확한 모의에는 버린 좌표와 목표 클래스의 결합분포가 중요하다.

## 1. 기존 식과 제안식

저장소의 프로토타입은 $R=\mathbb F_{3329}[x]/(x^{256}+1)$, $\mathfrak b=D_{\rm int}=\mathbb Z[\zeta_{512}]$, $\Psi=I$를 사용한다. 사슬 가군을 각각 모듈로 $q$로 줄이면 순환은 $(a,b,c,0)$, 입력 경계는 $(t,0,0,0)$, 클래스 좌표는 $(b,c)$다. `secret_from_cycle`은 정수 순환에 **입력** 경계를 더한 뒤 축소한다. 기존 순방향 식은 $C=A_{\rm pk}^{\mathsf T}s+(e_0,e_1)$, $A_{\rm pk}=[A_0\mid G-A_0T]$이다. 트랩도어 $S=[T;I]$로 $S^{\mathsf T}C$를 계산하고 가젯 복호로 $s$를 얻은 뒤 마지막 두 좌표를 반환한다. 이 구현의 $w$와 아래 제안식의 출력 마스크용 $w$는 서로 다른 공간에 속한다. 저장소의 단항식 실험은 $m_0=4$이고, §4의 $m_0=6$은 OW-PCA 문서가 지정한 독립 샘플링 모델이다. [사슬과 클래스](https://github.com/1xvn/Spiral-KEM/blob/1cec1e7b74d36ad87d61846c1aa6e501cc79460b/code/dgh_rrt/dgh_rrt.py#L19-L57) · [행렬 구성과 순방향](https://github.com/1xvn/Spiral-KEM/blob/1cec1e7b74d36ad87d61846c1aa6e501cc79460b/code/dgh_rrt/dgh_rrt.py#L115-L152) · [복원](https://github.com/1xvn/Spiral-KEM/blob/1cec1e7b74d36ad87d61846c1aa6e501cc79460b/code/dgh_rrt/dgh_rrt.py#L188-L198) · [실험 분포](https://github.com/1xvn/Spiral-KEM/blob/1cec1e7b74d36ad87d61846c1aa6e501cc79460b/code/dgh_rrt/README.ko.md)

**제안식**은 유한 가군에서 $Y=Az+Dw+e\pmod q$이다. 환과 모든 좌표 표현을 공개 매개변수 $p$에 넣는다. 입력 사슬 $U_2\xrightarrow{\partial_2}U_1\xrightarrow{\partial_1}U_0$에서 $\partial_1\partial_2=0$이며, $Z=\ker\partial_1$, $B_{\rm in}=\operatorname{im}\partial_2\subseteq Z$, $H=Z/B_{\rm in}$이다. 관측 가군은 $V$, 출력 경계 사상은 $D:L\to V$, 출력 경계 부분가군은 $B_{\rm out}=D(L)$이다. 출력 경계가 입력 경계의 상과 같아야 한다는 조건은 두지 않는다.

| 기호 | 자료형과 역할 | 공개 여부와 샘플링 |
|---|---|---|
| $p,A,D$ | 사슬과 가군의 표현, 선형 사상 $A:Z\to V$, $D:L\to V$ | 공개. 제안의 파라미터 생성법과 $A,D$의 결합분포는 미정 |
| $h=[z]$ | $H$의 원소, 정답 | 비공개. $h\sim\pi_p$의 구체 법칙은 미정 |
| $z$ | $Z$의 대표원 | 비공개. $h$를 뽑은 뒤 해당 섬유에서 $z\sim K_p(\cdot\mid h)$. 구체 법칙 미정 |
| $w,Dw$ | $w\in L$, 마스크 $Dw\in B_{\rm out}$ | 비공개. 구체 법칙 미정. §2의 역방향 정리에서만 조건부 균일·독립을 둔다 |
| $e$ | $V$의 가산 오차 | 비공개. $(w,e)\mid(p,z)$의 결합법칙, 좌표별 분포와 의존성은 미정 |
| $Y$ | $V$의 관측 | 공개. 투영 게임에서는 $X=\rho(Y)$만 공개 |

**단일 표본 게임.** 도전자가 위 순서로 추출한다. 알고리즘이 $(p,Y)$ 또는 $(p,X)$를 받고 $\hat h$를 출력한다. 성공은 $\hat h=h$이며 확률에는 파라미터, 표본, 알고리즘의 난수가 모두 들어간다. 클래스의 공개 정규 표현 또는 동치 판정법을 정해야 채점할 수 있다. 트랩도어, 평문 확인·복호 오라클은 주지 않는다. 여러 표본의 난수나 마스크 재사용은 이 게임 밖이다.

## 2. 투영이 보존하는 것과 양방향 모의

$\rho:V\to V/B_{\rm out}$는 자연 몫사상이다. 효율적인 공개 계산에는 서로 같은 몫류가 같은 값으로 표현되는 좌표 또는 정규형이 필요하다. 예컨대 $q$가 소수이고 $V$가 명시적 유한차원 $\mathbb F_q$ 공간이면, 공개 행렬 $D$에서 $\ker Q=\operatorname{im}D$인 전행랭크 행렬 $Q$를 소거법으로 만들어 $X=QY$로 표현한다. $R$ 위 다항식 행렬도 명시된 계수 기저로 펼쳐 $\mathbb F_q$에서 계산할 수 있다. 일반 유한 가군에서는 공개 표시와 효율적인 몫 정규형 알고리즘을 별도로 명시해야 한다.

$\rho D=0$이므로 $X=\rho(Az)+\rho(e)$이다. 같은 클래스의 두 대표원의 차이는 $b\in B_{\rm in}$이다. 따라서 모든 대표원에 대해 신호가 같을 필요충분조건은 $\rho(Ab)=0$이 모든 $b$에서 성립하는 것, 곧 $A(B_{\rm in})\subseteq B_{\rm out}$이다. 이때 $\bar A(h)=\rho(Az)$가 정의된다. $\bar A$의 단사성, 잡음 속에서의 복원 가능성, 클래스별 오차 법칙의 동일성은 각각 별도 조건이다.

| 비교 | 원래 관측 $Y$ | 투영 관측 $X$ |
|---|---|---|
| 신호·마스크 | $Az+Dw$. 섬유 안의 위치에도 정보가 남을 수 있다 | $\rho(Az)$. 위 포함 조건에서 $\bar A(h)$, 마스크는 항상 소거 |
| 관측 공간 | $V$. 체 위 차원 $v$ | $V/B_{\rm out}$. 체 위 차원 $v-\operatorname{rank}D$. 일반 유한 가군에서 크기는 $\lvert V\rvert/\lvert B_{\rm out}\rvert$ |
| 오차 | 가산 오차는 $e$. $z$를 고정한 전체 섭동의 지지는 가능한 결합쌍에 대한 $Dw+e$의 집합 | 오차 지지는 $\rho(\operatorname{supp}e)$, 각 몫류의 질량은 그 섬유에 있는 오차 질량의 합. 조건부 법칙에도 같은 계산 적용 |
| 좌표 의존성 | 원래 오차 좌표의 독립 여부는 샘플러가 결정 | 한 오차 좌표가 여러 출력에 섞일 수 있다. 예컨대 $\rho(i,j,k)=(i-k,j-k)$, $e=(0,0,U)$이면 두 출력은 모두 $-U$. 균일한 비상수 $U$에서 출력 지지는 대각선뿐이다 |

**원래 입력에서 투영 복원기 사용.** $(p,Y)$에서 $X$를 계산하여 투영 복원기를 그대로 호출한다. 같은 도전의 $h$를 채점하므로 성공 확률이 정확히 보존된다. 이에 따라 최적 성공률은 원래 게임에서 투영 게임 이상이다. 효율적인 알고리즘끼리 비교할 때에는 투영 계산 비용이 추가된다.

**투영 입력에서 원래 복원기 사용.** 공개 $p$를 고정한다. $M=Dw$가 $B_{\rm out}$에서 균일하고 $(z,e)$와 독립이라고 하자. $t=Az+e$를 고정하면 $m\mapsto t+m$이 $B_{\rm out}$과 $\rho^{-1}(\rho(t))$ 사이의 전단사다. 따라서 가능한 $(x,h)$마다

$$
\Pr[Y=y\mid X=x,h,p]=\frac{\mathbf 1\{\rho(y)=x\}}{|B_{\rm out}|}.
$$

구체적으로 $x$의 임의의 공개 리프트 $s_p(x)$에 새 균일 경계 $m'$를 더해 $Y'=s_p(x)+m'$를 돌려준다. 그러면 $(p,h,X,Y')$와 $(p,h,X,Y)$의 결합법칙이 같다. 리프트와 균일 경계 추출이 효율적이면 원래 복원기를 같은 성공률로 호출한다. 체 위에서는 선형계를 풀고 상의 기저에 균일 좌표를 뽑으면 된다. 균일한 유한 $L$에서 $w$를 독립 추출해도 $D$의 모든 비어 있지 않은 섬유 크기가 $|\ker D|$로 같아 균일 경계를 얻는다. 이 모의 자체에는 $A(B_{\rm in})\subseteq B_{\rm out}$가 필요하지 않다.

일반적으로 이 방식의 정확한 역모의에는 $(p,x)$만으로 모든 가능한 $h$의 **목표에 조건을 건** 원래 관측 법칙을 재현하는 공통 샘플러가 필요하다. $Y\mid p,x$의 주변분포만 맞추면 채점에 쓰는 $h$와의 상관을 잃을 수 있다. 균일·독립 마스크는 충분조건이다. 다른 마스크에서는 별도의 조건부 법칙 또는 다른 환원 논증을 확인해야 한다.

## 3. 전수 검산

$\mathbb F_3$에서 $Z=V=\mathbb F_3^2$, $B_{\rm in}=B_{\rm out}=\{(0,t)\}$, $A=I$, $D(w)=(0,w)$, $\rho(y)=y_1$로 둔다. $h,t,v$는 독립 균일 체 원소이고 $u$는 이들과 독립인 균일 비트다. 대표원은 $z=(h,t)$, 오차는 $e=(u,0)$이다. 두 사례 모두 $X=h+u$이고 같은 54개 등확률 기초 사건을 열거한다.

| 마스크 | $X=x$에서 가능한 $h$ | $Y_2\mid X=x,h$ | 최적 클래스 복원 성공률 (원래 / 투영) |
|---|---|---|---|
| $w=v$ | $x,x-1$ 각각 $1/2$ | 세 값 각각 $1/3$ | $1/2$ / $1/2$ |
| $w=h-t$ | 위와 같음 | $h$에 확률 1 | $1$ / $1/2$ |

두 번째에서도 $w$ 자체는 균일하다. 하지만 대표원과 결합하면 $Y_2=t+w=h$가 된다. 투영 복원기의 성공률 상한 $1/2$ 때문에 이 예제에서는 원래 게임의 최적 성공률을 보존하는 역변환이 불가능하다. 아래 검산은 모든 $(x,h)$의 도수, 마스크 주변 도수, 정확한 분수로 계산한 최적 성공률, 균일 리프트가 재현한 클래스와 관측의 결합 도수를 각각 검사한다.

```python
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product

F = range(3)


def best_success(joint):
    # 관측별로 가장 자주 나온 정답을 선택한다.
    hist = defaultdict(Counter)
    for (h, observation), count in joint.items():
        hist[observation][h] += count
    return Fraction(sum(max(row.values()) for row in hist.values()), joint.total())


for mode in ("independent", "dependent"):
    raw, projected, masks = Counter(), Counter(), Counter()
    for h, t, v, u in product(F, F, F, range(2)):
        w = v if mode == "independent" else (h - t) % 3
        x, b = (h + u) % 3, (t + w) % 3
        masks[w] += 1
        raw[h, (x, b)] += 1
        projected[h, x] += 1

    assert raw.total() == projected.total() == 54
    assert [masks[i] for i in F] == [18, 18, 18]
    for h, x, b in product(F, repeat=3):
        possible = (x - h) % 3 in (0, 1)
        assert projected[h, x] == (9 if possible else 0)
        expected = 3 if mode == "independent" else 9 * (b == h)
        assert raw[h, (x, b)] == (expected if possible else 0)

    uniform_lift_exact = all(
        3 * raw[h, (x, b)] == projected[h, x]
        for h, x, b in product(F, repeat=3)
    )
    raw_rate, projected_rate = best_success(raw), best_success(projected)
    assert uniform_lift_exact == (mode == "independent")
    assert raw_rate == (Fraction(1, 2) if mode == "independent" else 1)
    assert projected_rate == Fraction(1, 2)
    print(mode, raw.total(), raw_rate, projected_rate, uniform_lift_exact)
```

저장소 루트에서 다음 명령으로 문서에 실린 코드 자체를 실행한다. Python 3.12.14에서 종료 코드 0을 확인했다. 출력 열은 사례, 열거 수, 원래 성공률, 투영 성공률, 균일 리프트의 결합분포 일치 여부다.

```sh
sed -n '/^```python$/,/^```$/{/^```/d;p;}' code/dgh_rrt/HOMOLOGY_QUOTIENT_MODEL.ko.md | python3 -
```

```text
independent 54 1/2 1/2 True
dependent 54 1 1/2 False
```

## 4. 기존 랭크 2 가정과의 대조

기존 $m_0=6$ 모델에서 $A_{\rm pk}=[I_3\mid M\mid B]$, $B=G-MT_s-T_e$이다. $M$은 균일, $T_s,T_e$는 계수별 독립 $\mathrm{CBD}_2$다. 먼저 36열을 같은 $M$ 아래 하나씩 독립 균일 열로 교체한다(성공률 차이 상계 $36\epsilon_{\rm key}$). **교체 후** $P=[M\mid B]$, $C=(u,v)$, $s=(a,\mu)$에 대해

$$
u=s+e_I,\qquad v-P^{\mathsf T}u=p_0r_0+Wr_\mu+\varepsilon,\qquad
[p_0\mid W]=P^{\mathsf T},\quad r=-e_I,\quad\varepsilon=(e_M,e_1).
$$

$u$는 균일이고 $(P,r,\varepsilon)$와 독립이다. 목표는 $\mu=u_{\rm tail}+r_\mu$다. 환원은 도전값에 별도로 뽑은 $p_0r_0$와 $P^{\mathsf T}u$를 더해 복원기 입력을 구성한다. 공개 계산 $C\mapsto v-P^{\mathsf T}u$의 핵은 $\{(s,P^{\mathsf T}s)\}$ 전체다. 이 잔차만 취하면 $s$의 신호 전체가 사라져, 독립 샘플링 모델에서 잔차는 원래 클래스 $\mu$와 독립이다. 기존 환원은 $u$도 사용한다. [표본·게임 전환·목표 클래스](https://github.com/1xvn/Spiral-KEM/blob/1cec1e7b74d36ad87d61846c1aa6e501cc79460b/code/dgh_rrt/OW_PCA_REVIEW.ko.md#L5-L31)

| 비교 항목 | 새 제안의 투영 게임 | 기존 $\epsilon_2$ 도전 |
|---|---|---|
| 차원·공개 정보 | $(p,X)$, 관측 공간 $V/B_{\rm out}$, 신호 사상 $\bar A$는 포함 조건 아래 정의. 구체 차원과 행렬 법칙 미정 | 공개 $(W,b)$, 균일 $W\in R^{39\times2}$, $b\in R^{39}$. 원래 $C$는 $R^{42}$ |
| 비밀·오차 | 목표 $h\sim\pi_p$, 오차는 원래 법칙의 $\rho$에 의한 상. 독립성 미정 | 실제 도전은 $b=Wr_\mu+\varepsilon$. $r_\mu$의 두 다항식은 계수별 독립 $\mathrm{CBD}_1$. 독립 오차는 앞 3개가 $\mathrm{CBD}_1$, 뒤 36개가 계수별 균일 $\{-4,\ldots,4\}$ |
| 성공 조건 | 원래 $h$ 출력 | 실제 표본과 $(W,Y_{\rm unif})$의 **구별 이점**. 기존 증명은 클래스 복원기의 후보로 비밀·잔차 지지를 검사해 이 구별기에 연결 |

**판정.** 공개 몫을 효율적으로 계산할 수 있으면 원래 관측으로 투영 복원기를 실행할 수 있다. 공개 리프트와 균일 경계 추출이 가능하고 경계 마스크가 공개 파라미터 조건부로 균일·독립이면 역방향도 성공률 손실 없이 성립한다. 제안의 구체 사슬, 사상, 결합 샘플러 및 유도 오차 법칙은 미정이다. 기존 $\epsilon_2$를 적용하려면 공개 행렬과 목표 클래스까지 포함한 결합분포 및 복원에서 구별로 옮기는 성공 사건을 연결해야 한다. 현재 두 표본의 동일성, 제안의 구체 난이도와 KEM 보안은 미확정이다.
