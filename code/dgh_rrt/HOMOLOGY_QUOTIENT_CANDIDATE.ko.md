# 대각 경계 마스크를 쓴 단일 표본 클래스 복원 후보

무잡음 표본에서 공개 몫사상은 원래 클래스의 두 다항식을 보존한다. 잡음이 있는 표본에서는 두 투영 좌표의 오차가 서로 의존한다. 이 후보에서는 정확한 클래스의 **최적 단일 표본 복원 확률**과 그 확률을 달성하는 공개 알고리즘까지 구할 수 있다.

분석용 작업 트리의 시작 HEAD는 `main`의 `e0d56691d9c5692962e64d230458ef56d1c27b50`이다. 이 커밋은 PR #37(검토 head `8a8fd39d49a78b8248d187a7e1afdfbe4a14f283`)의 병합본이다. 아래는 기존 축소 사슬 위에 새로운 관측 사상을 놓은 수학 후보 하나다. [PR #37](https://github.com/1xvn/Spiral-KEM/pull/37) · [몫사상과 균일 리프트의 조건](https://github.com/1xvn/Spiral-KEM/blob/e0d56691d9c5692962e64d230458ef56d1c27b50/code/dgh_rrt/HOMOLOGY_QUOTIENT_MODEL.ko.md) · [구현의 순환 및 클래스 좌표](https://github.com/1xvn/Spiral-KEM/blob/e0d56691d9c5692962e64d230458ef56d1c27b50/code/dgh_rrt/dgh_rrt.py#L19-L57)

## 1. 공개 자료와 샘플러

**가져온 설정.** $n=256$, $q=3329$, $R=\mathbb F_q[x]/(x^n+1)$, $\Psi=I$이다. 축소 사슬에서 $\partial_1(a,b,c,d)=d$, $\partial_2(r,s,t)=(r,0,0,0)$이다. 순환 $Z=\ker\partial_1$의 마지막 0을 생략해 $R^3$로 쓰면 $B_{\rm in}=R(1,0,0)$이고 $H=Z/B_{\rm in}\simeq R^2$의 좌표는 $(b,c)$다. 기존 $m_0=6$ 모델의 균일 클래스 및 독립 균일 첫 대표 좌표도 사용한다. [기존 모델의 샘플링](https://github.com/1xvn/Spiral-KEM/blob/e0d56691d9c5692962e64d230458ef56d1c27b50/code/dgh_rrt/OW_PCA_REVIEW.ko.md#L3-L9)

**새로 선택한 설정.** 관측 공간 $V=R^3$, 마스크 공간 $L=R$로 두고, 다음 행렬을 모든 표본에 대해 결정적으로 공개한다. $x$는 환의 잉여류이며 $x^n=-1$이다.

$$
 A=\begin{pmatrix}1&1&x\\1&0&1\\1&0&0\end{pmatrix}:Z\to V,
 \qquad D=\begin{pmatrix}1\\1\\1\end{pmatrix}:L\to V.
$$

| 순서 | 추출 또는 계산 | 공개 범위 |
|---|---|---|
| 0 | $(q,n,R,A,D)$ 및 아래의 좌표·분포를 고정 | 공개 |
| 1 | $h=(b,c)$를 $R^2$에서 균일 추출 | 목표 클래스는 비공개 |
| 2 | $a$를 $R$에서 독립 균일 추출해 $z=(a,b,c)$를 구성 | $z$는 $h$의 섬유에서 균일한 비공개 대표원 |
| 3 | $w$를 $R$에서 새로 독립 균일 추출 | $w,Dw$는 비공개 |
| 4 | $e=(e_1,e_2,e_3)$의 $3n$개 계수를 각각 새 독립 공정 비트 두 개의 차이로 추출($\mathrm{CBD}_1$) | 비공개. 앞선 모든 추출과 독립 |
| 5 | $Y=Az+Dw+e$를 계산 | 원래 게임은 $Y$, 투영 게임은 $X=\rho(Y)$ 공개 |

균일 다항식은 멱기저의 각 계수를 $\mathbb F_q$에서 독립 균일 추출한다. 게임은 새 난수로 만든 표본 하나를 주고 출력이 원래 $(b,c)$와 정확히 일치하면 성공으로 센다. 수신자 전용 트랩도어나 오라클은 정의하지 않는다.

## 2. 무잡음 판정과 균일 리프트

$B_{\rm out}=\operatorname{im}D=\{(t,t,t):t\in R\}$이다. 몫을 $R^2$로 표시하는 공개 사상은 $\rho(y_1,y_2,y_3)=(y_1-y_3,y_2-y_3)$이다. 핵은 대각 부분가군이고, $s(u,v)=(u,v,0)$가 공개 우역이므로 전사다. $A(a,0,0)=(a,a,a)$여서 $A(B_{\rm in})=B_{\rm out}$이다. 더 구체적으로

$$
 \rho Az=(b+xc,c)=U(b,c),\qquad U^{-1}(u,v)=(u-xv,v).
$$

영상을 0으로 놓으면 $c=0$, 이어서 $b=0$이며 $a$는 자유롭다. 따라서 $\ker(\rho A|_Z)=B_{\rm in}$이고 $\bar A=U$는 잘 정의된 동형이다. 무잡음에서는 대표원과 마스크를 몰라도 $U^{-1}\rho Y$로 항상 클래스를 복원한다. $R$을 체로 간주할 필요가 없다. 명시적 우역과 양방향 역행렬이 $R$에서 성립하며, 계수 공간으로 보아도 $\rho A$의 핵 차원은 $n$, 상 차원은 $2n$이다.

**PR #37의 역방향 조건.** 공개 행렬을 고정했을 때 (1) $D$는 $R$과 대각 부분가군 사이의 전단사여서 $Dw$가 그 위에서 균일하다. (2) 독립 추출한 $w$에는 대표원이나 오차에서 오는 의존성이 없다. (3) 공개 리프트 $s$가 있고 새 균일 다항식 $t$를 효율적으로 뽑을 수 있다. 따라서 투영값 $(u,v)$만으로 $Y'=(u+t,v+t,t)$를 모의한다. $z,e$를 고정해도 실제 $Y_3=a+e_3+w$는 균일하므로, 가능한 $(h,X)$ 각각에 대해 같은 섬유의 각 원상 확률은 $q^{-n}$이다. 이로써 $(h,X,Y')$와 $(h,X,Y)$의 결합법칙이 일치한다. 순방향은 두 번의 공개 뺄셈이다.

## 3. 투영 오차의 정확한 법칙

$X=Uh+\eta$, $\eta=(e_1-e_3,e_2-e_3)$이다. 한 계수 위치에서 $f(-1),f(0),f(1)=(1,2,1)/4$이고 다른 잉여류에서 $f=0$이다. 해당 위치의 두 오차값 $(i,j)$는 다음 결합확률을 갖는다.

$$
 p(i,j)=\sum_{k\in\mathbb F_q} f(k)f(i+k)f(j+k).
$$

행은 $i$, 열은 $j$의 중심 대표다. 표의 수를 64로 나누면 확률이다. 두 차의 정수 범위가 $[-2,2]$이므로 $q=5$와 $3329$ 모두 다섯 값의 표현이 서로 다르다.

| $i$ ＼ $j$ | −2 | −1 | 0 | 1 | 2 |
|---:|---:|---:|---:|---:|---:|
| −2 | 1 | 2 | 1 | 0 | 0 |
| −1 | 2 | 6 | 6 | 2 | 0 |
| 0 | 1 | 6 | 10 | 6 | 1 |
| 1 | 0 | 2 | 6 | 6 | 2 |
| 2 | 0 | 0 | 1 | 2 | 1 |

지지는 표의 양수인 19쌍이다. 각 주변분포는 $(1,4,6,4,1)/16$이다. $p(0,0)=5/32$인 반면 두 주변 영점확률의 곱은 $(3/8)^2=9/64$이므로 같은 계수 위치의 두 좌표는 종속이다. 위치 간에는 서로 겹치지 않는 독립 비트를 쓰므로 결합법칙은 $n$개 표의 곱이고, 지지 크기는 $19^n$이다. 이 식은 본 매개변수의 전체 분포를 준다.

**잡음 속 복원.** $U$가 가역이고 $h$가 균일하므로 $Uh$는 균일하며 $\eta$와 독립이다. 베이즈 공식으로 관측값 하나를 고정하면 $\Pr[h=g\mid X]=\Pr[\eta=X-Ug]$이다. 가장 큰 결합질량은 모든 위치에서 $(0,0)$일 때의 $(5/32)^n$이다. 따라서 공개 추정기 $U^{-1}X$가 원래·투영 게임 모두에서 이 최적 성공률을 달성한다. 계산량은 $O(n)$개의 계수 연산이다. 작은 성공 확률의 원인은 한 표본에 남은 정보적 모호성이다.

## 4. 기존 $m_0=6$의 랭크 2 가정과 비교

| 비교 | 이번 후보 | 기존 클래스 복원 분석 |
|---|---|---|
| 첫 차이인 공개 행렬·관측 | 고정 $A,D$와 $Y\in R^3$. 투영 행렬 $U$는 고정 $2\times2$, $X\in R^2$ | 원래 $A_{\rm pk}=[I_3\mid M\mid B]$, 암호문은 $R^{42}$. $B$를 36개 균일 열로 교체한 게임 안에서 균일 $W\in R^{39\times2}$와 도전값 $d\in R^{39}$를 사용 |
| 목표와 비밀 | 균일 클래스 $h=(b,c)$ 자체가 $Uh$에 들어감 | 원래 목표 $\mu$는 균일. 결정형 도전의 작은 비밀 $r_\mu$는 계수별 독립 $\mathrm{CBD}_1$ 두 다항식이며 $\mu=u_{\rm tail}+r_\mu$ |
| 잡음과 성공 사건 | $\eta$는 위 표의 상관 오차. 알고리즘은 $h$ 전체를 출력 | 실제 $d=Wr_\mu+\varepsilon$의 독립 오차는 앞 3개 $\mathrm{CBD}_1$, 뒤 36개 계수별 균일 $\{-4,\ldots,4\}$. 클래스 복원기의 후보로 지지 조건을 검사해 실제 도전과 균일 도전을 구별 |

공개 행렬을 주는 단계부터 차원과 법칙이 다르다. #37의 양방향 모의는 **같은 후보**에서 $Y$와 $X$를 연결한다. 이 모의로 기존 결정형 게임에 도전 입력을 공급하거나 그 구별 이점을 이전하는 환원은 확인되지 않았다. [기존 게임의 전환과 구별 사건](https://github.com/1xvn/Spiral-KEM/blob/e0d56691d9c5692962e64d230458ef56d1c27b50/code/dgh_rrt/OW_PCA_REVIEW.ko.md#L9-L31)

## 5. 재현 검산

작은 환은 $n=1,q=5$로 두어 $x=-1$이 된다. 125개 무잡음 대표원 및 $5^4\cdot 2^6=40{,}000$개의 등확률 잡음 게임 사건을 전수 열거한다. 가능한 클래스와 관측의 모든 조합에서 균일 리프트의 도수를 대조하고, 관측별 최빈 정답 수를 직접 합산한다. 본 매개변수에서는 768개 계수 기저에서 선형사상을 확인하고 한 위치의 오차 비트 64개 경우를 전부 센다. 전체 잡음 벡터에는 §3의 독립 곱 증명을 적용한다.

```python
from collections import Counter
from fractions import Fraction
from itertools import product

def add(a, b, q):
    return tuple((i + j) % q for i, j in zip(a, b, strict=True))

def sub(a, b, q):
    return tuple((i - j) % q for i, j in zip(a, b, strict=True))

def times_x(a, q):
    return ((-a[-1]) % q,) + a[:-1]

def forward(a, b, c, q):
    return add(add(a, b, q), times_x(c, q), q), add(a, c, q), a

def project(y, q):
    return sub(y[0], y[2], q), sub(y[1], y[2], q)

def undo(u, v, q):
    return sub(u, times_x(v, q), q), v

def noise_events():
    for a, b, c, d, e, f in product((0, 1), repeat=6):
        yield a-b, c-d, e-f

table = (
    (1, 2, 1, 0, 0), (2, 6, 6, 2, 0), (1, 6, 10, 6, 1),
    (0, 2, 6, 6, 2), (0, 0, 1, 2, 1),
)
for q in (5, 3329):
    mass = Counter(((i-k) % q, (j-k) % q) for i, j, k in noise_events())
    assert len(mass) == 19 and mass.total() == 64
    for i, j in product(range(-2, 3), repeat=2):
        assert Fraction(mass[i % q, j % q], 64) == Fraction(table[i+2][j+2], 64)
    print("noise", q, len(mass), Fraction(mass[0, 0], 64))

q = 5
F = range(q)
raw, projected = Counter(), Counter()
for a, b, c in product(F, repeat=3):
    signal = forward((a,), (b,), (c,), q)
    u, v = project(signal, q)
    assert undo(u, v, q) == ((b,), (c,))
    assert (u == v == (0,)) == (b == c == 0)
    h = (b, c)
    for w in F:
        for errors in noise_events():
            y = tuple((s[0] + w + e) % q for s, e in zip(signal, errors, strict=True))
            x = ((y[0]-y[2]) % q, (y[1]-y[2]) % q)
            projected[h, x] += 1
            raw[h, y] += 1

pairs = list(product(F, repeat=2))
for h, (u, v), t in product(pairs, pairs, F):
    y = ((u+t) % q, (v+t) % q, t)
    assert q * raw[h, y] == projected[h, (u, v)]
def best(counts, observations):
    return Fraction(sum(max(counts[h, o] for h in pairs) for o in observations),
                    counts.total())
p_raw = best(raw, product(F, repeat=3))
p_proj = best(projected, pairs)
assert raw.total() == projected.total() == 40000
assert p_raw == p_proj == Fraction(5, 32)
print("small: representatives, events, raw MAP, projected MAP", q**3, raw.total(), p_raw, p_proj)

n, q = 256, 3329
zero = (0,) * n
for slot, k in product(range(3), range(n)):
    basis = [zero, zero, zero]
    basis[slot] = zero[:k] + (1,) + zero[k+1:]
    a, b, c = basis
    y = forward(a, b, c, q)
    if slot == 0:
        assert y == (a, a, a)
    u, v = project(y, q)
    assert (u == v == zero) == (slot == 0)
    assert undo(u, v, q) == (b, c)
assert times_x(zero[:-1] + (1,), q) == (q-1,) + zero[1:]
print("full: coefficient basis vectors", 3*n)
```

저장소 루트의 Bash에서 Python 3.12.14로 실행했다. 다음 명령의 종료 코드는 0이다.

```bash
set -o pipefail
sed -n '/^```python$/,/^```$/{/^```/d;p;}' code/dgh_rrt/HOMOLOGY_QUOTIENT_CANDIDATE.ko.md | python3 -
```

```text
noise 5 19 5/32
noise 3329 19 5/32
small: representatives, events, raw MAP, projected MAP 125 40000 5/32 5/32
full: coefficient basis vectors 768
```

**결론.** 무잡음 클래스 보존과 단사성은 본 환 전체에서 성립한다. 독립 균일 경계 마스크는 원래 관측과 투영 관측에 같은 클래스 정보를 남긴다. 잡음이 있으면 공개 선형시간 추정기가 정보 이론적 최적치 $(5/32)^{256}$을 달성한다. 이 후보는 투영 분포를 검증하는 기준으로 쓸 수 있다. 계산적으로 어려운 복호와 전용 트랩도어의 이점, 기존 Module-LWE 난이도를 이 후보에 부여할 근거는 확보되지 않았다.
