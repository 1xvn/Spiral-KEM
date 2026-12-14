# DGH-RRT $m_0=6$의 조건부 IND-CCA 환원

대상은 [OW-PCA 검토](OW_PCA_REVIEW.ko.md)의 독립 샘플링 후보와, 아래에 고정한 암시적 거부 KEM이다. 기준은 [PR #33 병합 커밋](https://github.com/1xvn/Spiral-KEM/commit/944a922c30264ecdaeb71cf6ca0d873094a9fab5)이다. 양자 랜덤 오라클 모델(QROM)에서 공개키 하나, 도전 암호문 하나, 고전 역캡슐화 질의에 대한 조건부 상계를 얻는다. 고전 ROM 환원은 PR #33에 있다.

## 1. 분석 대상

$n=256$, $q=3329$, $R=\mathbb Z_q[x]/(x^n+1)$, 클래스 공간은 $\mathcal M=R^2$이며 $N=|\mathcal M|=3329^{512}$이다. 기초 암호화 $\operatorname{Enc}_0$는 공개키 $A=[I_3\mid M\mid B]$에 대해 $A^\mathsf{T}s+(e_0,e_1)$을 계산한다. $s=(a,\mu_1,\mu_2)$에서 $\mu=(\mu_1,\mu_2)$는 클래스이고 $a$는 독립 균일 대표 좌표다. $e_0$의 여섯 다항식은 계수별 $\mathrm{CBD}_1$, $e_1$의 36개 다항식은 계수별 균일한 $\{-4,\ldots,4\}$를 사용한다. 암호문 공간 $\mathcal C=R^{42}$의 각 원소는 정규 표현 하나를 갖는다. 바이트 표현을 쓸 경우 단사·무손실 인코딩으로 이 공간을 식별한다.

$\mathcal R=R\times\{0,1\}^{12n}\times\{-4,\ldots,4\}^{36n}$를 기초 암호화의 난수 공간으로 둔다. 앞의 $R$은 대표 좌표 $a$, 비트들은 각 CBD 계수에 두 비트씩 쓰인다. $F:\mathcal M\to\mathcal R$와 $H:\mathcal M\times\mathcal C\to\{0,1\}^{256}$는 독립 양자 랜덤 오라클이다. $F$는 클래스마다 $\mathcal R$에서 독립 균일 출력을 준다. 다음 절차는 Bindel 등의 $T$와 $U^{\not\perp}$를 합친 변환이다. $T$의 복호기는 기초 복호기 $\operatorname{Dec}_0$이고 재암호화 검사는 $U^{\not\perp}$가 수행한다. [Bindel et al., §§3.1–3.2, Fig. 3](https://eprint.iacr.org/2019/590)

1. 키 생성 시 기초 키쌍과 독립적으로 $z$를 $\mathcal M$에서 균일하게 뽑아 비밀키에 둔다.
2. 캡슐화 시 균일 클래스 $\mu$를 뽑고 $E_1(pk,\mu)=\operatorname{Enc}_0(pk,\mu;F(\mu))$를 계산한다. 암호문 $C=E_1(pk,\mu)$와 32바이트 키 $H(\mu,C)$를 반환한다.
3. 역캡슐화 시 $\hat\mu=\operatorname{Dec}_0(sk,C)$가 클래스이고 $E_1(pk,\hat\mu)=C$이면 $H(\hat\mu,C)$를 반환한다. 그 외에는 $H(z,C)$를 반환한다.

도전자는 암호문 $C^\star$와 함께 실제 캡슐화 키 또는 독립 균일한 32바이트를 확률 $1/2$씩 제공한다. 상대는 $F,H$에 양자 질의, $C^\star$ 이외의 암호문에 고전 역캡슐화 질의를 할 수 있다. 이 문서의 이점은 $A_2=\lvert 2\Pr[\mathrm{win}]-1\rvert$이다. [Bindel 등의 정의 12](https://opencryptology.org/2019/590/versions/20200417T103614Z.pdf#page=21)는 $a=\lvert\Pr[\mathrm{win}]-1/2\rvert$를 쓴다. 아래 §4는 [정리 2 증명 p. 13의 중간식](https://opencryptology.org/2019/590/versions/20200417T103614Z.pdf#page=13)에서 상대가 출력 비트를 뒤집을 수도 있음을 이용해 절댓값을 취하고 양변을 두 배 한 $A_2=2a$ 척도를 쓴다.

## 2. 결정화 후 단사성

공개키와 서로 다른 클래스 $\mu,\mu'$를 고정한다. $F(\mu)$ 전체와 $F(\mu')$ 중 $e_1'$을 제외한 부분을 조건으로 둔다. 서로 다른 입력에 대한 $F$의 독립성 때문에 $e_1'$의 $36n$개 계수는 여전히 서로 독립인 균일한 9값이다. 두 암호문이 같으려면 오른쪽 36개 다항식에서 $e_1'$의 각 계수가 지정된 하나의 잉여류와 일치해야 한다. 각 계수의 9개 후보는 $q$에서 서로 다르므로, 고정한 두 클래스의 충돌 확률은 최대 $9^{-36n}$이다. 이 계산은 모든 공개키에서 성립한다. 서로 다른 클래스 쌍 전체에 합집합 상계를 적용하면

$$
\Pr_{pk,F}[E_1(pk,\cdot)\text{ is not injective}]
\le \iota:=\frac{\binom{N}{2}}{9^{36n}}<2^{-17233}
$$

이다. $\iota$는 결정적 암호화 함수 전체가 단사성을 잃을 확률의 상계이며, Bindel 등의 $\epsilon$-injectivity 조건에 쓰인다. [Bindel et al., Def. 6](https://eprint.iacr.org/2019/590)

## 3. 기초 암호에서 결정적 암호로의 클래스 복원 환원

[OW-PCA 검토](OW_PCA_REVIEW.ko.md)의 기초 암호 결과를 사용한다. 상대가 원래 균일 클래스 $\mu^\star$를 출력할 확률의 상계와, 키별 최악 클래스 복호 실패율의 키 평균에 대한 상계는 각각

$$
p=36\epsilon_{\rm key}+\epsilon_2+\frac{3^{77n}}{q^{39n}},
\qquad
\delta\le
2\cdot9216\left(\frac{481}{450}\right)^{1536}
          \left(\frac35\right)^{413}<2^{-142}
$$

이다. $\epsilon_{\rm key}$는 $\mathrm{CBD}_2$ 비밀·오차를 쓰는 공개 열의 랭크 3 결정형 Module-LWE 구별 이점이다. $\epsilon_2$는 $\mathrm{CBD}_1$ 비밀과 39개 혼합 오차 관측을 쓰는 클래스 복원용 랭크 2 결정형 Module-LWE 구별 이점이다. 두 이점은 아래 환원에서 유도되는 양자 알고리즘의 계산량과 해당 표본 분포에서 평가한다. $\delta$는 기초 확률적 암호의 정확성 항이다.

Bindel 등의 Theorem 2에 필요한 OW-CPA 게임은 원래 클래스 $\mu^\star$와의 일치를 요구한다. 이 게임에는 평문 확인 오라클이 없다. 이 경우 양자 one-way-to-hiding 보조정리의 제곱근 형태로 기초 암호의 복원 상계 $p$를 직접 옮길 수 있다. [Bindel et al., Lemma 1, Def. 7](https://eprint.iacr.org/2019/590)

1. $\mu^\star,r^\star$를 각각 독립 균일하게 뽑아 $C^\star=\operatorname{Enc}_0(pk,\mu^\star;r^\star)$를 만든다. 독립 랜덤 오라클 $F_0$를 선택하고 $F_1$은 $F_0$의 $\mu^\star$ 위치만 $r^\star$로 바꾼다. $F_1$ 게임은 결정화된 암호의 OW-CPA 도전 분포와 일치한다. $F_0$ 게임에서는 오라클이 기초 암호의 도전과 독립이다.
2. 복원 알고리즘이 $F$를 최대 $Q_1$번 호출한다고 하자. $F_0$ 게임에서 출력으로 $\mu^\star$를 맞힐 확률 $P_0$는 최대 $p$다. 양자 병렬 호출은 하나씩 실행해 같은 동작을 구현할 수 있다. 실행 전에 $1$부터 $Q_1$ 사이의 균일한 질의 번호를 정하고 해당 질의의 입력을 측정해 클래스 추측으로 내보내는 환원도 독립 $F_0$만 사용한다. 그 성공 확률 $P_{\mathrm{hit}}$도 최대 $p$다. 선택한 질의가 발생하지 않으면 그 환원은 실패로 처리한다. $Q_1=0$이면 두 게임에서 관측 가능한 차이가 없다.
3. 두 오라클의 차이는 $\{\mu^\star\}$ 내부에 한정된다. Lemma 1을 $F_0$ 쪽 질의 측정으로 적용하면 실제 클래스 복원 확률 $P_1$에 대해 $\sqrt{P_1}\le\sqrt{P_0}+2Q_1\sqrt{P_{\mathrm{hit}}}$이다. 그러므로

$$
\eta:=\operatorname{Adv}^{\mathrm{OW\!-\!CPA}}_{T}(\mathcal B_1)
\le (1+2Q_1)^2p .
$$

독립 랜덤 오라클은 유계 양자 질의의 기초 환원에서 충분한 차수의 독립 함수로 내부 모의할 수 있다. $Q$회 질의에는 해당 오라클에 대해 $2Q$-wise 독립이면 충분하다. $F_0$의 각 출력 좌표는 입력 공간을 담는 확장체 위의 독립 무작위 다항식을 평가한 뒤, 기저 좌표를 투영해 해당 출력 알파벳에서 균일하게 얻을 수 있다. 알파벳별 기저체 크기는 $3329$, $2$, $9$이다. 독립 비트 오라클도 같은 방식으로 모의한다. 두 구별 이점의 계산량에 모의 비용을 포함한다. [Zhandry의 유계 질의 모의에 대한 HHK §4.1](https://eprint.iacr.org/2017/604)

## 4. 양자 IND-CCA 상계

원래 구별 알고리즘의 고전 역캡슐화 질의 상한을 $Q_D$라 하자. Bindel 등의 Theorem 2가 만드는 $\mathcal B_1,\mathcal B_2,\mathcal B_3$의 예산을 다음과 같이 둔다.

| 환원 알고리즘 | 예산 |
| --- | --- |
| $\mathcal B_1$의 클래스 복원 | $F$ 질의 수 $Q_1$ |
| $\mathcal B_2$의 복호 실패 판정 | $F$ 질의 수 $Q_2$, 깊이 $D_2$, 반환 암호문 최대 $Q_D$개 |
| $\mathcal B_3$의 대체 키 함수 구별 | $H$ 질의 수 $Q_3$, 깊이 $D_3$ |

질의 예산에는 원래 알고리즘을 모의하면서 환원 내부에서 발생하는 관련 호출까지 포함한다. 질의 깊이는 병렬 호출을 허용한 오라클 라운드 수다.

- 복호 실패 암호문 탐색(FFC)은 $\mathcal B_2$가 제출한 목록에 $C=E_1(pk,\mu)$이면서 $\operatorname{Dec}_0(sk,C)\ne\mu$인 암호문이 존재하는 사건이다. 기초 암호의 $\delta$와 결정적 암호의 $\iota$를 Lemma 6에 대입하면 $\phi=((4D_2+1)\delta+\sqrt{3\iota})(Q_2+Q_D)+\iota$가 확률을 상계한다. [Bindel et al., Lemma 6](https://eprint.iacr.org/2019/590)
- 대체 키 함수 $C\mapsto H(z,C)$의 PRF 구별 이점은 Corollary 1에 따라 $\rho=2\sqrt{D_3Q_3/N}$로 상계된다. 여기서 $z$는 클래스 공간의 독립 균일 원소다. [Bindel et al., Cor. 1, Thm. 2](https://eprint.iacr.org/2019/590)

Theorem 2에 각각 대입하면

$$
\begin{aligned}
\operatorname{Adv}^{\mathrm{IND\!-\!CCA}}_{\mathrm{QROM}}
&\le 2\sqrt{\eta}+\phi+2\rho+\iota \\
&\le 2(1+2Q_1)\sqrt{36\epsilon_{\rm key}+\epsilon_2+3^{77n}/q^{39n}}\\
&\quad + ((4D_2+1)\delta+\sqrt{3\iota})(Q_2+Q_D)
 +4\sqrt{D_3Q_3/N}+2\iota .
\end{aligned}
$$

를 얻는다.

## 5. 검증 범위

이 환원으로 이상 오라클 명세의 IND-CCA 이점을 두 결정형 Module-LWE 가정, 복호 실패 및 명시된 질의 예산으로 표현할 수 있다. 두 표본에 대한 구체 양자 난이도 상계는 미확정이다. 실제 해시와 난수 매핑을 적용하려면 $F$의 출력 분포, 클래스·암호문의 정규 인코딩과 암시적 거부가 명세와 일치하는지 별도로 확인해야 한다. 이 문서의 범위는 단일키 KEM의 수학적 게임이다.

수치 항은 아래 정수 비교로 확인할 수 있다.

```python
n, q = 256, 3329
messages = q ** (2 * n)
assert (messages * (messages - 1) << 17233) < 2 * 9 ** (36 * n)
assert (3 ** (77 * n) << 85578) < q ** (39 * n)
failure_numerator = 2 * 9216 * 481 ** 1536 * 3 ** 413
failure_denominator = 450 ** 1536 * 5 ** 413
assert (failure_numerator << 142) < failure_denominator
```
