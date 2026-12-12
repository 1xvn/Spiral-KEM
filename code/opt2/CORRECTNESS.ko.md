# 기본 OPT2에서 정상 암호문의 공유키가 일치하는 조건

[검증 HEAD dcfdff4](https://github.com/1xvn/Spiral-KEM/commit/dcfdff4e26611ec98cc642427a44fe0c492c6993) · [기본값](spiral_kem_toy_v031_opt2.py#L96-L103) `n=256, k=2, q=3329, η=1` · **키 무게 W가 830 이하면 모든 정상 메시지가 복원된다.** 고정 SHAKE256의 전체 실패율은 미확정이다.

**판정 기준** 정상 생성한 키쌍과 암호문, 무손실 [SKW1](COMPACT_WIRE_SPEC.md), 오류 없는 연산을 전제한다. C에서는 미사용 키를 쓴다. 복원한 32바이트 메시지가 한 비트라도 다르면 메시지 실패, 양쪽의 32바이트 공유키가 다르면 키 불일치다. [Python](spiral_kem_toy_v031_opt2.py#L216-L248)과 [C](../../native_research/spiral_native.c#L336-L370)에서 메시지가 맞으면 같은 공개키 해시로 [암호화 난수](spiral_kem_toy_v031_opt2.py#L419-L453)가 재생된다. Python은 16비트 정규 표현으로, C는 SKW1으로 재암호문을 대조한다. 각 비교가 통과해 같은 메시지와 16비트 정규 표현의 공개키·암호문 해시로 [같은 키](../../native_research/spiral_native.c#L236-L274)를 얻는다. 따라서 **키 불일치 확률 ≤ 메시지 실패 확률**이다.

**소스 검토** [소거식](DECRYPTION_FAILURE.md#source-and-error-derivation)은 $v-s^Tu=\mathrm{Encode}(m)+E$, $E=e^Tr-s^Te_1+e_2$이다. [Python](spiral_kem_toy_v031_opt2.py#L599-L618)과 [C](../../native_research/spiral_native.c#L223-L234)는 잉여류 833–2496만 1로 읽는다. 정수 오차 범위 [−1025, 1025]에서 비트 0은 [−832, 832], 1은 [−831, 832]일 때 복원된다.

| 근거 | 전제와 판정 |
|---|---|
| 이상 모델 | 고정 메시지에서 $s,e,r,e_1,e_2$의 모든 계수가 독립 CBD₁일 때, 256비트 합집합 상계의 log₂는 약 **−1855.0628**이다. 비트 간 독립성은 쓰지 않는다. [정수 합·체르노프 재계산](../../results/opt2_dfr_recheck.json#L16-L38) |
| 보존 키의 보장 | $W$는 $s,e$의 비영 계수 수다. $r,e_1,e_2$의 계수 절댓값이 1 이하이므로 $\lvert E_i\rvert\le W+1$. [A 원본](../../archives/research/Spiral_KEM_six_candidates_results.zip)의 [2,000개 키](../../results/opt2_dfr_recheck.json#L49-L59)는 W=454–574로 전부 충족한다. 과거 공유키 불일치는 0건이었다. W≥831만으로 실패를 판정할 수 없다. |
| 고정 SHAKE256 | [별도 균일 복원추출](KEY_WEIGHT.md)에서 W≥831은 [0/2,995건](../../results/key_weight/summary.json)이었다. 실패율의 상계는 전체 균일 시드에서 W≥831인 비율이다. [독립 표본](../../results/key_weight/seeds.csv.gz)의 단측 95% 신뢰상한은 약 0.0009997444다. [전체 모집단 값](../../results/opt2_dfr_recheck.json#L39-L42)은 모른다. 교환이나 신규 추출 없이 저장한 무게만 재검증했다. |

**별도 연구** · [DGH-RRT 42행 가정](../dgh_rrt/MLWE42_CRT_REVIEW.ko.md)은 혼합 오차에서 $a_{42}\le2^{-334}$ 미입증 상태다.

## 공개 자료로 재현하기

Debian 13 x86-64, Python 3.12.14, GCC 14.2, OpenSSL 3.5.7에서 실행했다. Git·venv·make·C 컴파일러·OpenSSL 개발 헤더가 필요하다.

```bash
set -eu
out=$(mktemp -d)
git clone -q https://github.com/1xvn/Spiral-KEM.git "$out/src"
cd "$out/src"
git switch --detach dcfdff4e26611ec98cc642427a44fe0c492c6993
python3 -m venv "$out/venv"
. "$out/venv/bin/activate"
python -m pip install -q -r protocol_v01/requirements.txt
python -B -m unittest discover -s code/opt2 -p test_recheck_failure.py -v
python -B code/opt2/recheck_failure.py > "$out/dfr.json"
cmp results/opt2_dfr_recheck.json "$out/dfr.json"
python -B code/opt2/key_weight.py review results/key_weight/seeds.csv.gz > "$out/weight.json"
cmp results/key_weight/summary.json "$out/weight.json"
make -C native_research build/libspiral_testing.so
python -B -m unittest -v native_research.test_native.NativeTests.test_32_seeded_cross_implementation_roundtrips
sha256sum "$out"/*.json
```

[실행 기록](evidence/opt2-verify-dcfdff4.txt) · 모두 종료 0. [복호 회귀 4개](test_recheck_failure.py) 통과, 두 JSON은 보존본과 동일했다. [공개 입력 32건](../../native_research/test_native.py#L87-L127)에서 Python·C 시험 빌드의 공개키·암호문·공유키가 일치했다. C의 내부 복원 메시지를 따로 읽지는 않았다.

## 18번 인계 · 08번 입력 검증 미완료

같은 HEAD의 기존 CI에서 [Python](https://github.com/1xvn/Spiral-KEM/actions/runs/48960257514/job/150587580170)은 프레임·ClientHello·SKW1 공개키·암호문·레코드를 각각 2,000회 검사했다. [C](https://github.com/1xvn/Spiral-KEM/actions/runs/48960257488/job/150587580028)는 암호문·일회성 키 2,000회와 저장 입력 52건 대조를 통과했다. Rust의 [프레임·ClientHello](https://github.com/1xvn/Spiral-KEM/actions/runs/48960257437/job/150587579823)와 [DATA/CLOSE 상태](https://github.com/1xvn/Spiral-KEM/actions/runs/48960257441/job/150587580109)는 Python과 각각 87·72·635건을 대조해 불일치가 없었다. 파싱 수용은 인증 성공을 뜻하지 않는다.

**남은 한 경계** · 같은 정상 SKW1 공개키의 [두 다항식 경계](COMPACT_WIRE_SPEC.md#two-coefficients-per-three-bytes)에서 [Python](spiral_kem_toy_v031_opt2.py#L297-L303)과 [C](../../native_research/spiral_native.c#L123-L129)가 읽은 `t[0][255] → t[1][0]`의 값·순서를 독립 기대값에 직접 대조한 원본이 이 CI에 없다. 다음 검토에서는 동일 입력 해시와 두 배열의 인덱스별 결과를 확보한다.
