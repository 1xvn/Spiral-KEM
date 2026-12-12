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

[실행 기록](evidence/opt2-verify-dcfdff4.txt) · 모두 종료 0. [복호 회귀 4개](test_recheck_failure.py) 통과, 두 JSON은 보존본과 동일했다. [공개 입력 32건](../../native_research/test_native.py#L95-L135)에서 Python·C 시험 빌드의 공개키·암호문·공유키가 일치했다. C의 내부 복원 메시지를 따로 읽지는 않았다.

## 18번 인계 · 08번 입력 검증 미완료

[08번 근거표와 고정 회귀](INPUT_08_HANDOFF.ko.md)에서 기존 CI의 입력 거부·인증·상태 전이와 저장 입력 재생 수를 구분했다. #55 이후 `u[1][255]`의 3328 수용과 3329 거부, C API의 키 소거·재사용 거부를 [별도 시험](evidence/skw1-u1/native-kem.stdout)으로 확인했다.

기존 `dcfdff4`의 CI에서 [Python](https://github.com/1xvn/Spiral-KEM/actions/runs/48960257514/job/150587580170)은 프레임·ClientHello·SKW1 공개키·암호문·레코드를 각각 2,000회 검사했다. [C](https://github.com/1xvn/Spiral-KEM/actions/runs/48960257488/job/150587580028)는 암호문·일회성 키 2,000회와 저장 입력 52건 대조를 통과했다. Rust의 [프레임·ClientHello](https://github.com/1xvn/Spiral-KEM/actions/runs/48960257437/job/150587579823)와 [DATA/CLOSE 상태](https://github.com/1xvn/Spiral-KEM/actions/runs/48960257441/job/150587580109)는 Python과 각각 87·72·635건을 대조해 불일치가 없었다. 파싱 수용은 인증 성공을 뜻하지 않는다.

**03번 과거 로컬 검증** · 인계받은 로컬 커밋 `fa3ce5a3f76aa3e6212c8ddfa16881f789c14bd1`과 원본 아카이브를 이번 작업공간에서 확보하지 못했다. 당시 입력 해시·관측값·종료 코드는 미확인이다. 위 CI에도 두 파서의 계수를 직접 비교한 기록은 없었다.

**#53 정상 공개키 회귀** · [#52 병합 직후 de52f4a](https://github.com/1xvn/Spiral-KEM/commit/de52f4a55dcf0041aabd4344a97f575498179530)에서 시작해 [시험 커밋 6920acd](https://github.com/1xvn/Spiral-KEM/commit/6920acd01ac6d06519c7804e9488e85f5de739e8)에서 실행했다. [명세](COMPACT_WIRE_SPEC.md#two-coefficients-per-three-bytes)로 새 프로필 6 공개키를 만들었다. seed는 0부터 31까지의 바이트, 계수는 `t[0][i]=3i`, `t[1][i]=3328−3i`다. 다항식별로 계수당 12비트를 독립적으로 패킹한 동일한 808바이트를 [Python](spiral_kem_toy_v031_opt2.py#L297-L303)과 [C의 실제 parse_pk](../../native_research/spiral_native.c#L123-L129)에 전달했다. [C 관측 함수](../../native_research/testing.c)는 시험 빌드에만 있다.

- [`test_skw1_profile6_public_key_coefficient_order`](../../native_research/test_native.py#L287-L325)가 [필수 목록](../../ci/test_inventory.json#L144-L156)에 들어갔다. 위 의존성과 Rust 1.99.1을 갖춘 뒤 `git switch --detach 6920acd01ac6d06519c7804e9488e85f5de739e8`로 시험 커밋을 선택하고 저장소 루트에서 `python ci/validate.py --cargo cargo --output "$(mktemp -d)/functional"`을 실행하면 [native-kem](../../ci/validate.py#L147)이 `make -C native_research check`를 호출한다.
- [로컬 기능 검사 기록](evidence/skw1-p6/verification.json) · 첫 회차에서 `ci/validate.py`는 0, 상위 실행 도구는 1을 반환했다. 차이의 원인은 미확인이다. 같은 소스의 재실행은 기능 32단계가 통과했고 두 종료 코드 모두 0이었다. [기존 9개와 새 시험 1개](evidence/skw1-p6/native-kem.stderr)가 회차마다 한 번씩 통과했다. 생산 라이브러리는 진단 심볼을 내보내지 않았다. [입력 SHA-256과 관측값](evidence/skw1-p6/native-kem.stdout)에서 두 파서 모두 seed 32바이트와 계수 512개가 기대값과 순서대로 일치했다. `t[0][254..255] → t[1][0..1]`은 세 배열 모두 `762, 765 → 3328, 3325`였다.

**정상 SKW1 암호문 구조 검증** · 착수 HEAD는 [#53 병합 커밋 24dd6a4](https://github.com/1xvn/Spiral-KEM/commit/24dd6a41bb05fb5eb26ca0ccb306563cbfd1bcc4)이다. 당시 [암호문 CI](https://github.com/1xvn/Spiral-KEM/actions/runs/48971968003/job/150624605355)는 2,000회 실행과 저장 입력 52건 대조를 통과했다. [위치 511·512의 변형](../../native_research/ct_oracle.py#L86-L93)도 있었지만 [비교 항목](../../native_research/fuzz_ct.py#L33-L38)은 입력 해시·상태·정규성·공유키였다. 두 파서가 읽은 계수 배열의 순서는 직접 대조하지 않았다.

- [필수 회귀 `test_skw1_profile6_ciphertext_coefficient_order`](../../native_research/test_native.py#L327-L375)는 프로필 6에서 `i=0…255`에 대해 `u[0][i]=i`, `u[1][i]=1024+3i`, `v[i]=3328−3i`를 기대값으로 고정한다. [명세](COMPACT_WIRE_SPEC.md#two-coefficients-per-three-bytes)에 따라 [시험 전용 패킹](../../native_research/test_native.py#L34-L39)으로 만든 동일한 1,160바이트를 [Python](spiral_kem_toy_v031_opt2.py#L305-L311)과 [C](../../native_research/spiral_native.c#L131-L137)에 전달했다. [시험 빌드](../../native_research/testing.c#L21-L33)에서만 C 배열을 읽었다.
- [입력 SHA-256과 출력 원본](evidence/skw1-c6/native-kem.stdout)에서 두 파서 모두 768개 위치가 일치했다. `u[1][254], u[1][255] → v[0], v[1]`은 기대값·Python·C 모두 `1786, 1789 → 3328, 3325`다.
- [시험 커밋 c27e5a9](https://github.com/1xvn/Spiral-KEM/commit/c27e5a9be5db75aed6ffe0d941661705203f82b1)에서 위와 같은 `ci/validate.py` 명령을 실행했다. [native-kem 원본](evidence/skw1-c6/native-kem.stderr)에서 새 회귀 1회와 기존 10개가 모두 통과했다. [기능 검사 32단계와 native-kem](evidence/skw1-c6/verification.json)의 종료 코드는 각각 0이다.

**08번 전체는 미완료다.** 이번에 확인한 범위는 정상 형식 암호문 한 건의 계수 값과 순서다. 실제 캡슐화로 생성된 암호문인지, 인증이나 역캡슐화에 성공하는지는 이 시험의 대상에서 제외한다.
