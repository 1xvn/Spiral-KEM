# 표준형 FrodoKEM-1344-SHAKE 연구 제공자

`frodo1344-research` 기능으로 활성화한다. 시험 범위는 Linux x86-64의 Rust 제공자 API다. 호출은 `FrodoProvider::run`이 만든 스택 8MiB의 스코프 스레드에서 수행한다. 참조 C의 행렬 작업 배열은 약 3.6MB를 사용한다. 호출자는 이 스코프 안에서 `generate`, `encapsulate`, `FrodoKey::decapsulate_once`를 사용할 수 있다. 기존 OPT2 워커의 요청과 핸드셰이크는 기존 OPT2를 선택한다.

공개키·암호문 슬라이스는 정확한 길이로 변환된 뒤 C로 전달된다. 키 생성의 공개키·비밀키와 두 연산의 공유 비밀은 Rust가 정확한 길이로 할당한다. Frodo 비밀키는 기존의 고유 소유 `Secret<43088>`로 저장하며, 공유 비밀은 `Secret<32>`를 사용한다. OPT2의 `NativeKey`는 C가 할당한 OPT2 객체의 소유자다. Frodo 키는 Rust가 소유하므로 별도의 고유 타입을 둔다. 키는 다른 스레드로 전송할 수 없으며 역캡슐화에 전달하면 입력 길이 오류에서도 소비된다. `Secret::drop`이 할당을 반환하기 전에 저장소를 소거한다.

기능을 활성화하면 빌드는 `SPIRAL_FRODO_SOURCE`의 11개 C·헤더 파일을 [SHA-256 목록](frodo1344-source.sha256)과 대조한다. 소스는 표준형 [PQCrypto-LWEKE 고정 커밋](https://github.com/microsoft/PQCrypto-LWEKE/tree/e1edeb3af1fae0d5727683bd2f5465280ec2437a/FrodoKEM)이다. C는 `-O3 -std=gnu11`과 `_AMD64_`, `_REFERENCE_`, `_SHAKE128_FOR_A_`로 빌드하고 난수 진입점은 Rust 콜백에 연결한다. 일반 빌드는 기존 Rust 코드와 같은 `getrandom` 계약을 사용하고 난수 실패를 오류로 전파한다. 공식 KAT의 AES-256 CTR_DRBG와 실패 주입은 `cfg(test)` 모듈에만 있다.

## 재현

Spiral-KEM 루트에서 실행한다. Rust 1.99.1, GCC, Cargo, Git과 기존 Rust 구현이 사용하는 OpenSSL 개발 라이브러리가 필요하다.

```bash
set -euo pipefail
upstream=$(mktemp -d)
git -C "$upstream" init -q
git -C "$upstream" remote add origin https://github.com/microsoft/PQCrypto-LWEKE.git
git -C "$upstream" fetch --depth 1 --no-tags origin e1edeb3af1fae0d5727683bd2f5465280ec2437a
git -C "$upstream" checkout --detach FETCH_HEAD
git -C "$upstream" rev-parse HEAD
git -C "$upstream" status --porcelain=v1
sha256sum "$upstream/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp"
export SPIRAL_FRODO_SOURCE="$upstream"
export CC=gcc
cargo test --locked --manifest-path protocol_rust/Cargo.toml \
  --features frodo1344-research --lib ffi::frodo::tests -- --nocapture --test-threads=1
cargo test --locked --manifest-path protocol_rust/Cargo.toml \
  --features frodo1344-research --doc
cargo test --locked --manifest-path protocol_rust/Cargo.toml
```

KAT 입력 해시는 `05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd`다. 테스트는 전체 `count` 0~99와 필드 길이를 먼저 검증한다. 각 레코드에서 동일 시드의 연속 난수 스트림을 사용해 키 생성과 캡슐화를 실행한 다음, 제공자를 통해 역캡슐화한다. `sk`는 비밀키 저장소를 소유한 테스트 모듈에서 비교한다. 레코드 출력에는 `count`, 일치 여부, 실패 단계만 들어간다. 길이 오류는 C 호출 계수로 대조하며 키 소거 여부는 할당을 반환하기 직전의 테스트 관측값으로 확인한다. 문서의 컴파일 실패 시험은 소비된 키를 다시 전달할 수 있는지 검사한다.
