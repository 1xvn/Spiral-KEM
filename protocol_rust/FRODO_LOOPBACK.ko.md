# FrodoKEM-1344-SHAKE 루프백 기능 시험

이 실행 경로는 `frodo1344-research`를 켠 `frodo_loopback` 예제로 한 연결을 처리한다. 서버는 `127.0.0.1`의 임의 포트에 바인딩한다. 라이브러리 진입점도 TCP 양 끝 주소가 루프백인지 검사한다. 기존 `spiral-lab`은 `0xF001`로 동작한다. [제공자와 빌드](FRODO_PROVIDER.ko.md) · [프레임 명세](FRODO_WIRE_PROFILE.ko.md)

## 검증 범위

- 기존 Rustls의 TLS 1.3 설정, 로컬 CA 검증과 정확한 DNS SAN 확인을 재사용한다. Frodo는 ALPN `spiral-kem/2-lab`과 TLS exporter 라벨 `EXPORTER-SpiralKEM-v2-lab`을 사용한다. 서버는 SNI를 확인하며 클라이언트 인증서는 이 시험에서 요구하지 않는다.
- ClientHello는 단일 프로필 튜플, 서버 이름, 서비스, 해당 연결의 32바이트 exporter를 포함한다. 서버는 이 값을 확인한 뒤 키를 생성한다. 클라이언트는 ServerHello의 프로필, 키 핀의 유효 기간·폐기 상태, 실제 Ed25519 서명을 확인한 뒤 캡슐화한다.
- 서명의 도메인은 `SpiralKEM-Proto-v2-lab`이다. 서명 입력은 도메인 접두부 뒤에 `V32(CH)`와 `V32(SH 헤더와 서명 앞 본문)`을 결합한다. 클라이언트 Finished에 쓰는 해시는 전체 CH·SH와 CK 헤더·`V32(CT)`를 포함한다. 서버 Finished에 쓰는 해시는 전체 CH·SH·CK와 SF 헤더를 포함한다. 양쪽은 MAC을 상수 시간 비교 API로 확인한다. 프로필별 HKDF 정보는 프로토콜 ID, 버전, suite를 포함한다.
- 세션은 기존 `Session`의 ChaCha20-Poly1305와 순번·CLOSE 상태를 사용한다. SPK2 DATA·CLOSE 헤더의 suite는 `0xF103`이며, 원본 헤더를 AEAD AAD에 포함한다. DATA 한도는 기존 16,384바이트 평문을 적용한다. 수신 DATA의 고정 공개 메시지를 바이트 단위로 비교한다. 각 클라이언트·서버는 인증된 CLOSE를 송신·수신하고 TLS 종료까지 기다린다.
- 호환되지 않는 `0xF001` 클라이언트는 ALPN에서 거부한다. 드라이버는 기존 프로필만으로도 별도의 양성 세션을 실행하고, Frodo가 신뢰하지 않는 시험 CA로 동일 TLS 서버를 검증하는 음성 대조도 실행한다.

## 재현

Spiral-KEM 루트에서 Rust 1.99.1, GCC, OpenSSL 개발 라이브러리, 기존 `interop.py` 의존성이 설치된 Python을 사용한다. 드라이버는 `interop.identities`로 비공개 임시 디렉터리에 시험 CA·키·서명 핀을 만든다. 실행 후 임시 디렉터리를 제거하며 결과에는 명령, 로그와 검증 상태를 보존한다.

```bash
export CC=gcc
export SPIRAL_FRODO_SOURCE=/path/to/pinned/PQCrypto-LWEKE
export CARGO_TARGET_DIR="$PWD/protocol_rust/target"
cargo build --locked --manifest-path protocol_rust/Cargo.toml \
  --features frodo1344-research --example frodo_loopback --bin spiral-lab
out=$(mktemp -d)
python -B protocol_rust/frodo_loopback.py \
  --frodo "$CARGO_TARGET_DIR/debug/examples/frodo_loopback" \
  --legacy "$CARGO_TARGET_DIR/debug/spiral-lab" --out "$out/rust-loopback"
```

각 시나리오의 `processes.json`에 실제 서버·클라이언트 명령과 종료 코드가 있다. stdout에는 프레임 유형·실측 길이·선택 프로필과 검증 상태가 기록된다. exporter와 transcript는 각각 해시만 기록한다. 검증 범위는 로컬 기능 연동이다.
