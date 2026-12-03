# FrodoKEM-1344-SHAKE 로컬 전송 프로필

`frodo1344-research`에서 `wire::frodo`를 명시적으로 선택한다. 이 단계는 ServerHello의 서버→클라이언트 전달과 ClientKey의 클라이언트→서버 전달을 메모리에서 검증한다. 현재 네트워크 핸드셰이크와 `0xF001`의 공개 API는 SPK1·SKW1을 사용한다. Frodo의 TLS 진입점, ClientHello 협상, 서명·Finished 인증, ServerFinished와 데이터 레코드는 이후 통합 범위다. [기존 명세 §§3–4](../protocol_v01/SPEC_v0.1.md) · [PR #35 프레임 설계](../code/dgh_rrt/UNSTRUCTURED_LWE_ALTERNATIVES.ko.md) · [1단계 제공자](FRODO_PROVIDER.ko.md)

## 고정 프로필과 인코딩

- Magic은 ASCII `SPK2`, 헤더 문법 버전은 `0x0002`다. 로컬 등록값 `(suite=0xF103, KEM ID=0x0003, 개정=0x0001)`은 표준형 FrodoKEM-1344-SHAKE를 식별한다. 6바이트 튜플의 정수 및 모든 프레임 길이는 big-endian이다. 헤더 suite는 두 메시지에서 모두 `0xF103`이다.
- 공개키는 참조 구현의 16바이트 행렬 시드와 패킹된 행렬의 원본 21,520바이트다. 암호문은 참조 구현의 두 패킹 블록과 64바이트 salt로 구성한 원본 21,696바이트다. 두 객체는 `V32`(4바이트 길이 뒤 원본 바이트)로 전송한다.
- SPK1과 같은 폭·위치의 40바이트 헤더를 사용한다. flags는 0, SID는 0이 아닌 16바이트다. ServerHello의 type/direction/sequence는 `02/01/0`, ClientKey는 `03/00/1`이다. ClientKey의 SID는 활성 로컬 문맥과 일치해야 한다. 헤더의 4바이트 길이는 본문 전체를 포함한다.
- 이 로컬 프로필의 ServerHello 제안 목록은 등록한 Frodo 튜플 하나다. 본문의 제안과 선택 튜플이 모두 고정값과 같아야 한다. ClientKey는 별도 본문 튜플을 갖지 않으며 헤더 버전, suite와 예상 SID로 고정 문맥을 확인한다.

| 메시지 | 헤더 다음 본문 필드 | 본문 B | 전체 B | 인증 콜백의 원본 접두부 B |
|---|---|---:|---:|---:|
| ServerHello | 버전 2 + 제안 수 1 + 제안 6 + 선택 6 + 서버 난수 32 + 인증 키 ID 32 + PK 길이 4 + PK 21,520 + 서명 64 | 21,667 | 21,707 | 21,643 |
| ClientKey | CT 길이 4 + CT 21,696 + Finished 32 | 21,732 | 21,772 | 21,740 |

ServerHello의 인코더는 최종 길이가 적힌 헤더와 서명 앞까지의 원본을 서명 콜백에 전달한다. 이 바이트들은 향후 `V32(ClientHello)`와 함께 도메인 분리된 서명 입력에 들어간다. ClientKey의 인코더는 최종 길이가 적힌 헤더와 `V32(CT)`를 Finished 콜백에 전달한다. 향후 키 확인에서는 기존 CH·SH와 이 접두부를 결합한다. 로컬 왕복 시험의 서명·Finished는 공개 고정 바이트이며, 디코더는 이를 그대로 반환한다.

수신 측은 예상 메시지의 헤더를 먼저 검사하고 그 프로필·메시지의 정확한 길이만 본문에 허용한다. 이후 실제 전체 길이, 본문 튜플, `V32` 길이, 끝 위치를 확인한다. 실패는 `Error::Input`이다. 디코더는 할당 없이 원본 바이트에서 정확한 크기의 참조를 얻는다. 기존 SKW1의 길이 규칙을 큰 Frodo 프레임에 맞춰 넓히지 않는다.

## 재현

1단계의 고정 PQCrypto-LWEKE 체크아웃을 사용하고, Spiral-KEM 루트에서 실행한다.

```bash
export CC=gcc
export SPIRAL_FRODO_SOURCE=/path/to/pinned/PQCrypto-LWEKE
cargo test --locked --manifest-path protocol_rust/Cargo.toml \
  --features frodo1344-research --lib wire::frodo::tests -- --nocapture --test-threads=1
env -u SPIRAL_FRODO_SOURCE cargo test --locked --manifest-path protocol_rust/Cargo.toml
```

공식 KAT SHA-256을 확인하고 `count=0`의 공개키·암호문만 프레임으로 왕복한다. 기대 프레임은 별도 고정 필드와 오프셋으로 조립한다. 실제 제공자 대조에서는 로컬 키와 암호문을 두 코덱에 통과시킨다. 잘못된 프레임의 디코더가 오류를 반환한 뒤 C 호출 수가 늘지 않는지 관찰하고, 정상 프레임의 캡슐화·역캡슐화에서 공유 비밀이 일치하는지 검사한다. 이 대조는 소켓이나 인증 완료를 전제로 하지 않는다.
