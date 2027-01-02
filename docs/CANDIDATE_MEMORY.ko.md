# 연구 후보 0950ecb의 메모리 진단과 비밀 버퍼 정리

**엄격 판정은 실패다.** [후보](RESEARCH_VALIDATION_CANDIDATE.ko.md) `0950ecb629a9da413b40e06450a16a626f4ead3c`의 깨끗한 작업 트리에서 2026-12-14에 측정했다. 표준 라이브러리 대조 판독기와 release 루프백 수집기가 각각 1로 종료했다. 정상 통신, 의도한 거부, 버퍼 정리 시험의 성공은 독립적으로 기록한다. 코드·도구체인·판정 규칙을 변경하거나 경고를 억제하지 않았다.

[기계 판독용 요약](evidence/memory-0950ecb/summary.json)에는 로컬 실행 파일과 로그의 SHA-256, 도구 종료 코드, 대조 영수증을 담았다. 원본과 해시를 대조한 결과이며 해시로 실행자 신원을 인증할 수는 없다. 요약의 `spiral_protocol-5670b8affef10daf`는 release libtest, `spiral_protocol-09a522a684551b4c`는 별도 Rust ASan 시험 파일이다. `strict_control_receipt`는 로컬 게이트 실패 후 생성한 영수증이다.

## 같은 소스에서 분리한 관측

Debian 13, Linux 6.18.64 x86-64, glibc 2.41-12+deb13u4, Valgrind 3.24.0, GCC 14.2, OpenSSL 3.5.7, Python 3.12.14. Rust 1.99.1의 [잠금 파일](../protocol_rust/Cargo.lock)과 [release 설정](../protocol_rust/Cargo.toml#L53)을 사용했다. 기본 기능으로 빌드하고 thin LTO, codegen unit 1, 디버그 정보 제거 설정을 적용했다. libtest 없는 `spiral-lab` SHA-256은 `9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8`이다. 로컬 설치한 Valgrind가 디버그 심볼을 찾도록 호스트와 해시가 같은 로더와 libc를 지정했다. OCI·WSL 빌드에는 이 판정을 적용하지 않는다.

| 대조 | 관측과 종료 코드 | 해석 |
|---|---|---|
| [표준 대조 6개](../protocol_rust/diagnostics/libtest_memory.py) | 일반 실행 모두 0. Memcheck에서 empty-main·thread-join은 0, thread-current·channel-roundtrip·libtest-default·libtest-nocapture는 각각 48 B 한 블록 `possibly lost`, 오류 1/문맥 1, 종료 99. 수집기 0, [게이트](../ci/check_memory_result.py) 1, `diagnostic_warning / failed` | libtest의 완료 채널 수신 → mpmc Context → `std::thread::current::init_current` → Thread 할당. 단독 current 호출에서도 관측했다. |
| [스레드 수명 대조 10개](../protocol_rust/diagnostics/thread_ownership.py) | current 1회·10,000회와 외부 main의 current 호출 후 return 각각 48 B, 종료 99. 나머지 7개는 0. 외부 main의 pthread_exit와 worker 1·8·64개 join 포함. 비교기 0 | 스레드 지역 소유권과 종료 경로의 영향을 지지한다. 원래 경고의 무해성은 미확정이다. |
| [수신 정리 4개](../protocol_rust/src/secret_audit.rs) | release libtest에서 8+168+12+28=216회 관측 통과. 같은 4개를 Memcheck 아래에서 실행한 `wipe-mem.log` 18–28행에 std/libtest 48 B, 종료 99 | 정리 검증과 프로세스의 엄격 메모리 판정을 구분한다. |
| [C 검사](../native_research/check_native.c) | GCC ASan·UBSan 및 누수 검사에서 실패 주입과 공개 입력 20,000건 완료, 종료 0. 별도 C Memcheck는 할당·해제 각각 6,736회, 오류·문맥 0/0, 종료 0. [Python/C 비교](../native_research/test_native.py) 12/12, 종료 0 | C 단독 하네스 범위다. |
| Rust 정리·소유권 선별 26개 | release libtest 26 통과, 실패·ignored 0, 나머지 81개는 선택 범위 밖. 별도 nightly `c980177d8`의 ASan 테스트 빌드도 동일 26개 통과. 각각 종료 0 | Rust ASan은 디버그 테스트 빌드에서 누수 검사도 켰다. 두 시험에 기록된 패닉은 PRK와 Secret 소거를 확인하는 의도된 unwind다. |

### release 루프백과 TLS 전용 대조

[수집기](../protocol_rust/memcheck.py)로 각 1회, TLS 1.3, rustls 0.23.46, tokio-rustls 0.26.6, ring 0.17.14. 표의 행 번호는 요약의 SHA-256과 대조한 각 회차의 로컬 Memcheck 로그 기준이다. 기대 코드는 애플리케이션 계약이며 99는 Memcheck가 반환한 관측값이다.

| 로그 파일 | 협상 암호군 | 오류/문맥 | 기대 → 실제 종료 | 사용 지점과 `--track-origins` |
|---|---|---:|---:|---|
| `success.log` | AES-256-GCM | 4/2 | 0 → 99 | 8–35행 Session 송신 → write_record → rustls → writev, 38–52행 Session 수신 → TLS decrypt 조건 분기. 두 출처 모두 ring `eddsa_digest` 스택 할당 |
| `finished-failure.log` | AES-256-GCM | 1/1 | 1 → 99 | 8–22행 `FrameIo::recv` → tokio-rustls → `Tls13MessageDecrypter::decrypt` 조건 분기, 출처 `eddsa_digest` |
| `tls-only-default.log` | AES-256-GCM | 4/3 | 0 → 99 | 7–17행 decrypt의 출처 `fork_finish`, 19–59행 writev·decrypt의 출처 `eddsa_digest` |
| `tls-only-aes128.log` | AES-128-GCM | 4/3 | 0 → 99 | 7–59행, 기본 TLS 대조와 같은 유형 및 출처 |
| `tls-only-aes256.log` | AES-256-GCM | 3/2 | 0 → 99 | 7–47행 writev·decrypt의 출처 `eddsa_digest` |
| `tls-only-chacha.log` | ChaCha20-Poly1305 | 0/0 | 0 → 0 | 32행 최종 통계, 경고 없음 |

정상 연결에서 인증된 CLOSE, 메시지 1개, admission 반환과 인증키 닫힘을 확인했다. Finished 변조에서는 `Error: Authentication`을 관측했다. 두 서버 모두 KEM 작업 2개, `live_keys=0`이었다. 여섯 실행에서 definite·indirect·possible 손실과 집계된 억제는 0, 여전히 도달 가능한 할당은 각 548 B였다. release에서 48 B 경고는 재현되지 않았다.

[과거 WSL 송수신](../protocol_rust/evidence/memory_followup_20261107/wsl/success.log#L195)과 [TLS 대조](../protocol_rust/MEMORY_FOLLOWUP.md)에서도 유사한 AES-GCM 경고가 있었다. [TLS 전용 실행](../protocol_rust/examples/tls_control.rs)에서도 나타나므로 경고를 Spiral KEM에 귀속할 근거는 부족하다. 스택 할당 위치만으로 초기화 누락의 원인이나 GHASH의 도구 오탐을 확정할 수 없다. 이번 수신 문맥은 같은 회차에 암호군이 기록됐다. [이전 Finished 재측정](../protocol_rust/evidence/memcheck_collector_20261126/README.md)의 사용 지점은 `accept_profile`, 출처는 `fork_finish`였다. 최초 Finished 2의 협상 정보는 여전히 근거 부족이다.

## 정상 세션 수신 경고의 Memcheck 버전 대조

**선택한 수신 경고는 Valgrind 3.24.0과 3.27.1에서 각각 3/3회 나타났다.** 여섯 회차 모두 엄격 실패다. [원래 실행 요약](evidence/memory-0950ecb/summary.json)의 정상 연결 `success.log` 38–52행을 기준으로 삼았다. 원본 SHA-256은 `89b778dd241a38a035c52b41f59e9f20cebcbd050f84f51510ba73df0433c0c0`이다. 저장소와 보존 자료에서 같은 release ELF를 두 버전으로 측정한 선행 기록은 찾지 못했다. [기존 플랫폼과 별도 대조](../protocol_rust/MEMORY_FOLLOWUP.md)는 실행 환경과 대상이 다르다.

- 사용 지점은 `Session::start::{closure#1}`의 수신 → `read_exact` → tokio-rustls → rustls `Tls13MessageDecrypter::decrypt`의 조건 분기다. 원본 38–39행의 진단은 `Conditional jump or move depends on uninitialised value(s)`다.
- 원본 51–52행에서 `--track-origins=yes`가 보고한 최초 출처는 ring `ring::ec::curve25519::ed25519::eddsa_digest`의 스택 할당이다. PID, 명령 주소, 실행 파일 경로와 프레임 접두어를 제거한 뒤 경고·호출 스택·출처 15줄을 순서대로 비교했다. 전 회차에서 원본과 일치했다.
- [실행 전 계획](evidence/memory-0950ecb/versions/plan.txt)에 따라 두 버전을 교대로 각 3회, 회차당 75초·합계 450초 한도로 실행했다. 재시도 없이 25.247초가 걸렸다. [회차별 기록](evidence/memory-0950ecb/versions/summary.json)에 바이너리와 원본 로그의 SHA-256, 정규화한 스택, 각 문맥의 행 번호, 종료 코드 및 도구 본체 해시를 담았다. 아래 경로는 비공개 원본 묶음 기준이다.

| 회차 | Valgrind | 초 | 로그와 대상 행 | 전체 오류/문맥 | Memcheck / 수집기 종료 |
|---|---|---:|---|---:|---:|
| 1 | 3.24.0 | 4.236 | `run-1/success.log` 8–22 | 4/2 | 99 / 1 |
| 2 | 3.27.1 | 3.777 | `run-2/success.log` 51–65 | 4/3 | 99 / 1 |
| 3 | 3.24.0 | 3.741 | `run-3/success.log` 23–37 | 5/3 | 99 / 1 |
| 4 | 3.27.1 | 4.311 | `run-4/success.log` 51–65 | 5/3 | 99 / 1 |
| 5 | 3.24.0 | 4.997 | `run-5/success.log` 37–51 | 3/2 | 99 / 1 |
| 6 | 3.27.1 | 4.030 | `run-6/success.log` 67–81 | 6/4 | 99 / 1 |

전체 오류 수에는 다른 문맥과 반복 보고가 들어 있다. `writev` 경고가 전 회차에 있었고 `accept_profile` 경유·`fork_finish` 출처는 2·3·4·6회차, `FrameIo::recv` 경유·`eddsa_digest` 출처는 6회차에 있었다. 각 로그에서 선택한 수신 문맥의 존재를 확인할 수 있다. 그 문맥만의 동적 발생 횟수는 미확인이다. 종료 통계의 억제 건수는 모두 0이다.

**원인 판정은 미확정이다.** 두 버전에서 같은 사용 지점과 스택 할당이 관측됐다. 이 비교만으로 미초기화 값이 실제로 만들어진 위치나 정의 상태 추적의 한계를 확정할 수 없다. 매회 임시 인증 자료와 TLS 난수, 스레드 일정이 달라질 수 있어 다른 문맥 수의 차이를 버전 효과로 귀속하지 않았다.

### 비교 환경과 재현

후보 `0950ecb629a9da413b40e06450a16a626f4ead3c`의 보존 release `spiral-lab` SHA-256은 `9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8`이다. 여섯 회차 모두 실행 전·수집 시점·실행 후 해시가 일치했다. Debian 13 x86-64, Linux 6.18.64, Xeon Platinum 8573C, glibc 2.41, OpenSSL 3.5.7, Python 3.12.14에서 같은 로더와 라이브러리를 썼다. Debian amd64 패키지 `1:3.24.0-3`과 `1:3.27.1-0.2`의 실행기 및 지원 파일을 한 세트씩 교체했다.

[후보 수집기](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/memcheck.py)에서 `--case success`만 선택했다. 옵션은 `--error-exitcode=99 --track-origins=yes --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=definite,possible`과 회차별 로그 경로다. 모든 회차에서 같은 연결의 TLS 1.3·`TLS_AES_256_GCM_SHA384`, [64바이트 에코 한 건과 인증 CLOSE](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/interop.py#L202-L246), admission 반환, 인증키 닫힘과 보유 키 0을 확인했다.

다음은 각 회차의 명령이다. 후보 루트에서 `pkg`는 해당 버전 패키지의 압축 해제 루트, `lib`는 같은 디버그 심볼을 쓸 수 있는 로더와 libc 디렉터리, `out`은 회차마다 새 결과 경로다. 동일 바이너리 대조에는 위 해시의 ELF가 필요하다. 새 빌드는 해시를 별도 기록한다.

```bash
binary="$PWD/protocol_rust/target/release/spiral-lab"
sha256sum "$binary" "$pkg/usr/libexec/valgrind/memcheck-amd64-linux"
VALGRIND_LIB="$pkg/usr/libexec/valgrind" python -B protocol_rust/memcheck.py \
  --case success --binary "$binary" --valgrind "$pkg/usr/bin/valgrind" \
  --loader "$lib/ld-linux-x86-64.so.2" --library-path "$lib" --output "$out"
```

후보에서 관련 회귀 11+7+7건이 모두 통과했다. 세 명령은 각각 종료 0이었다. 별도로 원래 표준 대조 6개를 `ci/check_memory_result.py`로 재판독한 결과는 종료 1, `diagnostic_warning / failed`이며 원래 판정 파일과 바이트 단위로 일치했다.

```bash
python -B -m unittest discover -s ci -p test_checks.py -k Memory -v
python -B -m unittest discover -s protocol_rust/diagnostics -p test_libtest_memory.py -v
python -B -m unittest discover -s protocol_rust/diagnostics -p test_thread_ownership.py -v
```

### 공개 대조와 보존 ELF로 좁힌 수신 경고의 사용 지점

**두 실행 파일 모두 TLS 인증 태그 16바이트를 비교한 결과에 따라 분기할 때 경고가 발생했다. 원인은 미확정이고 엄격 판정은 실패다.** [PR #70](https://github.com/1xvn/Spiral-KEM/pull/70)의 6회와 그 전의 [후보 기록](evidence/memory-0950ecb/summary.json)을 다시 읽었다. 새 TLS 연결이나 Memcheck 실행은 없었다. 아래 9건은 각 로그에서 선택한 문맥 하나씩이다. 독립 결함 수나 동적 발생 횟수를 뜻하지 않는다.

| 원본과 행 | 실제 호출 경로와 읽기 단계 | 사용 지점과 출처 | 엄격 결과 |
|---|---|---|---|
| `success.log` 38–52 및 위 [6회](evidence/memory-0950ecb/versions/summary.json)의 Session 수신 행 | [수신 태스크](../protocol_rust/src/channel.rs#L302-L310) → [read_record](../protocol_rust/src/channel.rs#L490-L511) → [40바이트 헤더 대기](../protocol_rust/src/transport.rs#L525-L539) → ReadExact → ReadHalf → tokio-rustls poll_read → poll_fill_buf → rustls decrypt | `decrypt+0x189` 조건 분기, ring `eddsa_digest+0xa` 스택 할당 | 모두 Memcheck 99, 수집기 1 |
| `tls-only-aes256.log` 35–47 및 `tls-only-default.log` 47–59 | [TLS 전용 서버](../protocol_rust/examples/tls_control.rs#L42-L55) → shutdown 후 EOF를 확인하는 1바이트 read → 서버 poll_read → poll_fill_buf → read_io → decrypt | 위와 같은 함수 상대 위치와 같은 스택 할당 위치 | 각각 99, 원래 묶음 수집기 1 |

모두 같은 회차의 TLS 1.3·`TLS_AES_256_GCM_SHA384`를 확인했다. Spiral 원본 39행은 분기, 40–44행은 상위 호출자, 51–52행은 출처다. 강제 AES-256 대조는 각각 36행, 37–40행, 46–47행이다. 기본 대조의 **다른** decrypt 경고(7–17행)는 `fork_finish`에서 유래했다. 송신 writev, accept_profile, FrameIo 수신, 별도 Finished 거부도 이번 문맥에 합산하지 않았다.

**두 읽기의 차이.** [보존 ELF 대조](evidence/memory-0950ecb/receive/verified.txt)에서 Spiral 호출자는 [HEADER = 40](../protocol_rust/src/wire.rs#L6)을 준비한 첫 read_exact 호출에 대응했다. 가변 길이 본문을 읽는 두 번째 호출과 위치가 다르다. TLS 전용 호출자는 120바이트 에코를 읽는 지점과 구별된다. 두 대조 모두 같은 위치에서 EOF를 기다렸다. 이 결과는 경고 시점에 앱이 대기한 읽기 작업을 식별한다. TLS가 한 번에 여러 레코드를 처리할 수 있어 해당 암호문이 DATA·CLOSE·TLS 경보 중 무엇인지는 이 기록만으로 확정할 수 없다.

**의존성 대조.** [잠금 파일](../protocol_rust/Cargo.lock)의 체크섬과 일치하는 배포 소스에서 tokio-rustls 0.26.6 `common/mod.rs:100–116,191–199`의 read_io가 process_new_packets를 호출한다. rustls 0.23.46 `conn.rs:1054` → `record_layer.rs:83` → `crypto/ring/tls13.rs:235–255`의 decrypt는 ring 0.17.14의 open_in_place로 이어진다. ring `aead/algorithm.rs:101–103`은 계산 태그와 수신 태그를 대조하고 `bb/mod.rs:27–45`는 비교 결과가 0인지 검사한다. 최적화된 로그에 이 중간 함수가 모두 표시되지는 않는다. 두 ELF의 해당 분기 바로 앞에서 길이 16을 넘긴 호출의 재배치 대상이 ring의 `ring_core_0_17_14__CRYPTO_memcmp`이며 그 반환값을 검사함을 확인했다. Spiral 자체의 레코드 복호는 [읽기 완료 뒤](../protocol_rust/src/channel.rs#L509-L515)에 진행된다.

**귀속 한계.** Memcheck가 보고한 정의 상태의 출처는 스택 공간을 할당한 곳이다. 이 정보는 할당에서 태그까지의 데이터 이동 내역을 제공하지 않는다. TLS 전용 대조에서도 동일한 사용 지점이 나타나므로 이 경고에 Spiral KEM이나 그 수신 버퍼가 반드시 필요하다는 설명은 맞지 않는다. Ed25519 결함, 실제 미초기화 값 사용, 비밀 노출 또는 도구 오탐 중 어느 것도 확정하지 않았다. [이전 별도 TLS 빌드의 상세 스택](../protocol_rust/evidence/memory_followup_20261107/local_tls/stock/aes256.log#L154-L197)도 [EOF 확인](../protocol_rust/evidence/memory_followup_20261107/local_tls/lab_source/main.rs#L26)과 같은 태그 비교를 가리킨다. [과거 GHASH 대조](../protocol_rust/MEMORY_FOLLOWUP.md#evidence-for-the-cause)는 도구 추적 한계 가설을 지지하지만 이 후보에서의 원인을 확정하지 못한다.

**PR #74에서 정한 후속 대조의 판정 기준.** 남은 질문은 같은 EOF 확인 호출에서 수신 태그가 이미 미정의로 표시되는지, 계산 태그 쪽에서 처음 그 표시가 관측되는지다. 별도 진단 빌드에서 동일한 잠금 버전과 Valgrind 3.24.0 옵션을 유지하고 [정상 TLS 전용 대조](../protocol_rust/memcheck.py#L117-L135)를 AES-256으로 고정해 루프백 1연결, 120바이트 에코 1건, 정상 shutdown, 75초 상한으로 제한한다. 태그 바이트를 기록하지 않고 같은 복호 호출의 입력 시점과 비교 직전 두 태그의 정의 상태만 구분해 기록한다. 수신 쪽이 처음부터 미정의면 입력 경로를, 수신 쪽만 끝까지 정의되고 계산 쪽이 미정의면 계산 경로를 우선 검토한다. 양쪽 모두 또는 어느 쪽도 표시되지 않거나 경고가 재현되지 않으면 판정 불가다. 이 대조도 실제 결함과 도구 오탐을 단독으로 판별하지 못한다. 정의 상태를 강제로 바꾸거나 경고를 억제하지 않는다.

#### 재판독 범위와 명령

[검산 자료](evidence/memory-0950ecb/receive/sites.json)의 각 행은 사용 지점 주소의 하위 12비트, 호출자와 사용 지점의 차이, 출처와 사용 지점의 차이다. 두 ELF에서 decrypt의 크기는 573바이트다. 4 KiB 정렬된 적재 기준에서 첫 값과 심볼 시작의 차이를 4096으로 나눈 나머지가 심볼 내부의 유일한 오프셋이다. 나머지 두 차이로 출처와 호출자를 대조한다. 이 빌드의 Memcheck 호출자 프레임은 5바이트 호출 다음 주소에서 1을 뺀 위치와 일치한다. [판독기](evidence/memory-0950ecb/receive/check.py)는 두 번째 읽기와 첫 번째 읽기를 구별한다.

문서 체크아웃 루트에서 Bash와 Python 3.12로 아래를 실행한다. 공개 검산은 기존 요약, 로그 해시 연결과 상대 위치의 일관성을 검사한다. 원본 재판독에는 해시가 일치하는 ELF와 로그가 추가로 필요하다. 공개 자료에는 호스트 경로, 세션 값과 원시 로그를 포함하지 않았다.

```bash
set -euo pipefail
ev=docs/evidence/memory-0950ecb/receive
(cd "$ev" && sha256sum -c SHA256SUMS)
python3 -I -B "$ev/check.py" | cmp - <(head -n -1 "$ev/verified.txt")
python3 -I -B -m unittest discover -s "$ev" -p test_check.py -v
```

원본 보유 환경에서는 GNU binutils 2.44로 `python3 -I -B "$ev/check.py" --originals "$rel" "$loop" "$rounds" | cmp - "$ev/verified.txt"`도 실행했다. `rel`은 두 ELF가 있는 release 디렉터리, `loop`는 원래 loopback 디렉터리(상위에 loopback.exit), `rounds`는 run-1…run-6의 상위 디렉터리다. 공개·원본 대조 모두 종료 0, [판독 회귀 7건](evidence/memory-0950ecb/receive/controls.txt)과 위 명령으로 다시 실행한 [기존 회귀 11+7+7건](evidence/memory-0950ecb/receive/regressions.txt) 모두 통과했다. 판독 성공은 기존 진단의 엄격 실패를 유지한다.

### TLS 전용 진단 빌드에서 두 태그의 정의 상태 확인

**최초 미정의 표시 위치는 판정 불가다. 엄격 메모리 검사는 실패다.** [PR #74](https://github.com/1xvn/Spiral-KEM/pull/74)의 기존 ELF 2개와 문맥 9개를 재판독했다. 당시 로그에는 두 비교 입력의 정의 상태가 없다. 2026-12-17에 [사전 계획](evidence/memory-0950ecb/tag-state/plan.txt)대로 [후보](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)의 TLS 전용 예제를 별도로 계측했다. Debian 13 x86-64에서 루프백 1연결, TLS 1.3 `TLS_AES_256_GCM_SHA384`, 120바이트 에코 한 건 일치, 양쪽 TLS shutdown과 서버 EOF를 확인했다. 수집기 실행 시간은 2.641초였고 상한은 75초였다. 재시도는 없었다.

| [원본에서 발췌한 행](evidence/memory-0950ecb/tag-state/observed.txt) | 수신 태그 | 계산 태그 | Memcheck 누적 오류 |
|---|---|---|---:|
| 35행 서버 shutdown 완료 | 관측 전 | 관측 전 | 2 |
| 36행 EOF 대기 중 복호 호출 1, rustls가 ring에 넘기기 직전 | 정의됨 | 계산 전 | 2 |
| 37행 같은 호출에서 ring이 두 태그를 비교하기 직전 | 정의됨 | 정의됨 | 2 |
| 38–39행 비교 수락 뒤 EOF | 추가 관측 없음 | 추가 관측 없음 | 2 |

[계측 코드](evidence/memory-0950ecb/tag-state/probe.c)는 16바이트 영역의 `VALGRIND_GET_VBITS` 결과가 성공이고 모든 유효성 비트가 0일 때만 `defined`를 기록한다. 태그 값이나 비트 마스크를 출력하지 않으며 정의 상태를 변경하지 않는다. 이 ELF의 `decrypt`에서 입력 관측 호출은 `0xe5bcb`, 비교 직전 관측은 `0xe5c64`다. 직후의 16바이트 `CRYPTO_memcmp` 호출(`0xe5c75`)은 계산 태그와 수신 태그를 이 순서로 받는다. 두 포인터가 관측한 주소와 같고, 반환값 분기(`0xe5c7d`)가 수락 기록(`0xe5cb6`)으로 이어지는 것을 확인했다.

7·24·32–33행의 **송신** `writev` 경고만 남았다. Memcheck는 `eddsa_digest`의 스택 할당을 출처로 보고했다. 최종 65행은 오류 2건, 문맥 1개, 억제 0건이다. [수집 결과](evidence/memory-0950ecb/tag-state/result.json)의 Memcheck 종료는 99, 수집기 종료는 1이다. 서버는 정상 반환 직전까지 도달했고, 계측 밖에서의 서버 단독 종료 코드는 측정하지 않았다. 이 회차에는 대상 수신 분기 경고가 없었다. 계측에 따른 코드·스택 배치 변화와 회차별 차이를 분리할 수 없다. 기존 release 경고의 원인, 실제 초기화 결함 여부와 도구 오탐 여부는 계속 미확정이다.

- 진단 `tls_control` SHA-256은 `9f85309422076599c97db766c836560d9ba8a0ecfd7b3c9e8dd389e83f16eee5`로 빌드 직후, 수집 시점, 종료 후 일치했다. 기존 [무계측 TLS 대조](evidence/memory-0950ecb/summary.json)의 ELF는 `e7c8fb35…`다.
- 비공개 원본 `trial/tls-only-aes256.log` SHA-256은 `51f0a8dfa702e2eeaa630378a15bb222f8e82dba3d4f81d6ab343d7320ee91ca`다. 공개 발췌는 행 번호를 붙이고 PID와 실행 경로를 제거했다. 원본 로그·ELF·결과 JSON·종료 코드와 대조했다. 공개 파일만으로 비공개 원본 전체를 검증할 수는 없다.
- 위의 메모리 회귀 11+7+7건과 기존 수신 판독 7건은 모두 종료 0이었다. 공개 자료의 무결성은 문서 체크아웃에서 `(cd docs/evidence/memory-0950ecb/tag-state && sha256sum -c SHA256SUMS)`로 확인한다.

#### 별도 진단 빌드 재현

문서 체크아웃에서 시작한다. Python 3.12와 후보의 `protocol_v01/requirements.txt`, GCC 14.2, Rust 1.99.1, Valgrind 3.24.0 헤더와 같은 버전의 실행기·Memcheck, glibc 2.41 디버그 심볼을 사용했다. 위와 같이 `pkg`와 `lib`를 절대 경로로 지정한다. 아래 명령은 새 연결 한 건을 실행하며 마지막에 수집기 종료 코드를 반환한다. [준비 스크립트](evidence/memory-0950ecb/tag-state/prepare.py)는 잠금 파일의 SHA-256을 확인하고 별도 경로에 푼 rustls 0.23.46과 ring 0.17.14 및 예제 사본에만 관측점을 넣는다. tokio-rustls는 0.26.6이다. 원래 수집기에는 `spiral-lab` 파일이 필요하며, 선택한 사례에서 실행하는 서버는 `tls_control` 하나다.

```bash
(
set -euo pipefail
umask 077
ev="$PWD/docs/evidence/memory-0950ecb/tag-state"
work=$(mktemp -d "$HOME/spiral-tag.XXXXXXXX")
git worktree add --detach "$work/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
cd "$work/src"
rustup run 1.99.1 cargo build --release --locked -j 2 \
  --manifest-path protocol_rust/Cargo.toml --target-dir "$work/base" --bin spiral-lab --example tls_control
python -I -B "$ev/prepare.py" "$work/lab"
gcc -std=c11 -O2 -fPIC -Wall -Wextra -Werror -I"$pkg/usr/include" \
  -c "$ev/probe.c" -o "$work/probe.o"
rustup run 1.99.1 cargo rustc --config "$work/lab/probe.toml" --offline --locked \
  --release -j 2 --manifest-path "$work/lab/protocol_rust/Cargo.toml" \
  --target-dir "$work/target" --example tls_control -- -C "link-arg=$work/probe.o"
bin="$work/target/release/examples/tls_control"
sha256sum "$bin" "$pkg/usr/libexec/valgrind/memcheck-amd64-linux"
rc=0
VALGRIND_LIB="$pkg/usr/libexec/valgrind" timeout --signal=KILL 75s \
  python -B protocol_rust/memcheck.py --case tls-only-aes256 --tls-control "$bin" \
  --binary "$work/base/release/spiral-lab" --valgrind "$pkg/usr/bin/valgrind" \
  --loader "$lib/ld-linux-x86-64.so.2" --library-path "$lib" --output "$work/trial" || rc=$?
echo "$rc" | tee "$work/collector.exit"
if [[ ! -s "$work/trial/tls-only-aes256.log" || ! -s "$work/trial/result.json" ]]; then
  echo "Incomplete trial in $work" >&2
  (( rc != 0 )) || rc=1
  exit "$rc"
fi
sha256sum "$bin" "$work/trial/tls-only-aes256.log" "$work/trial/result.json"
grep -E 'TLS_PROBE|ERROR SUMMARY' "$work/trial/tls-only-aes256.log"
exit "$rc"
)
```

### 같은 진단 ELF에서 수신 길이를 맞춘 대조

[정상 연결 4회의 기록과 재현 절차](evidence/matched-tls-0950ecb/README.md)에서 동일한 임시 Ed25519 인증서와 진단 ELF를 사용했다. TLS 전용 두 회차에는 `writev` 경고가 기록됐고, Spiral 두 회차에는 40바이트 헤더를 읽는 동안 복호 경고도 기록됐다. 읽기 요청 길이는 같았지만 대기 횟수와 실행 순서는 달랐다. 네 회차 모두 Memcheck가 99로 종료됐다. 원인은 미확정이며 기존 release의 엄격 실패 판정을 유지한다.

## 키와 버퍼의 관측 범위

| 경로 | 직접 확인한 범위 | 남은 한계 |
|---|---|---|
| [C 단일 사용 키](../native_research/spiral_native.c#L336) | 유효한 key·out 포인터에서 32 B 출력을 먼저 비우고 원자적으로 키를 점유한 뒤 파싱한다. [비정규 암호문](../native_research/test_native.py#L395)에서 `SP_INPUT`, 같은 핸들에 정상 입력을 다시 주면 `SP_USED`다. 두 번 모두 출력 32 B와 [아직 살아 있는 key->data 전체](../native_research/spiral_native.c#L397)의 영값을 확인했다. C 하네스에서 정상·형식 오류·암호 연산 실패 후에도 소거를 검사했다. | 정규 형식에서 재암호화가 불일치하면 대체 공유키를 선택한다. NULL key 또는 NULL out은 점유 전 반환한다. C 임시 배열의 cleanse와 최종 clear_free는 소스에서 확인했고 해제된 메모리를 읽지 않았다. |
| [Rust FFI](../protocol_rust/src/ffi.rs#L28)와 [워커](../protocol_rust/src/worker.rs#L108) | 워커 로컬 NativeKey가 C 객체를 단독 소유한다. 키를 맵에서 제거하고 `decapsulate(self, …)`가 소유권을 소비한다. C가 Rust의 `Secret<32>`에 직접 쓰고 성공·오류 시 NativeKey의 Drop이 파괴 함수를 호출한다. 잘못된 풀, 대기 취소·만료, 응답 폐기, 동시 종료와 [join](../protocol_rust/src/worker.rs#L370)을 시험했다. | 취소는 실행 중인 C 호출을 중단하지 않는다. 반환 후 취소·기한을 검사하며 전달되지 않은 결과는 소유자와 함께 폐기된다. 키 개수 회수는 공유키의 모든 복사본에 대한 영값 검사가 아니다. |
| [Secret](../protocol_rust/src/secret.rs#L30)·[PRK](../protocol_rust/src/schedule.rs#L175)·[nonce](../protocol_rust/src/records.rs#L326) | 시험용 Secret에서 정상·오류·unwind·스레드 종료·태스크 취소 뒤 해제 전 영값, PRK 가드에서 시험 배열의 정상·오류·unwind 영값, 송수신 상태에 넣은 4 B 접두어 소유자의 소거를 확인했다. | 실제 release의 각 공유키·Finished 키를 직접 읽은 관측은 없다. [임시 복사본 보호](../protocol_rust/SECRET_COPY_CLEANUP.md)는 명시된 소유 슬롯에 한정된다. |
| [수신 버퍼](../protocol_rust/src/secret_audit.rs#L90) | 처음에 전체를 초기화한 뒤 DATA·CLOSE·인증/구문 오류·CLOSE 이후 재시도에서 재획득한 같은 포인터와 용량을 확인하고 꼬리까지 검사했다. | 216은 관측 횟수다. [소유권 범위](../protocol_rust/SECRET_OWNERSHIP.md) 밖의 호출자 복제본, 레지스터·스택 spill, TLS·OpenSSL 내부, OS·스왑·덤프, 강제 종료 시 소거는 미검증이다. |

## 원본과 공개 범위

- 호스팅 [Runtime memory diagnostics #10](https://github.com/1xvn/Spiral-KEM/actions/runs/47810631108/job/146599804956)은 2026-12-07 11:29 UTC, `da98b8e`, Ubuntu 24.04, Rust 1.99.1, Valgrind 3.22.0에서 실행됐다. [#6](https://github.com/1xvn/Spiral-KEM/actions/runs/45623074577/job/139236057919)은 `cbaf58d`였다. 둘 다 작업 로그에서 48 B 재현 요약과 같은 네 대조의 실패, 게이트 종료 1을 확인했다. [#10](https://github.com/1xvn/Spiral-KEM/actions/runs/47810631108/artifacts/16054374318)과 [#6](https://github.com/1xvn/Spiral-KEM/actions/runs/45623074577/artifacts/15026661524) ZIP에는 `failure / diagnostic_warning` 영수증만 있다. 각 자식 프로세스의 원본 스택은 공개 ZIP에서 재판독할 수 없다.
- [보존된 48 B 대조](../protocol_rust/evidence/libtest_memory_20261107/result.json)를 현재 판독기로 다시 읽어 `diagnostic_warning`, 종료 1을 확인했다. [Rust 1.100.0의 64 B 네 건](../ci/README.md#L102)은 기존 판독 기록만 확보했다. 원본 재확인과 출처 판정은 미확정이다. 과거 [LSan 실행 환경 오류](../protocol_rust/evidence/secret_copy_cleanup_20261108/secret-copy-asan-sandbox.log#L180)와 [별도 실행](../protocol_rust/evidence/secret_copy_cleanup_20261108/secret-copy-asan.log#L81)도 구분한다.
- 후보의 [C ASan·UBSan](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044188/artifacts/16704480409), [Rust 파서 ASan](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044163/artifacts/16704465465), [Rust 레코드 ASan](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044277/artifacts/16704371559) ZIP과 내부 해시 69·179·701개를 대조했다. ct·frame·hello·record 각각 엔진 2,000회, 종료 0, 별도 차등 재생 52·76·68·641건 통과. 이 실행들은 파서·상태 경로에 한정된다.
- [메모리 워크플로](../.github/workflows/memory-diagnostics.yml#L54)는 [허용 필드](../ci/public_receipt.py)로 만든 영수증 한 파일만 게시하고 [업로드 결과](../ci/verify_uploaded_receipt.py)를 검증한다. [기능 영수증](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044146/artifacts/16704246598)에서도 32개 검사에 대해 stdout·stderr 해시만 확인했다. 이 두 형식에는 키·자격 증명·평문·원시 스트림을 담는 필드가 없다. 워크플로 콘솔과 별도 corpus 아카이브는 이 보장의 범위 밖이다. 이번 요약에도 세션 식별자, 원시 로그, 키 파일, 인증서, 평문을 넣지 않았다.

## 재현

후보 소스의 루트에서 [Python 의존성](../protocol_v01/requirements.txt), OpenSSL 개발 패키지, Rust 1.99.1, Valgrind와 glibc 디버그 심볼이 있는 Linux를 사용한다. 아래는 시스템 Valgrind용 Bash 예다. 이번 실행에서는 세 Python 진단기에 같은 `--loader`와 `--library-path`를 추가했다. 각 종료 코드를 독립적으로 확인한다. 스케줄과 실행 환경에 따라 TLS 경고 건수는 달라질 수 있다. 아래에서 `--no-run`으로 빌드한 뒤 Cargo가 알려 준 실행 파일을 직접 사용하는 방식은 이번 실행과 같다.

```bash
git rev-parse HEAD
out=$(mktemp -d)
vg=$(command -v valgrind)
compiler=$(rustup which --toolchain 1.99.1 rustc)
rustup run 1.99.1 cargo build --release --locked -j 2 \
  --manifest-path protocol_rust/Cargo.toml --target-dir protocol_rust/target \
  --bin spiral-lab --example tls_control
rel="$PWD/protocol_rust/target/release"
sha256sum "$rel/spiral-lab" "$rel/examples/tls_control"
python -B protocol_rust/diagnostics/libtest_memory.py --rustc "$compiler" \
  --valgrind "$vg" --output "$out/memory"
python -B protocol_rust/diagnostics/thread_ownership.py --rustc "$compiler" \
  --valgrind "$vg" --output "$out/thread-ownership"
python -B ci/check_memory_result.py "$out/memory/result.json" --verdict "$out/memory-review.json"
echo "gate=$?"
python -B protocol_rust/memcheck.py --binary "$rel/spiral-lab" \
  --tls-control "$rel/examples/tls_control" --valgrind "$vg" --output "$out/loopback"
echo "loopback=$?"
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 make -C native_research sanitize
make -C native_research check PYTHON=python
make -C native_research build/check_memcheck
"$vg" --error-exitcode=99 --track-origins=yes --leak-check=full --show-leak-kinds=all \
  --errors-for-leak-kinds=definite,indirect,possible --log-file="$out/native-mem.log" \
  "$PWD/native_research/build/check_memcheck"
filters=(worker::tests:: secret::tests:: secret_audit:: secret_state_tests::
  records::tests::nonce_owner schedule::tests::original_key_schedule_vector
  handshake::tests::transport_failure_and_canceled_handshake_release_native_key
  handshake::tests::random_failure_before_and_after_keygen_has_no_fallback)
rustup run 1.99.1 cargo test --release --locked --manifest-path protocol_rust/Cargo.toml \
  --target-dir protocol_rust/target --lib --no-run --message-format=json > "$out/tests.jsonl"
bin=$(python - "$out/tests.jsonl" <<'PYTEST'
import json, sys
with open(sys.argv[1]) as f:
    paths = [r["executable"] for r in map(json.loads, f) if r.get("executable")
             and "lib" in r["target"]["kind"] and r["profile"]["test"]]
path, = paths
print(path)
PYTEST
)
"$bin" "${filters[@]}" --test-threads=1 --nocapture
"$vg" --command-line-only=yes --tool=memcheck --leak-check=full --show-leak-kinds=all \
  --num-callers=40 --errors-for-leak-kinds=definite,indirect,possible --error-exitcode=99 \
  --track-origins=yes --log-file="$out/wipe-mem.log" "$bin" secret_audit:: --test-threads=1 --nocapture
echo "wipe_mem=$?"
```

Rust ASan은 `nightly-2026-11-07`과 별도 대상 디렉터리에서 위 필터를 사용한다. 이번 실행은 cargo의 `--no-run` 출력에 표시된 테스트 ELF를 직접 실행했고 `__asan_init` 심볼을 확인했다.

```bash
RUSTFLAGS="-Zsanitizer=address -Cdebuginfo=1 -Cforce-frame-pointers=yes -Coverflow-checks=yes -Cdebug-assertions=yes" \
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 LSAN_OPTIONS=exitcode=23 \
rustup run nightly-2026-11-07 cargo test -j 2 --manifest-path protocol_rust/Cargo.toml \
  --locked --target-dir "$out/asan-target" --target x86_64-unknown-linux-gnu --lib \
  -- "${filters[@]}" --test-threads=1 --nocapture
```

[후속 TLS 송신 레코드 길이 대조](evidence/tls-record-lengths-0950ecb/README.md)에서는 같은 진단 ELF를 사용한 별도 네 연결에서 클라이언트 쓰기 16건마다 TLS 레코드 헤더가 하나씩 관측됐다. 두 경로의 헤더 길이 필드는 163·1,249·137·74바이트로 같았다. 서버의 읽기 대기 순서는 달랐고 네 회차 모두 Memcheck 종료 99, 수집기 종료 1이었다. 이 관측으로 서버의 수신 시점이나 경고 원인을 확정할 수 없다.

[서버 레코드 처리와 읽기 대기](evidence/tls-receive-records-0950ecb/README.md)를 함께 기록한 별도 진단 빌드에서는 Spiral 두 연결 모두 7번째 읽기의 두 번째 폴링 중 74바이트와 19바이트 레코드를 연속으로 처리했다. 출력된 복호 경고는 한 연결에서는 이 중 74바이트 처리 구간에, 다른 연결에서는 5번째 읽기의 첫 폴링 중 137바이트 처리 구간에 있었다. 네 회차 모두 Memcheck 종료 99, 수집기 종료 1이다. 경고 원인은 미확정이다. 이 관측을 기존 release나 과거 진단의 개별 경고에 소급하지 않는다.

[클라이언트 TLS 종료를 늦춘 대조](evidence/tls-shutdown-polls-0950ecb/README.md)에서는 같은 진단 ELF로 서버가 마지막 17바이트 본문을 읽고 다음 읽기에서 대기할 때까지 기다렸다. 네 연결 모두 74바이트와 19바이트 레코드가 서로 다른 읽기에서 처리됐다. Spiral 두 연결에서 TLS 종료를 시작하기 전 각각 74바이트와 137바이트 처리 구간에 복호 경고가 출력됐다. 두 레코드를 같은 폴링에서 처리하지 않아도 경고가 관측됐다. Memcheck 네 회차 모두 99, 수집기 1이며 엄격 실패와 원인 미확정을 유지한다.

[TLS 전용 송신 경계 대조](evidence/tls-writev-0950ecb/README.md)에서 두 번째 응답의 94바이트 벡터 중 마지막 16바이트를 추적했다. 복사 직전 원본 16바이트에 이미 Memcheck 미정의 표시가 있었고, 같은 버퍼의 `writev` 구간 [78, 94)에서도 16바이트에 표시가 있었다. 두 실행 모두 기존 송신 경고가 재현됐다. 이 진단 빌드의 관측만으로 실제 초기화 결함이나 도구 오탐을 확정할 수 없다. 엄격 실패 판정을 유지한다.

[같은 진단 바이너리의 반환 경계 관측](evidence/tls-return-0950ecb/README.md)에서는 TLS 전용 연결 한 건에서 seal 호출이 반환된 직후부터 결과 16바이트 모두에 Memcheck 미정의 표시가 있었다. 같은 스레드와 저장 위치를 대조했고, 복사 직전과 `writev`의 [78, 94)에서도 같은 수의 바이트에 표시가 있었다. 정상 응답 4건과 종료를 확인했지만 송신 경고가 재현됐다. Memcheck 99, 수집기 1로 엄격 실패다. 다음 확인 범위는 결과를 만들어 반환하는 단계이며 최초 발생 위치와 원인은 미확정이다.

[반환 슬롯 기록 직후 대조](evidence/tls-slot-0950ecb/README.md)에서 같은 진단 ELF의 정상 TLS 연결 한 건을 관측했다. 실행된 성공 경로는 16바이트 전체를 한 명령으로 기록했다. 바로 다음 명령에서 이미 16바이트 모두에 Memcheck 미정의 표시가 있었고, 반환 직후·복사 직전·같은 `writev`에서도 표시가 있었다. 이 기록 명령에서 쓰기 누락은 확인되지 않았다. 실제 초기화 결함과 도구 표시 문제를 구분할 근거는 부족하다. 엄격 실패와 원인 미확정을 유지한다.
