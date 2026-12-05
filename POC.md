# TCP 수집기 PoC

이 PoC의 판정 대상은 두 가지다. 인라인에서는 선택한 구간의 소켓과 버퍼 값이 커널 기준값과 일치해야 한다. 미러에서는 하나의 고정 관측 구간 동안 필터를 통과한 TCP 데이터를 방향별로 세면서 기존 패킷 소비자가 입력을 모두 받아야 한다. 두 경로를 별도 CLI로 호출해 TUI 렌더링 비용이 측정에 섞이지 않게 했다.

## 빌드와 재현

저장소 루트의 PowerShell에서 실행한다. 개발 컨테이너에서 x86_64 musl 실행 파일을 빌드한다. 별도의 시험 컨테이너가 QEMU 소프트웨어 에뮬레이션으로 Linux 6.12.y를 부팅한다. 게스트의 veth 두 개만 사용하며 호스트 NIC와 BPF 권한은 필요하지 않다.

```powershell
docker build -t session-finder-dev .
docker run --rm --mount "type=bind,source=${PWD},target=/work" -v session-finder-registry:/usr/local/cargo/registry session-finder-dev sh build.sh
docker build -f tests/Dockerfile.vm -t session-finder-vm .
docker run --rm --network none --mount "type=bind,source=${PWD},target=/work,readonly" session-finder-vm
```

검증 스크립트는 게스트가 두 수집기 시험을 모두 통과한 경우에만 성공한다. 빌드 결과는 `target/release/session-finder`다. Rust eBPF를 별도로 컴파일해 ELF를 실행 파일 안에 포함한다. 운영 장비에 컴파일러나 Python은 필요하지 않다. Python은 실험 입력과 독립 검증용이다.

현재 테스트랩은 매 실행마다 새 게스트를 부팅한다. PowerShell에서 아래 명령 중 원하는 시험을 선택하면 현재 소스 빌드부터 시험 종료 코드 반환까지 진행한다. 이미 빌드된 바이너리로 테스트 입력만 반복할 때는 위 마지막 Docker 명령의 이미지 이름 뒤에 시험 이름을 붙인다.

| 명령 | 시험 범위 | 통과 조건 |
|---|---|---|
| `.\tests\run.ps1 smoke` | 인라인 마크·netns·메모리와 generic XDP·TPACKET_V2 회귀 | 커널 기준값, 방향별 바이트, 링에 도착한 프레임이 기대값과 일치 |
| `.\tests\run.ps1 scale` | 인라인에서 실제 TCP 연결 3,000개를 유지한 뒤 미러에서 서로 다른 tuple 3,000개를 주입 | 마크가 있는 수신 소켓 3,000개, 미러 키 3,000개, 삽입 실패 0건, 각 결과 100행 |
| `.\tests\run.ps1 reconnect` | 동일 tuple에서 RST 이후 다른 초기 시퀀스로 재접속 | 새 연결에 7바이트만 귀속. 기존 연결은 100바이트 |
| `.\tests\run.ps1 live` | 수명·만료·지속 수집·터미널 | 재전송·FIN·RST·중간 관측, CIDR/VLAN/포트 범위, 3,000개 재사용과 TUI 조작을 확인 |

첫 Red 테스트에서는 재접속 전후 100+7바이트가 합산됐다. 현재는 새 SYN에서 세대를 구별하며 같은 입력의 결과는 7바이트다. M1~M3 시험과 기존 PoC 결과를 아래에 기록한다.

## 인라인 데이터 경로

```sh
session-finder inline --netns /run/netns/proxy --mark 0x110 --mask 0xfff --samples 12 --interval 5 --min-age 30 --min-memory 1048576
```

마크는 예시다. 선택한 구간의 실제 netns 경로와 값·마스크를 준다. 현재 netns를 쓰려면 경로를 생략한다. 한 수집 워커가 한 구간을 담당하므로 cookie의 범위도 해당 netns로 고정된다. 다른 netns 진입에는 setns 권한, 마크 조건에는 대상 netns의 관리 권한이 필요하다.

1. netns 진입 후 주소군별 전용 netlink 소켓으로 ESTABLISHED·CLOSE_WAIT를 덤프한다. `INET_DIAG_BC_MARK_COND`를 커널에서 적용한다. LISTEN과 TIME_WAIT는 제외한다.
2. 응답을 순차 디코딩해 cookie, 양 끝점, 상태, 실제 소켓 마크와 SKMEMINFO의 바이트 값을 읽는다. 누락된 필수 속성, 오류 응답, 잘림, 덤프 중단은 오류로 반환한다. 두 주소군이 끝난 뒤에만 해당 표본을 출력한다.
3. cookie별 최초 관측 시각을 유지하고 두 주소군의 덤프가 모두 완료된 뒤 새 테이블을 게시한다. 사라진 cookie는 완성된 표본 경계에서 정리한다. 시간은 관측 하한이다. 설정된 나이·메모리 조건 중 하나를 만족하는 소켓을 수신 할당량과 송신 대기량의 합으로 정렬해 최대 100행 출력한다. 조건 생략 시 첫 표본도 출력해 장비 대조에 쓸 수 있다.

## 미러 데이터 경로

```sh
session-finder mirror --iface mirror0 --iface mirror1 --port 443 --seconds 30 --capacity 262144
```

한 호출의 인터페이스들은 한 관측 도메인이다. 같은 패킷이 양쪽 포트로 복제되는 구성이라면 중복을 피하도록 입력 포트를 선택한다. Aya가 지정한 포트들에 SKB 모드 XDP 링크를 만들고 모든 링크가 성공한 뒤 관측 창을 시작한다. 초기 부착 도중 들어온 패킷도 집계될 수 있다. 링크는 프로세스 소유이며 부분 부착 실패 시 함께 정리된다.

| 항목 | PoC 동작 |
|---|---|
| 파싱 | Ethernet, 단일 VLAN, IPv4 및 TCP 옵션 길이, 확장 헤더 없는 IPv6 TCP. 헤더 경계와 IP 선언 길이를 검사 |
| 선별 | 양 끝점 중 하나가 지정 포트인 TCP를 집계. 포트 0은 전체 TCP. IP 단편·지원 밖의 확장 헤더·이중 VLAN 등은 생략 |
| 키 | 주소군, VLAN, 주소·포트 순으로 정렬한 두 끝점. untagged 값은 65535 |
| 값 | 방향별 64비트 패킷/데이터 바이트, 최초·최근 관측 단조 시각. 재전송 포함. 순수 ACK 데이터는 0 |
| 포화 | 고정 용량 공유 hash map, 동시 최초 삽입은 NOEXIST 후 재조회. 실패·미지원·비정상 헤더는 별도 per-CPU 계수. 모든 분기에서 XDP_PASS |
| 출력 | --seconds 주기로 부착 상태에서 map을 순회하며 상위 100개를 게시한다. 기본 CLI는 한 표본, --watch와 TUI는 지속 수집한다. 일반 트래픽 경로에 사용자 공간 이벤트가 없음 |

한 행은 현재 관측 중인 연결 세대다. SYN 방향·초기 시퀀스와 종료 상태를 비교해 새 세대와 재전송을 구분한다. 수집기는 쓰기 버전이 안정적인 값만 게시한다. 만료 후보는 별도 BPF 프로그램에서 마지막 시각과 버전을 재검사한 뒤 회수한다. 패킷에서 SYN과 종료를 모두 놓친 경우에는 같은 tuple을 유휴 만료까지 하나로 관측할 수 있다.

## 2026-12-03 실험 결과

M3 빌드에서 Linux 6.12.120 게스트의 `smoke`, `scale`, `reconnect`, `live` 네 시험이 모두 통과했다. `live`는 인라인 연결 3,000개를 만들고 닫아 0개로 복귀하는 과정을 두 번 확인했다. 미러는 3,000개 슬롯이 유휴 만료된 후 다른 3,000개 키를 삽입 실패 없이 받았다. 가상 터미널에서 네 구간 전환, CLI 메모리 값 대조, 양방향 바이트, 상세·필터·종료를 확인했다. Rust 단위 테스트는 수명 전이와 오류 발생 시 마지막 정상 표본 보존을 검증한다.

Docker에서 x86_64 musl 릴리스를 빌드하고 ELF의 INTERP와 NEEDED 항목이 없음을 확인했다. 아래 통합 시험 커널은 Alpine Linux 6.12.120-0-virt, 환경은 QEMU TCG 2 vCPU, 1 GiB RAM이다.

| 시험 | 관측 결과 |
|---|---|
| 인라인 4개 구간 | IPv4·IPv6 루프백에 서로 다른 SO_MARK의 연결을 만들었다. 각 쿼리는 1개 소켓을 반환했고 cookie·수신 할당량·송신 대기량이 같은 소켓의 `ss -ntemHO`와 일치했다. 4개 값을 포함하는 마스크와 최소 관측 1초 조건을 적용하면 첫 표본 0행, 다음 표본 4행이었다. |
| generic XDP | veth 부착 중 iproute2의 XDP 모드 값이 2(SKB)였다. 두 번째 수집기의 중복 부착은 실패했고 원래 수집기가 끝난 후 부착이 해제됐다. |
| 바이트 및 패킷 전달 | 100바이트 데이터와 그 재전송, 역방향 순수 ACK와 40바이트 응답을 주입했다. A→B 200바이트/2패킷, B→A 40바이트/2패킷이었다. 포트 불일치, 용량 1인 map에 두 번째 키 삽입, IP 선언 길이보다 짧은 패킷을 포함한 7개 프레임 모두 TPACKET_V2 링에서 원본과 일치했다. 삽입 실패 1건과 비정상 헤더 1건도 확인했다. |
| 미러 용량 | 90초 관측 창에서 서로 다른 키 200,000개를 유지했다. `tuples=200000 unsupported=0 malformed=0 insert_failed=0`이었고 상위 100행만 출력했다. |

물리 NIC의 실제 PPS와 DPI 처리량 변화, 20만 논리 연결의 인라인 덤프 비용, 장시간 운용 중 메모리 변화는 후속 실측 대상이다.

v0.3.0에서 0개·3,000개 세션의 반복 수집 비용과 조회 필터의 영향을 비교한 결과는 [기능·성능 조사](PERFORMANCE.md)에 기록했다. 같은 테스트랩에서 `./tests/run.ps1 profile`로 재현할 수 있다.

후속 작업의 순서와 완료 기준은 [프로젝트 마일스톤](README.md#마일스톤)에서 관리한다.
