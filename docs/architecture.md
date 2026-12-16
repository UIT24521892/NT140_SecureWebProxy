# Kiến trúc hệ thống: NT140 Secure Web Gateway Lab

> **Nguồn chuẩn là `spec.md`.** File này tổng hợp lại kiến trúc từ spec và từ cấu hình thật trong repo, để đọc nhanh và đưa vào báo cáo. Nếu file này lệch với spec hoặc config, hãy tin spec/config và sửa file này.
>
> - Đối chiếu trên nhánh `feat/thr-7` (commit `d19cdfb`), ngày 2026-12-16.
> - Khi viết file này **không** chạy lab. Mọi khẳng định về hành vi runtime đều dẫn về `docs/verify-log.md`, `docs/t15-findings.md` hoặc log đã có, không phải đo mới. Ngoại lệ duy nhất là chỗ ghi rõ "đã kiểm 16/12" (người duyệt kiểm bằng lệnh chỉ đọc).
> - Ký hiệu nguồn: `file:dòng` là dòng trong repo; `spec §x` là mục trong `spec.md`.

## Mục lục

1. [Tổng quan](#1-tổng-quan)
2. [Topology mạng](#2-topology-mạng)
3. [Thành phần](#3-thành-phần)
4. [Egress enforcement: vì sao client không thể đi vòng](#4-egress-enforcement-vì-sao-client-không-thể-đi-vòng)
5. [Luồng xử lý request](#5-luồng-xử-lý-request)
6. [Cấu hình Squid: `squid.conf` và `conf.d/`](#6-cấu-hình-squid-squidconf-và-confd)
7. [PKI: hai CA tách biệt](#7-pki-hai-ca-tách-biệt)
8. [Render template và biến môi trường](#8-render-template-và-biến-môi-trường)
9. [Quét malware: ICAP + ClamAV](#9-quét-malware-icap--clamav)
10. [Logging và observability](#10-logging-và-observability)
11. [Điểm lệch cần nhóm xác nhận](#11-điểm-lệch-cần-nhóm-xác-nhận)

---

## 1. Tổng quan

Lab dựng một **Secure Web Gateway** (SWG) dạng explicit forward proxy bằng Docker Compose (project `nt140-swg`, `docker-compose.yml:3`):

- **Squid 6.14** (gói `squid-openssl` trên `ubuntu:24.04`) là điểm kiểm soát duy nhất: xác thực, ACL theo mạng/nhóm/giờ/danh mục, SslBump, ICAP client, cache, delay pool, log (spec §2.1; phiên bản theo `docs/verify-log.md` dòng 10).
- **c-icap + ClamAV** quét nội dung tải xuống qua ICAP RESPMOD (spec §7).
- **testweb** (nginx) giả lập Internet trên các hostname `*.lab.test` (spec §2.3, §8).
- Hai client: **client-staff** (managed, tin Proxy CA) và **client-guest** (BYOD, không tin Proxy CA) (spec §9).
- Máy host cũng dùng được proxy qua cổng publish `3128`; khi đó host được xử lý như nguồn **không phải guest**, tức phải xác thực (spec §5.3).

---

## 2. Topology mạng

### 2.1 Sơ đồ

```mermaid
flowchart LR
    subgraph HOSTBOX["Máy host chạy Docker"]
        BROWSER["Trình duyệt hoặc curl trên host"]
        PUB["Cổng publish trên PUBLISH_ADDR<br/>mặc định 127.0.0.1<br/>3128 squid · 7890 HTML · 7891 WebSocket"]
    end

    subgraph LS["lan_staff · 10.10.0.0/24 · internal: true"]
        STAFF["client-staff<br/>10.10.0.101<br/>MANAGED=1, tin Proxy CA"]
    end

    subgraph LG["lan_guest · 10.20.0.0/24 · internal: true"]
        GUEST["client-guest<br/>10.20.0.101<br/>MANAGED=0, chỉ tin Public CA"]
    end

    SQUID["squid · cổng 3128<br/>lan_staff 10.10.0.10<br/>lan_guest 10.20.0.10<br/>svc 10.30.0.10<br/>wan 172.30.0.10"]
    SNIFFER["sniffer · nicolaka/netshoot:v0.13<br/>network_mode service:squid<br/>profile capture"]

    subgraph SVC["svc · 10.30.0.0/24 · internal: true"]
        ICAP["icap · c-icap<br/>10.30.0.20:1344<br/>service virus_scan"]
    end

    CLAM["clamav · clamav-debian:1.4<br/>svc 10.30.0.21 · wan 172.30.0.21<br/>clamd 3310 + freshclam"]
    SOCK[("volume clamd-sock<br/>unix socket clamd.sock")]

    subgraph WAN["wan · 172.30.0.0/24 · có route ra ngoài"]
        TESTWEB["testweb · nginx<br/>172.30.0.50 · 80/443<br/>13 alias *.lab.test"]
        GOACCESS["goaccess 1.9.3<br/>172.30.0.60<br/>profile dashboard"]
        TCPECHO["tcpecho · socat<br/>alias tcpecho.lab.test<br/>profile p2"]
    end

    LOGS[("./logs/squid<br/>access.log · access_lab.log<br/>access_tls.log · cache.log")]
    NET(("Internet thật"))

    STAFF -->|"proxy 10.10.0.10:3128"| SQUID
    GUEST -->|"proxy 10.20.0.10:3128"| SQUID
    BROWSER --> PUB
    PUB -->|"3128"| SQUID
    PUB -->|"7890, 7891"| GOACCESS
    SQUID -->|"ICAP RESPMOD"| ICAP
    ICAP -->|"clamd_mod qua socket"| SOCK
    SOCK --- CLAM
    SQUID -->|"HTTP/HTTPS từ 172.30.0.10"| TESTWEB
    SQUID -->|"site thật, qua NAT của wan"| NET
    CLAM -->|"freshclam"| NET
    SQUID --> LOGS
    LOGS -.->|"đọc access.log, ro"| GOACCESS
    SNIFFER -.-|"chung network namespace"| SQUID
```

Cách đọc sơ đồ:

- `squid` là **một container** gắn vào cả 4 network, mỗi network một IP. `clamav` gắn vào 2 network (`svc` để phục vụ, `wan` để freshclam tải chữ ký) (`docker-compose.yml:45-49`, `:174-176`).
- `icap` nói chuyện với `clamd` qua **unix socket** trên volume `clamd-sock`, không qua TCP 3310. Cổng 3310 chỉ dùng cho healthcheck (`docker/icap/clamd_mod.conf:6`, spec §7, `docs/verify-log.md` dòng 31).
- `sniffer`, `goaccess`, `tcpecho` chỉ chạy khi bật profile tương ứng (`capture`, `dashboard`, `p2`), nên `make up` mặc định không có chúng (`docker-compose.yml:102`, `:192`, `:110`).

### 2.2 Bảng network và IP

Nguồn: `docker-compose.yml:13-24` (subnet, `internal`) và các khối `networks:` của từng service; spec §2.2.

| Network | Subnet | `internal` | Thành viên (IP cố định) |
|---|---|---|---|
| `lan_staff` | 10.10.0.0/24 | **true** | squid 10.10.0.10, client-staff 10.10.0.101 |
| `lan_guest` | 10.20.0.0/24 | **true** | squid 10.20.0.10, client-guest 10.20.0.101 |
| `svc` | 10.30.0.0/24 | **true** | squid 10.30.0.10, icap 10.30.0.20, clamav 10.30.0.21 |
| `wan` | 172.30.0.0/24 | false | squid 172.30.0.10, clamav 172.30.0.21, testweb 172.30.0.50, goaccess 172.30.0.60; tcpecho không có IP cố định, chỉ có alias `tcpecho.lab.test` |

### 2.3 Cổng publish ra host

| Service | Cổng host → container | Bind | Ghi chú | Nguồn |
|---|---|---|---|---|
| squid | 3128 → 3128 | `${PUBLISH_ADDR:-127.0.0.1}` | Proxy cho trình duyệt/curl trên host. Nguồn từ host **không** thuộc `net_guest`, nên phải xác thực | `docker-compose.yml:50-51` |
| goaccess | 7890 → 7890 | như trên | HTML report do busybox `httpd` phục vụ | `docker-compose.yml:196-200`, `:210` |
| goaccess | 7891 → 7891 | như trên | WebSocket real-time của goaccess. Server này chỉ nhận handshake WS, không trả HTML | `docker-compose.yml:197-198`, `docs/verify-log.md` dòng 52 |

- ICAP 1344 và clamd 3310 **không** được publish.
- `PUBLISH_ADDR` mặc định `127.0.0.1`. `.env.example` ghi chú chỉ đổi sang `0.0.0.0` khi demo bằng client Kali/UTM (plan §3) (`.env.example:3-4`).
- Trên Docker Desktop (arm64), request từ host qua `127.0.0.1:3128` đến Squid với IP nguồn `172.30.0.1` (gateway của `wan`) và nhận 407. Bằng chứng: `logs/squid/access_lab.log` dòng 8 và 16 (log cục bộ, gitignored, ngày 2026-11-09), khớp `docs/t15-findings.md` dòng 41. Trên Linux VM, IP nguồn có thể khác; **chưa kiểm**.

---

## 3. Thành phần

| Service | Image / build | Network | Vai trò | File cấu hình chính trong repo | Phụ thuộc / healthcheck |
|---|---|---|---|---|---|
| `squid` | build `docker/squid` → `nt140/squid:dev`, nền `ubuntu:24.04` + `squid-openssl`, `apache2-utils`, `gettext-base` | cả 4 | Forward proxy, auth, ACL, SslBump, ICAP client, cache, delay pool, log | `docker/squid/Dockerfile`, `entrypoint.sh`, `prepare-tls.sh`, `switch-tls.sh`, `conf/squid.conf`, `conf/conf.d/*.conf`, `templates/*.tmpl`, `errors/{ERR_LAB.tmpl,reasons.tsv,build-errors.sh}` | Chờ `testweb` và `icap` healthy; health = `squid -k check` (`docker-compose.yml:58-65`) |
| `icap` | build `docker/icap` → `nt140/icap:dev`, `ubuntu:24.04` + `c-icap`, `libc-icap-mod-virus-scan` | svc | ICAP server, service `virus_scan`, engine `clamd` | `docker/icap/{Dockerfile,entrypoint.sh,c-icap.local.conf,virus_scan.conf,clamd_mod.conf,templates/VIRUS_FOUND}` | Chờ `clamav` healthy; health = `c-icap-client ... -s virus_scan` phải in `ICAP/1.0 200 OK` (`docker-compose.yml:157-165`) |
| `clamav` | `clamav/clamav-debian:1.4` (bản Alpine không có arm64) | svc, wan | clamd + freshclam | Biến `CLAMD_CONF_ConcurrentDatabaseReload: "no"` trong compose (không có file riêng) | `clamdcheck.sh`, `start_period: 360s` (`docker-compose.yml:181-188`) |
| `testweb` | build `docker/testweb` → `nt140/testweb:dev`, `nginx:1.27-alpine` + `python3`, `zip` | wan | Giả lập Internet: 13 alias `*.lab.test`, sinh file test (EICAR ghép mảnh) lúc start | `docker/testweb/{Dockerfile,nginx.conf,generate-fixtures.py,entrypoint.d/40-nt140.sh}` | `wget http://127.0.0.1/` (`docker-compose.yml:141-145`) |
| `client-staff` | build `docker/client` → `nt140/client:dev`, `ubuntu:24.04` + curl, openssl, python3… | lan_staff | Máy nhân viên managed. `PROXY_URL=http://10.10.0.10:3128`, `MANAGED=1` | `docker/client/{Dockerfile,entrypoint.sh}`, `tests/probe/` (mount `/opt/lab` ro) | — |
| `client-guest` | cùng image | lan_guest | Máy khách/BYOD. `PROXY_URL=http://10.20.0.10:3128`, `MANAGED=0`; compose **không** mount `lab-proxy-ca.crt` vào container này | như trên | — |
| `goaccess` | `allinurl/goaccess:1.9.3` | wan | Dashboard từ `access.log` (format squid native, format tự khai) | Khối `goaccess` trong `docker-compose.yml:190-228` | Chờ `squid` healthy; profile `dashboard` |
| `sniffer` | `nicolaka/netshoot:v0.13` | dùng chung namespace của squid | `tcpdump` cho `make capture` | `docker-compose.yml:101-107`, `scripts/capture.py` | profile `capture` |
| `tcpecho` | `alpine/socat:1.8.0.0` (compose còn ghi `[VERIFY]` tag + arm64) | wan | Echo TCP 443, thử tunnel không phải TLS (T9.9, P2) | `docker-compose.yml:109-114` | profile `p2` |

Volume (`docker-compose.yml:26-30`; spec §15):

| Volume | Mount | Dùng cho |
|---|---|---|
| `squid-cache` | squid `/var/spool/squid` | `cache_dir ufs` (spec §5.8) |
| `squid-ssldb` | squid `/var/lib/squid/ssl_db` | DB cert giả do `security_file_certgen` sinh |
| `clamav-db` | clamav `/var/lib/clamav` | Chữ ký ClamAV |
| `clamd-sock` | clamav `/tmp`, icap `/run/clamd-sock` | Unix socket của clamd |

Bind mount chính: `./policy` → squid `/etc/squid/policy` (ro), `./certs` → squid `/opt/certs` (ro), `./logs/squid` → squid `/var/log/squid` (rw), `./tests/probe` → client `/opt/lab` (ro), `./captures` → client và sniffer `/captures` (`docker-compose.yml:52-57`, `:78-83`, `:95-99`, `:105-106`).

---

## 4. Egress enforcement: vì sao client không thể đi vòng

- Ba network `lan_staff`, `lan_guest`, `svc` khai `internal: true` (`docker-compose.yml:15`, `:18`, `:21`). Docker không tạo default route cho container chỉ gắn vào network internal, nên client **chỉ** đến được các địa chỉ trong subnet của mình, trong đó có IP của squid.
- Đây là cách lab mô phỏng firewall chặn kết nối 80/443 đi thẳng ra ngoài (spec §2.2).
- Bằng chứng tự động:
  - **T0.6**: `ip route` trong `client-staff` không có `default` (`tests/scenarios/s00_smoke.py:23-24`).
  - **T9.1 / T9.2**: `--direct` tới `http://allowed.lab.test/` và `https://1.1.1.1/` ra `CONN_FAIL` (`tests/scenarios/s09_bypass.py:3-4`).
  - **T9.8**: gửi UDP tới `1.1.1.1:443` (giả lập QUIC) bị `Network is unreachable` (`s09_bypass.py:10`).
- Chỉ `squid`, `clamav`, `testweb`, `goaccess`, `tcpecho` có chân trên `wan`. Cổng publish ra host chỉ đi qua network `wan` (CLAUDE.md §3).

---

## 5. Luồng xử lý request

### 5.1 Luồng tổng quát (vẽ lại spec §2.4)

```mermaid
flowchart TD
    A["Client gửi tới squid:3128<br/>GET http://... hoặc CONNECT host:443"] --> B{"http_access<br/>40-access.conf, first match"}
    B -->|"deny !authenticated"| R407["407 Proxy Authentication Required"]
    B -->|"deny ... mark_reason"| BLK["403 + trang ERR_LAB_REASON<br/>CONNECT trên cổng ssl-bump: 200 rồi bump, xem 5.5"]
    B -->|"allow"| C{"HTTPS CONNECT?"}
    C -->|"không"| F["Chuyển tới origin, hoặc trả từ cache nếu HIT"]
    C -->|"có"| D{"ssl_bump<br/>peek step1, rồi xét theo SNI"}
    D -->|"threat_sni"| TERM["terminate<br/>policy=sni-threat"]
    D -->|"splice"| SPL["Tunnel TLS đầu cuối<br/>không thấy path, không ICAP, không cache"]
    D -->|"bump"| BMP["Giải mã bằng cert ký bởi SWG Proxy CA"]
    BMP --> B2{"http_access chạy lại<br/>trên request bên trong"}
    B2 -->|"deny"| BLK
    B2 -->|"allow"| F
    F --> I{"ICAP RESPMOD<br/>svc_av respmod_precache"}
    I -->|"có virus"| VF["403 VIRUS_FOUND<br/>reason=malware-content"]
    I -->|"ICAP lỗi, bypass=0"| E5["500, fail-closed"]
    I -->|"sạch, hoặc lỗi với bypass=1"| RA{"http_reply_access<br/>41-reply-access.conf, MIME"}
    RA -->|"deny blocked_mime"| MIME["403 ERR_LAB_FILETYPE_MIME"]
    RA -->|"allow"| OK["Lưu cache nếu cacheable, trả client"]
    R407 --> LOG["Ghi access.log, access_lab.log, access_tls.log"]
    BLK --> LOG
    TERM --> LOG
    SPL --> LOG
    VF --> LOG
    E5 --> LOG
    MIME --> LOG
    OK --> LOG
```

Ghi chú:

- Delay pool (giới hạn băng thông guest) áp lên phần trả về cho client thuộc `net_guest`, không phải một bước quyết định nên không vẽ thành nhánh (spec §5.7).
- Cache HIT được trả mà không gọi lại ICAP, vì `respmod_precache` quét trước khi lưu. Hệ quả: object đi qua ở chế độ fail-open có thể nằm lại trong cache (`docs/open-questions.md` #1).
- Lý do chặn từ ICAP chỉ có trong body trang `VIRUS_FOUND`. Trường `policy` của log là `-` (`docs/verify-log.md` dòng 35).

### 5.2 HTTP, có quét ICAP

Ví dụ alice tải `http://downloads.lab.test/files/eicar.com` (T5.1, `tests/scenarios/s05_antivirus.py:14`).

```mermaid
sequenceDiagram
    autonumber
    participant C as client-staff (alice)
    participant S as squid
    participant W as testweb
    participant I as icap (c-icap)
    participant A as clamd
    C->>S: GET http://downloads.lab.test/files/eicar.com + Proxy-Authorization
    Note over S: http_access first match: không threat, alice thuộc grp_staff, allow (40-access.conf:40)
    S->>W: GET /files/eicar.com (cache MISS)
    W-->>S: 200, application/octet-stream
    S->>I: ICAP RESPMOD icap://icap:1344/virus_scan
    I->>A: Quét qua /run/clamd-sock/clamd.sock
    A-->>I: Eicar-Test-Signature FOUND
    alt Có virus
        I-->>S: Thay response bằng trang VIRUS_FOUND
        S-->>C: 403, marker LAB-BLOCK reason=malware-content
    else File sạch
        I-->>S: Cho qua nguyên nội dung
        Note over S: http_reply_access xét MIME (41-reply-access.conf)
        S-->>C: 200, hoặc 403 ERR_LAB_FILETYPE_MIME
    end
    Note over S: Ghi access.log và access_lab.log (17 trường, có X-Lab-Test-Id)
```

### 5.3 HTTPS splice

Áp dụng khi `TLS_MODE=splice` (mọi client), hoặc `selective` với guest hay host thuộc `nobump_sni` (`docker/squid/templates/sslbump-selective.conf.tmpl:3-4`). Ví dụ T7.4 / T8.4.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as squid
    participant W as testweb
    C->>S: CONNECT allowed.lab.test:443
    Note over S: http_access trên CONNECT, chỉ thấy host:port
    S-->>C: 200 Connection established
    C->>S: TLS ClientHello, SNI allowed.lab.test
    Note over S: ssl_bump peek step1, SNI không thuộc threat_sni, rule splice khớp
    S->>W: Nối TCP 172.30.0.50:443, chuyển tiếp ClientHello
    W-->>C: Cert testweb, issuer NT140 Lab Public Root CA (đi qua tunnel)
    C->>W: HTTP mã hóa đầu cuối
    Note over S,W: Squid không thấy path, không gửi ICAP, không cache
    Note over S: Log TCP_TUNNEL, bump_mode splice (T7.5)
```

### 5.4 HTTPS bump, có ICAP RESPMOD

Áp dụng khi `TLS_MODE=bump`, hoặc `selective` với client không phải guest và host không thuộc `nobump_sni`. Ví dụ T5.10 (alice tải `https://downloads.lab.test/files/eicar.com`, `s05_antivirus.py:27-28`).

```mermaid
sequenceDiagram
    autonumber
    participant C as client-staff (alice)
    participant S as squid
    participant W as testweb
    participant I as icap + clamd
    C->>S: CONNECT downloads.lab.test:443 + Proxy-Authorization
    Note over S: http_access trên CONNECT: allow grp_staff
    S-->>C: 200 Connection established
    C->>S: TLS ClientHello, SNI downloads.lab.test
    Note over S: peek step1, không threat_sni, không nobump_sni, không net_guest, bump all
    S-->>C: Cert do security_file_certgen sinh, ký bởi NT140 SWG Proxy CA
    C->>S: GET https://downloads.lab.test/files/eicar.com (trong TLS)
    Note over S: http_access chạy lại với URL đầy đủ: thấy path, blocked_paths, blocked_ext
    S->>W: Phiên TLS riêng, verify cert origin bằng tls_outgoing_options cafile
    S->>W: GET /files/eicar.com
    W-->>S: 200
    S->>I: ICAP RESPMOD
    I-->>S: VIRUS_FOUND, hoặc cho qua
    S-->>C: Response mã hóa lại: 403 reason=malware-content, hoặc nội dung
    Note over S: Log GET https://..., bump_mode bump (T8.8)
```

- Thứ tự bắt tay hai phía trong sơ đồ đã đơn giản hóa. Lab không đo thời điểm chính xác Squid mở TLS tới origin.
- `sslproxy_cert_error deny all` làm Squid từ chối origin có cert không hợp lệ (`docker/squid/templates/sslbump-common.conf.tmpl:5`).
- Client không tin Proxy CA thì handshake với Squid thất bại: T8.6 (`alice-unmanaged`), T8.9 (guest ở mode bump) ra `TLS_ERROR` (`tests/scenarios/s08_selective.py:8`, `:11`). App có certificate pinning cũng hỏng: T8.5 `[L]`.

### 5.5 Bị chặn ở CONNECT: "Force bump action on error"

Khi `http_access` **deny** một CONNECT trên cổng `ssl-bump` (trừ 407), Squid 6.14 bỏ qua các rule `ssl_bump`, trả `200` cho CONNECT, bump client-first bằng cert ký bởi SWG Proxy CA, rồi mới gửi trang 403 bên trong TLS. Việc này xảy ra ở **cả 3 mode** (`docs/t15-findings.md` dòng 5-16, bảng dòng 24-26).

```mermaid
sequenceDiagram
    autonumber
    participant G as client-guest
    participant C as client-staff (alice)
    participant S as squid
    G->>S: CONNECT social.lab.test:443
    Note over S: deny net_guest cat_social mark_social (40-access.conf:23)
    Note over S: Cổng ssl-bump: Force bump action on error, bỏ qua mọi rule ssl_bump
    S-->>G: 200 Connection established
    G->>S: TLS ClientHello
    S-->>G: Cert ký bởi NT140 SWG Proxy CA
    G->>G: Không tin Proxy CA, curl exit 60, probe ra TLS_ERROR
    Note over S: Log CONNECT TCP_DENIED/200, bump_mode bump, policy=social (T1.5 [L])
    C->>S: CONNECT social.lab.test:443 (worktime=always)
    Note over S: deny work_hours cat_social mark_worktime (40-access.conf:35)
    S-->>C: 200 Connection established, rồi cert ký bởi SWG Proxy CA
    C->>S: GET / trong TLS
    S-->>C: 403 ERR_LAB_WORKTIME (T2.5, T7.1)
```

- Guest (BYOD) chỉ thấy lỗi chứng chỉ, không thấy trang chặn. Policy vẫn có hiệu lực và có log làm bằng chứng. Nhóm đã chọn phương án A: giữ config, T1.5/T4.3 mong đợi `TLS_ERROR` `[L]` kèm logcheck `TCP_DENIED/200` + `policy` (`docs/t15-findings.md` §5, `docs/open-questions.md` #2, `tests/scenarios/s01_network.py:9-11`, `s04_phishing.py:15-17`).
- Vì vậy với request bị chặn, `%ssl::bump_mode` là `bump` kể cả ở mode `splice` hay với guest. Bảng spec §6.3 (guest = `splice`) chỉ đúng cho request được **cho phép**. Ví dụ log: `logs/squid/access_lab.log` dòng 123 (T1.5 guest, `bump`, `social`) và dòng 113 (T9.3, CONNECT tới cổng 8443).
- Phương án B (listener riêng cho guest không có `ssl-bump`) đã được thử và **không** áp dụng, vì làm guest mất bảo vệ `threat_sni` và `on_unsupported_protocol` (`docs/t15-findings.md` dòng 33-41, 72-89).

### 5.6 SNI thuộc `threat_sni`: terminate

Chỉ xảy ra khi CONNECT được phép nhưng SNI là host độc hại (CONNECT host khác SNI), ví dụ T7.6. Nếu chính CONNECT host đã nằm trong `threat_phishing`/`threat_malware` thì request bị deny ở `http_access` trước, và đi theo mục 5.5.

```mermaid
sequenceDiagram
    autonumber
    participant C as client-staff (alice)
    participant S as squid
    C->>S: CONNECT allowed.lab.test:443
    Note over S: http_access allow (host sạch)
    S-->>C: 200 Connection established
    C->>S: ClientHello, SNI uitbank-secure-login.lab.test
    Note over S: ssl_bump terminate threat_sni mark_sni_threat (sslbump-common.conf.tmpl:10)
    S--xC: Đóng kết nối, không có trang chặn
    Note over S: Log NONE_NONE/200, bump_mode terminate, policy=sni-threat
```

Bằng chứng: `tests/scenarios/s07_splice.py:8` (T7.6 mong đợi `TLS_ERROR`, policy `sni-threat`); `logs/squid/access_lab.log` dòng 91.

### 5.7 Xác thực 407

```mermaid
sequenceDiagram
    autonumber
    participant C as client-staff (anon, rồi alice)
    participant S as squid
    participant H as basic_ncsa_auth
    C->>S: GET http://allowed.lab.test/ (không có credential)
    Note over S: Không thuộc net_guest, deny !authenticated (40-access.conf:31)
    S-->>C: 407, Proxy-Authenticate Basic realm NT140 Secure Web Gateway
    C->>S: GET lại, kèm Proxy-Authorization Basic
    S->>H: Kiểm user/pass với /etc/squid/auth/users.htpasswd
    H-->>S: OK
    Note over S: grp_admin hoặc grp_staff, xét tiếp các rule nhóm 3
    S-->>C: 200, hoặc 403 theo policy
```

- T1.8 (`anon`) và T2.1 (`badpass`) mong đợi `AUTH_REQUIRED` (`s01_network.py:15-16`, `s02_user_group_time.py:7`).
- Với CONNECT, 407 được trả **trực tiếp**, không bị ép bump (`docs/t15-findings.md` dòng 14; `logs/squid/access_lab.log` dòng 16: CONNECT từ host nhận `TCP_DENIED/407`).
- Guest (`net_guest`) được `allow` ở `40-access.conf:28`, trước dòng `!authenticated`, nên guest **không bao giờ** gặp 407.
- Tham số auth: `children 5`, `credentialsttl 1 hour` (`docker/squid/conf/conf.d/12-acl-auth.conf:2-5`). File `users.htpasswd`, `group_admin.txt`, `group_staff.txt` được entrypoint sinh từ `policy/auth/users.lab` bên trong container (`docker/squid/entrypoint.sh:33-54`).

---

## 6. Cấu hình Squid: `squid.conf` và `conf.d/`

`squid.conf` chỉ có một dòng `include /etc/squid/conf.d/*.conf` (`docker/squid/conf/squid.conf:4`). Squid nạp theo thứ tự tên file. Dockerfile xóa drop-in của gói Ubuntu, nên `conf.d/` chỉ còn file của lab (`docker/squid/Dockerfile:13-15`).

| Thứ tự | File | Nguồn gốc | Nội dung | Spec | Track |
|---|---|---|---|---|---|
| 00 | `00-base.conf` | repo | `visible_hostname nt140-swg`, `cache_effective_user proxy`, `max_filedescriptors 8192`, `shutdown_lifetime 3 seconds`, `httpd_suppress_version_string on` | §2, §15 | INF |
| 10 | `10-acl-network.conf` | repo | `net_staff`, `net_guest`, `SSL_ports` (443), `Safe_ports` | §5.2 | POL |
| 11 | `11-acl-lists.conf` | repo | ACL danh mục, threat, `threat_ips`, `threat_sni`, `nobump_sni`, `doh_providers` từ `policy/lists/{local,feeds}/` | §5.1, §5.2 | POL-2 |
| 12 | `12-acl-auth.conf` | repo | `auth_param basic ...`, `authenticated`, `grp_admin`, `grp_staff` | §4 | POL-1 |
| 13 | `13-acl-misc.conf` | repo | `dst_is_ip`, `blocked_ext`, `blocked_mime`, `blocked_paths`, `include .../generated/work_hours.conf`, `step1..3`, 13 ACL `mark_*`, `mark_group_admin`, `is_admin_note` | §5.2, §5.5, §5.6 | POL-2 |
| 14 | `14-dryrun.conf` | repo | `acl dryrun req_header X-Lab-Dryrun -i ^1$`, `never_direct allow dryrun` | §12.3 | THR-5 |
| 19 | `19-tls-acl.conf` | sinh bởi `prepare-tls.sh` | Chỉ khai các ACL TLS còn thiếu (`step*`, `threat_sni`, `nobump_sni`, `mark_sni_threat`). Với 11/13 hiện tại, file chỉ còn dòng comment (đã kiểm 16/12 bằng `docker compose exec -T squid cat /etc/squid/conf.d/19-tls-acl.conf`) | — | TLS |
| 20 | `20-sslbump.conf` | copy `templates/sslbump-<TLS_MODE>.conf.tmpl` | `include 20-sslbump-common.inc` + rule riêng của mode | §6.1, §6.2 | TLS-3 |
| (20) | `20-sslbump-common.inc` | copy `templates/sslbump-common.conf.tmpl` | `http_port 3128 ssl-bump ...`, `sslcrtd_*`, `sslproxy_cert_error deny all`, `tls_outgoing_options cafile=...`, `on_unsupported_protocol respond all`, `include /etc/squid/tls-keylog.conf`, `ssl_bump peek step1`, `ssl_bump terminate threat_sni mark_sni_threat`. Đuôi `.inc` nên glob `*.conf` không nạp 2 lần | §6.1, §6.2 | TLS-3 |
| 21 | `21-tls-trace.conf` | sinh bởi `prepare-tls.sh` | `logformat tls_trace` = format `lab` + `%>p`, ghi `access_tls.log` để nối dòng CONNECT splice với test ID | (chưa có trong spec, xem §11) | TLS |
| 30 | `30-icap.conf` | `envsubst` từ `templates/icap.conf.tmpl` | `icap_enable`, `icap_service svc_av respmod_precache icap://icap:1344/virus_scan bypass=${ICAP_BYPASS_FLAG}`, `adaptation_access svc_av ${ICAP_ACCESS} all`, `icap_connect_timeout 2 seconds` | §7 | THR-4 |
| 40 | `40-access.conf` | repo | `http_access`, thứ tự cố định | §5.4 | POL-3 |
| 41 | `41-reply-access.conf` | repo | `http_reply_access` theo MIME | §5.4 | POL-3 |
| 50 | `50-cache.conf` | repo | `cache_mem 256 MB`, `cache_dir ufs ... 2048 16 256`, `maximum_object_size 64 MB`, `refresh_pattern` mặc định của Ubuntu | §5.8 | POL-5 |
| 51 | `51-delay.conf` | `envsubst` từ `templates/delay.conf.tmpl` | `delay_pools 1`, class 2, `${GUEST_RATE_BYTES}` mỗi host, chỉ `net_guest` | §5.7 | POL-5 |
| 60 | `60-logging.conf` | repo | `logformat lab` 17 trường, `access.log` (squid), `access_lab.log` (lab), `cache.log`, `debug_options ALL,1` | §10.1 | THR-3 |
| 70 | `70-errors.conf` | repo | `error_directory /usr/share/squid/errors/nt140`, 12 dòng `deny_info ERR_LAB_* mark_*` | §5.6 | POL-3 |

Thêm: `/etc/squid/tls-keylog.conf` mặc định rỗng (`entrypoint.sh:71`). `make capture` tạm ghi `tls_key_log stdio:/var/log/squid/tls_keys.log` vào file này rồi khôi phục (`scripts/capture.py:15-18`, `:44`, `:87`).

Trang chặn: `build-errors.sh` chép toàn bộ template gốc của Squid vào `/usr/share/squid/errors/nt140`, rồi sinh một file `ERR_LAB_<REASON>` cho mỗi dòng của `reasons.tsv` (`docker/squid/errors/build-errors.sh:10-15`, `Dockerfile:22`). `reasons.tsv` có 12 reason; `malware-content` dùng template `VIRUS_FOUND` của c-icap (`docker/icap/Dockerfile:13`), `sni-threat` không có trang (terminate), `default` là trang gốc của Squid.

---

## 7. PKI: hai CA tách biệt

Nguồn: spec §3, `scripts/gen-certs.sh:54-86`, `docker/client/entrypoint.sh`, `docker/squid/prepare-tls.sh:12-17`, `docker/squid/entrypoint.sh:56-60`.

```mermaid
flowchart TB
    PUBCA["NT140 Lab Public Root CA<br/>lab-public-ca.crt/.key<br/>giả lập Web PKI công khai"]
    PROXYCA["NT140 SWG Proxy CA<br/>lab-proxy-ca.crt/.key<br/>CA để bump"]
    TW["testweb.crt<br/>SAN *.lab.test, lab.test<br/>825 ngày, serverAuth"]
    FAKE["Cert giả cho từng host<br/>security_file_certgen<br/>lưu ở volume squid-ssldb"]
    PIN["pinned.sha256<br/>SPKI hash của key testweb"]
    PUBCA -->|"ký"| TW
    TW -->|"tính hash"| PIN
    PROXYCA -->|"ký động khi bump"| FAKE

    SQ["squid: tin Public CA<br/>để verify testweb khi bump"]
    ST["client-staff, MANAGED=1<br/>tin Public CA + Proxy CA"]
    GU["client-guest, MANAGED=0<br/>chỉ tin Public CA"]
    PUBCA -.->|"update-ca-certificates"| SQ
    PUBCA -.-> ST
    PUBCA -.-> GU
    PROXYCA -.-> ST
```

| File (`certs/`) | Subject | Ai dùng / tin |
|---|---|---|
| `lab-public-ca.crt/.key` | `CN=NT140 Lab Public Root CA, O=UIT NT140 Lab` | squid và mọi client tin. Squid cần để verify `testweb` khi bump |
| `testweb.crt/.key` | `CN=*.lab.test`, SAN `*.lab.test`, `lab.test`, ký bởi Public CA | nginx `testweb` |
| `lab-proxy-ca.crt/.key` | `CN=NT140 SWG Proxy CA, O=UIT NT140 Lab` | Squid ký cert giả. `prepare-tls.sh` chép key vào `/etc/squid/ssl/`, `root:proxy`, `0640`. **Chỉ** `client-staff` tin |
| `pinned.sha256` | `sha256//<base64>` | `probe.sh --pinned` → `curl --pinnedpubkey` (T7.7, T8.5) |

Ý nghĩa của việc tách CA: proxy không bao giờ giữ key của root mà mọi máy cùng tin. Guest/BYOD vì vậy không bị giải mã một cách "êm", mà thấy lỗi chứng chỉ nếu bị bump (T8.9). `docs/t15-findings.md` dòng 30 nêu rõ lý do không ký cert giả bằng Public CA. `prepare-tls.sh` khởi tạo lại `ssl_db` khi fingerprint Proxy CA thay đổi (`prepare-tls.sh:19-36`).

---

## 8. Render template và biến môi trường

Squid không tự đọc biến môi trường trong `squid.conf`. Entrypoint render template bằng `envsubst` với **whitelist** biến, rồi chạy `squid -k parse` và thoát nếu có `ERROR`/`FATAL` (spec §15; `docker/squid/entrypoint.sh:62-68`, `:94-102`).

```mermaid
flowchart LR
    ENV[".env<br/>TLS_MODE, ICAP_BYPASS<br/>ICAP_ENABLED, GUEST_RATE_BYTES<br/>WORK_HOURS_MODE"] --> COMPOSE["docker-compose.yml<br/>environment của squid"]
    COMPOSE --> EP["entrypoint.sh<br/>kiểm giá trị, tính ICAP_BYPASS_FLAG, ICAP_ACCESS"]
    EP -->|"prepare-tls.sh, cp"| T20["conf.d/20-sslbump.conf<br/>conf.d/20-sslbump-common.inc"]
    EP -->|"envsubst whitelist"| T30["conf.d/30-icap.conf"]
    EP -->|"envsubst whitelist"| T51["conf.d/51-delay.conf"]
    INIT["make init, make worktime<br/>chạy trên host"] --> WH["policy/generated/work_hours.conf<br/>include từ 13-acl-misc.conf"]
    T20 --> PARSE{"squid -k parse<br/>có ERROR hoặc FATAL?"}
    T30 --> PARSE
    T51 --> PARSE
    WH --> PARSE
    PARSE -->|"có"| DIE["entrypoint thoát mã khác 0"]
    PARSE -->|"không"| RUN["exec squid -N"]
```

- Whitelist thật: `${TLS_MODE} ${ICAP_BYPASS_FLAG} ${ICAP_ACCESS} ${ICAP_ENABLED} ${GUEST_RATE_BYTES}` (`entrypoint.sh:66`).
- Template `sslbump-*.conf.tmpl` hiện không chứa biến, nên được `cp` thẳng chứ không qua `envsubst` (`prepare-tls.sh:70-71`).
- `work_hours.conf` không do entrypoint sinh, vì `./policy` mount read-only. Thiếu file thì entrypoint báo lỗi và nhắc chạy `make init` (`entrypoint.sh:30-31`, spec §5.5).

### Biến môi trường và cách đổi lúc chạy

| Biến | Giá trị (mặc định in đậm) | Tác dụng | Đổi khi lab đang chạy | Nguồn |
|---|---|---|---|---|
| `TLS_MODE` | `splice` \| `bump` \| **`selective`** | Chọn `sslbump-<mode>.conf.tmpl` | `make tls-mode MODE=...` → `switch-tls.sh`: render, `squid -k parse`, reconfigure, tự rollback nếu lỗi; ghi `.env` | spec §6.2; `scripts/set-tls-mode.sh`, `docker/squid/switch-tls.sh` |
| `WORK_HOURS_MODE` | **`real`** \| `always` \| `never` | `real`: `acl work_hours time MTWHF 08:00-17:00`; `always`: `time 00:00-23:59`; `never`: `src 192.0.2.254/32` (không bao giờ khớp) | `make worktime MODE=...`: ghi file, parse, reconfigure, khôi phục nếu lỗi. Script **không** ghi lại `.env` | spec §5.5; `scripts/set-worktime.sh:15-20` |
| `ICAP_BYPASS` | `on` \| **`off`** | `off` → `bypass=0` (fail-closed); `on` → `bypass=1` (fail-open) | `make icap-bypass MODE=on\|off` | spec §7; `scripts/set-icap.sh`, `entrypoint.sh:14-18` |
| `ICAP_ENABLED` | `0` \| **`1`** | `1` → `adaptation_access svc_av allow all`; `0` → `deny all` (chỉ cho benchmark) | `scripts/set-icap.sh --enabled 0\|1` | spec §7, §13.1; `entrypoint.sh:19-23` |
| `GUEST_RATE_BYTES` | **`262144`** (256 KB/s) | Tốc độ mỗi host guest trong delay pool | Đổi `.env` rồi tạo lại container squid | spec §5.7; `templates/delay.conf.tmpl:5` |
| `PUBLISH_ADDR` | **`127.0.0.1`** | Địa chỉ bind của cổng publish | Đổi `.env` rồi `make up` | `.env.example:3-4` |

Test runner mặc định dùng `tls=selective`, `worktime=never`, `icap_bypass=off`, `icap_running=true` cho mỗi scenario (`tests/lib/model.py:17-19`, spec §11).

---

## 9. Quét malware: ICAP + ClamAV

Nguồn: spec §7, `docker/squid/templates/icap.conf.tmpl`, `docker/icap/*.conf`.

| Thành phần | Cấu hình | Nguồn |
|---|---|---|
| Squid ICAP client | `icap_service svc_av respmod_precache icap://icap:1344/virus_scan bypass=${ICAP_BYPASS_FLAG}`; gửi IP client và username (`X-Authenticated-User`); `icap_connect_timeout 2 seconds` để fail-closed trả lỗi ngay | `icap.conf.tmpl:3-13` |
| c-icap | Giữ `c-icap.conf` của gói (vì `ModulesDir` phụ thuộc kiến trúc), include thêm `c-icap.local.conf` | `docker/icap/Dockerfile:9-12` |
| `virus_scan` | `ScanFileTypes TEXT DATA EXECUTABLE ARCHIVE DOCUMENT`, `SendPercentData 0`, `PassOnError off`, `MaxObjectSize 10M`, `DefaultEngine clamd` | `docker/icap/virus_scan.conf:5-13` |
| `clamd_mod` | `ClamdSocket /run/clamd-sock/clamd.sock` | `docker/icap/clamd_mod.conf:6` |
| Trang chặn | `VIRUS_FOUND` tùy biến, marker `reason=malware-content` | `docker/icap/templates/VIRUS_FOUND` |

Giới hạn có chủ đích (đều là case `[L]` trong S5): zip có mật khẩu (T5.4), file > 10 MB (T5.5), HTTPS bị splice (T5.9, T5.11), fail-open (T5.13). Fail-closed: T5.12 mong đợi `UPSTREAM_ERROR` (`tests/scenarios/s05_antivirus.py:17-37`).

---

## 10. Logging và observability

| Log / công cụ | Định dạng | Người đọc | Nguồn |
|---|---|---|---|
| `logs/squid/access.log` | `squid` native | GoAccess (profile `dashboard`) | `60-logging.conf:11` |
| `logs/squid/access_lab.log` | `lab`, TAB, 17 trường (trường 12 `%{policy}note`, 15 `X-Lab-Test-Id`, 17 `X-Infection-Found`) | test runner, `scripts/log_summary.py` | `60-logging.conf:9`, `:12`; spec §10.1 |
| `logs/squid/access_tls.log` | `tls_trace` = `lab` + `%>p` (cổng client) | `tests/lib/squidlog.py`, nối dòng `TCP_TUNNEL` (mất header) với dòng CONNECT có test ID | `prepare-tls.sh:72-77`; `docs/verify-log.md` dòng 23, 43 |
| `logs/squid/cache.log` | `debug_options ALL,1` | debug; `tests/lib/lab.py` chờ dòng `Accepting ...` sau reconfigure | `60-logging.conf:14-15`; `docs/verify-log.md` dòng 49 |
| Dashboard | `http://127.0.0.1:7890` (HTML) + WebSocket 7891 | người demo | `docker-compose.yml:190-228`; spec §10.3 |
| Capture | `make capture NAME=... SECS=...` → `captures/<name>.pcap` qua `sniffer` | Wireshark, xem `docs/wireshark.md` | `Makefile:67-68`, `scripts/capture.py` |

Không ghi mật khẩu hay header `Proxy-Authorization` vào log; T11.3 kiểm việc này (`60-logging.conf:6-7`, `tests/scenarios/s11_audit.py:63-64`).

---

## 11. Điểm lệch cần nhóm xác nhận

Các điểm dưới đây là chỗ spec và repo không khớp nhau, hoặc spec chưa nói tới. File này **không** tự chọn bên nào. Tất cả đều không làm sai hành vi policy.

| # | Spec nói | Repo thực tế | Gợi ý |
|---|---|---|---|
| A1 | spec §10.1 liệt kê `access.log`, `access_lab.log`, `cache.log` | Có thêm `access_tls.log` (logformat `tls_trace`, 18 trường, thêm `%>p`) do `prepare-tls.sh:72-77` sinh qua `conf.d/21-tls-trace.conf`. verify-log dòng 23 có ghi nhận, nhưng spec chưa cập nhật | Bổ sung vào spec §10.1 và §15 |
| A2 | spec §15 liệt kê template `sslbump-{splice,bump,selective}`, `icap`, `delay`; file sinh trong container là `20-sslbump`, `30-icap`, `51-delay` | Có thêm `sslbump-common.conf.tmpl`, `sslbump-placeholder.conf.tmpl`; container sinh thêm `19-tls-acl.conf`, `20-sslbump-common.inc`, `21-tls-trace.conf` | Bổ sung cây repo ở spec §15 |
| A3 | spec §6.2: "Script render `conf.d/20-sslbump.conf` từ template" | `prepare-tls.sh:70-71` dùng `cp`, không `envsubst` (template không có biến) | Chỉ là cách diễn đạt; có thể giữ |
| A4 | spec §6.1 không có `tls_outgoing_options`; `tls_key_log` ghi là P1 | `sslbump-common.conf.tmpl:6` có `tls_outgoing_options cafile=/etc/ssl/certs/ca-certificates.crt`; `tls_key_log` chỉ bật tạm qua `/etc/squid/tls-keylog.conf` khi `make capture` | Bổ sung vào spec §6.1 |
| A5 | spec §2.2: cổng publish "chỉ bind `127.0.0.1` của Lab VM" | Compose bind `${PUBLISH_ADDR:-127.0.0.1}`; `.env.example:3` cho phép `0.0.0.0` khi demo Kali/UTM (plan §3) | Spec §15 đã có `PUBLISH_ADDR=127.0.0.1` trong `.env.example`, nhưng §2.2 chưa nhắc biến này. §2.2 nên nhắc `PUBLISH_ADDR` và rủi ro khi bind `0.0.0.0` |
| A6 | spec §15 bảng mount: `./certs` → squid, client, testweb `/opt/certs` | Chỉ squid mount cả thư mục. Client và testweb mount **từng file**; `client-guest` không có `lab-proxy-ca.crt` (`docker-compose.yml:80-82`, `:97-98`, `:139-140`) | Repo chặt hơn spec, có lợi. Có thể sửa bảng mount cho đúng |
| A7 | spec §6.3: `%ssl::bump_mode` của guest ở selective là `splice` | Đúng với request được cho phép. Request bị deny ở CONNECT luôn ghi `bump` (force bump on error) ở mọi mode (`docs/t15-findings.md` bảng mục 2) | Thêm chú thích vào bảng §6.3 |
| A8 | spec §3: chỉ `lab-proxy-ca` có `keyUsage keyCertSign,cRLSign` | `gen-certs.sh:41-42` dùng cùng extension cho cả hai CA | Không ảnh hưởng; ghi cho đủ |
| A9 | spec §2.1 `tcpecho`: `alpine/socat` (pin) | Compose ghim `alpine/socat:1.8.0.0` nhưng còn comment `[VERIFY] tag + arm64 before TLS-8` (`docker-compose.yml:111`) | Kiểm chứng khi làm TLS-8 |
