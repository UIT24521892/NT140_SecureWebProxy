# Ma trận chính sách: NT140 Secure Web Gateway Lab

> **Nguồn chuẩn là `spec.md` §5 và cấu hình trong `docker/squid/conf/conf.d/`.** File này ghép ma trận spec §5.3 với các dòng `http_access` thật và các test chứng minh, để tra cứu và đưa vào báo cáo. Nếu file này lệch với spec hoặc config, hãy tin spec/config và sửa file này.
>
> - Đối chiếu trên nhánh `feat/thr-7` (commit `d19cdfb`), ngày 2026-12-16. Khi viết file này **không** chạy lab, nên không có kết quả test mới. Kết quả gần nhất xem `docs/progress.md`.
> - Ký hiệu: `file:dòng` là dòng trong repo; `spec §x` là mục trong `spec.md`; `[L]` là case có `limitation=True` trong code test, tức kết quả mong đợi là **chứng minh một giới hạn**, không phải lỗi.
> - Kiến trúc và luồng request: xem `docs/architecture.md`.

## Mục lục

1. [Ba đối tượng và cách Squid nhận ra](#1-ba-đối-tượng-và-cách-squid-nhận-ra)
2. [Ma trận chính sách kèm test chứng minh](#2-ma-trận-chính-sách-kèm-test-chứng-minh)
3. [Thứ tự `http_access` (nguyên văn)](#3-thứ-tự-http_access-nguyên-văn)
4. [`http_reply_access` (nguyên văn)](#4-http_reply_access-nguyên-văn)
5. [Định nghĩa ACL](#5-định-nghĩa-acl)
6. [Reason, ACL đánh dấu và trang chặn](#6-reason-acl-đánh-dấu-và-trang-chặn)
7. [SslBump theo `TLS_MODE`](#7-sslbump-theo-tls_mode)
8. [Giờ làm, băng thông, cache](#8-giờ-làm-băng-thông-cache)
9. [Những điểm first-match dễ nhầm](#9-những-điểm-first-match-dễ-nhầm)
10. [Ô chưa có test tự động](#10-ô-chưa-có-test-tự-động)
11. [Điểm lệch cần nhóm xác nhận](#11-điểm-lệch-cần-nhóm-xác-nhận)

---

## 1. Ba đối tượng và cách Squid nhận ra

Nguồn: spec §4, §5.3; `10-acl-network.conf:2-3`; `12-acl-auth.conf:7-9`; `policy/auth/users.lab`; `tests/lib/model.py:36-45`.

| Đối tượng | Squid nhận ra bằng | Tài khoản | Actor trong test |
|---|---|---|---|
| **Guest** | `net_guest` = `src 10.20.0.0/24`. Không xác thực | — | `guest` (container `client-guest`) |
| **Staff** | Nguồn **không** thuộc `net_guest`, đã xác thực, thuộc `grp_staff` | `alice`/`alice123`, `bob`/`bob123` | `alice`, `bob`, `alice-unmanaged` (alice nhưng không tin Proxy CA) |
| **Admin** | Như trên, thuộc `grp_admin` | `admin1`/`admin123` | `admin1` |
| Chưa / sai xác thực | Nguồn không thuộc `net_guest`, không có credential hợp lệ | — | `anon`, `badpass` (`alice:wrong`) |

- Mọi actor trừ `guest` đều chạy trong `client-staff` (10.10.0.101). Admin trong test vì vậy cũng đi từ `net_staff`.
- **Không có rule nào dùng `net_staff`.** Điều kiện là "không thuộc `net_guest`". Vì thế máy host đi qua cổng publish `127.0.0.1:3128` (ví dụ Firefox trên host ở INF-7) cũng phải xác thực và được xử lý như Staff/Admin theo tài khoản (spec §5.3). Trên Docker Desktop, request từ host tới Squid với IP nguồn `172.30.0.1` và nhận 407 (`logs/squid/access_lab.log` dòng 8, 16, log cục bộ ngày 2026-11-09; `docs/t15-findings.md` dòng 41).

---

## 2. Ma trận chính sách kèm test chứng minh

Ma trận hành vi lấy từ spec §5.3. Cột "Test ID chứng minh" lấy từ `tests/scenarios/*.py` (id, actor, url, expect) và spec §13. Một ô ghi "—" nghĩa là chưa có test tự động cho ô đó (tổng hợp ở mục 10).

Ghi chú về giao thức:
- Test HTTP thấy toàn bộ URL.
- Test HTTPS bị deny ở CONNECT: Squid trả 200 rồi bump để đưa trang chặn. Staff tin Proxy CA nên thấy `BLOCK`; guest không tin nên ra `TLS_ERROR` `[L]` (mục 9, điểm 8).

| Đích / hành vi | Guest | Staff | Admin | reason | Test ID chứng minh |
|---|---|---|---|---|---|
| `threat_phishing` | BLOCK | BLOCK | BLOCK | `phishing` | Guest: **T4.3** `[L]` (HTTPS, mong đợi `TLS_ERROR` + log CONNECT `TCP_DENIED/200 policy=phishing`). Staff: **T4.1** (alice, HTTP), **T4.5** (P1, 20 host feed, dryrun). Admin: **T4.2** |
| `threat_malware`, `threat_ips` | BLOCK | BLOCK | BLOCK | `malware` | Staff: **T4.7** (alice, `http://malware-cdn.lab.test/payload.bin`), **T4.6** (P1, 20 host `feeds/malware.txt`, dryrun; PASS 20/20 ở lần chốt `20261216-235441`; SKIP khi thiếu Auth-Key URLhaus). Guest, Admin: —. `threat_ips`: — |
| `doh_providers` | BLOCK | BLOCK | BLOCK | `doh` | Staff: **T9.6** (alice, `https://dns.lab.test/dns-query?...`), **T9.7** (alice, `https://cloudflare-dns.com/dns-query`). Guest, Admin: — |
| `dst_is_ip` (truy cập bằng IP) | BLOCK | BLOCK | ALLOW | `ip-literal` | Staff: **T9.4** (alice, `http://172.30.0.50/`). Admin: **T9.5** ALLOW. Guest: — |
| `cat_gambling` | BLOCK | BLOCK | ALLOW | `gambling` | Guest: **T1.6**, **T3.1** (P1, 20 host UT1, dryrun). Staff: **T2.9**. Admin: **T2.10** ALLOW |
| `cat_social` / `cat_games` / `cat_streaming` | BLOCK | BLOCK nếu `work_hours`, ngoài giờ ALLOW | ALLOW | guest: `social`/`games`/`streaming`; staff: `worktime` | Guest: **T1.2** social, **T1.3** games, **T1.4** streaming, **T1.5** `[L]` (HTTPS social, `TLS_ERROR` + log `policy=social`), **T3.2**, **T3.3** (P1, UT1). Staff trong giờ (`worktime=always`): **T2.4** (HTTP social), **T2.5** (HTTPS social), **T2.6** (bob, games), **T7.1** (HTTPS social, mode splice). Staff ngoài giờ: **T1.7**, **T2.8** ALLOW. Admin: **T2.7** ALLOW trong giờ |
| `blocked_paths` | BLOCK | BLOCK | ALLOW | `path` | Staff: **T7.2** (HTTP), **T8.2** (HTTPS bump), **T7.3** `[L]` (HTTPS splice: ALLOW vì không thấy path). Guest, Admin: — |
| `blocked_ext` (theo URL) | BLOCK | BLOCK | ALLOW | `filetype` | Guest: **T6.6** (`app.apk`). Staff: **T6.1**, **T6.2**, **T6.8** (HTTPS bump), **T6.7** `[L]` (HTTPS splice: ALLOW). Admin: **T6.5** ALLOW (`setup.exe`) |
| `blocked_mime` (theo response) | BLOCK | BLOCK | ALLOW | `filetype-mime` | Staff: **T6.3** (`/dl/a1b2c3`, URL không có đuôi), **T6.4** `[L]` (`renamed-exe.txt` trả `text/plain`: ALLOW vì không xét magic bytes). Admin: **T6.5** ALLOW (`setup.exe` có MIME `application/x-msdownload`, nên đi qua cả ext lẫn MIME). Guest: — |
| Phát hiện virus (ICAP) | BLOCK* | BLOCK* | BLOCK* | `malware-content` | Guest: **T5.8** (HTTP), **T5.11** `[L]` (HTTPS selective, guest bị splice: ALLOW). Staff: **T5.1**, **T5.2**, **T5.3**, **T5.10** (HTTPS bump); `[L]`: **T5.4** (zip mật khẩu), **T5.5** (> 10 MB), **T5.9** (HTTPS splice), **T5.13** (fail-open); **T5.12** fail-closed → `UPSTREAM_ERROR`. Admin: **T5.7** |
| SNI thuộc `threat_sni` | TERMINATE | TERMINATE | TERMINATE | `sni-threat` | Staff: **T7.6** (`sni_probe`, CONNECT `allowed.lab.test:443`, SNI `uitbank-secure-login.lab.test`, mong đợi `TLS_ERROR`, policy `sni-threat`). Guest, Admin: — (guest chỉ có probe tay trong `docs/t15-findings.md` dòng 37) |
| Không có hoặc sai credential (ngoài `net_guest`) | — | 407 | 407 | — | **T1.8** (`anon`), **T2.1** (`badpass`) → `AUTH_REQUIRED` |
| Còn lại | ALLOW, giới hạn băng thông | ALLOW | ALLOW | — | Guest: **T1.1**, **T8.4** (HTTPS splice), **T10.3** (tốc độ ≤ 1.2 × `GUEST_RATE_BYTES`). Staff: **T2.2**, **T4.4** (`uitbank.lab.test` không bị chặn nhầm), **T5.6**, **T8.1**, **T10.4** (tốc độ > 4 × `GUEST_RATE_BYTES`). Admin: — (chỉ có các ALLOW ở dòng trên) |

\* HTTP luôn được quét. HTTPS chỉ được quét khi bị bump (spec §6.3).

Các test liên quan nhưng không nằm gọn trong một ô:

| Test | Nội dung | Expect | Nguồn |
|---|---|---|---|
| T4.8 `[L]` | alice, `http://uitbank-verify-account.lab.test/login` (phishing "zero-day" chưa có trong list) | ALLOW | `s04_phishing.py:26-27` |
| T9.3 | alice, `https://allowed.lab.test:8443/` | `BLOCK:default` (CONNECT tới port ngoài `SSL_ports`) | `s09_bypass.py:5` |
| T8.3 | alice, `https://uitbank.lab.test/` (`nobump_sni`) | ALLOW, issuer Lab Public Root CA | `s08_selective.py:5` |
| T8.5 `[L]` | alice, `https://pinned.lab.test/ --pinned` ở selective | `TLS_ERROR` (bump làm hỏng pinning) | `s08_selective.py:7` |
| T8.6 | `alice-unmanaged`, `https://allowed.lab.test/` | `TLS_ERROR` | `s08_selective.py:8` |
| T8.9 | guest, `https://allowed.lab.test/`, `tls=bump` | `TLS_ERROR` | `s08_selective.py:11` |
| T11.1 | Mọi dòng `TCP_DENIED/403` của lần chạy có `policy` không rỗng; có seed 1 request cho mỗi reason thấy được qua HTTP | — | `s11_audit.py:24-38`, `:56-59` |

Nguồn từng case: `tests/scenarios/s01_network.py`, `s02_user_group_time.py`, `s03_category.py`, `s04_phishing.py`, `s05_antivirus.py`, `s06_filetype.py`, `s07_splice.py`, `s08_selective.py`, `s09_bypass.py`, `s10_cache_bandwidth.py`, `s11_audit.py`. Độ ưu tiên: S3, T4.5, T4.6, S6, S9, S10 là P1; còn lại P0.

---

## 3. Thứ tự `http_access` (nguyên văn)

Trích nguyên văn `docker/squid/conf/conf.d/40-access.conf` (số dòng bên trái là số dòng thật của file). Nội dung khớp từng dòng với khối `squid` ở spec §5.4.

```squid
 1  # http_access (spec §5.4). Owner: POL-3. First match wins: DO NOT reorder.
 2  # Every deny line ends with mark_<reason> (spec §5.6).
 3
 4  # 0. Squid defaults
 5  http_access deny !Safe_ports
 6  http_access deny CONNECT !SSL_ports
 7  http_access allow localhost manager
 8  http_access deny manager
 9  # 'dst' ACLs resolve the URL host. Skip them for dryrun so feed hosts are never looked up (spec §12.3).
10  http_access deny !dryrun to_localhost
11  http_access deny !dryrun to_linklocal
12
13  # 1. Threats: for everyone, admin included
14  http_access deny threat_phishing mark_phishing
15  http_access deny threat_malware mark_malware
16  # 'dst' is only evaluated when the destination is an IP literal: no DNS lookup.
17  http_access deny dst_is_ip threat_ips mark_malware
18  http_access deny doh_providers mark_doh
19
20  # 2. Guest network (no authentication)
21  http_access deny net_guest dst_is_ip mark_ip_literal
22  http_access deny net_guest cat_gambling mark_gambling
23  http_access deny net_guest cat_social mark_social
24  http_access deny net_guest cat_games mark_games
25  http_access deny net_guest cat_streaming mark_streaming
26  http_access deny net_guest blocked_paths mark_path
27  http_access deny net_guest blocked_ext mark_filetype
28  http_access allow net_guest
29
30  # 3. Every other source must authenticate (407)
31  http_access deny !authenticated
32  http_access allow grp_admin mark_group_admin
33  http_access deny dst_is_ip mark_ip_literal
34  http_access deny cat_gambling mark_gambling
35  http_access deny work_hours cat_social mark_worktime
36  http_access deny work_hours cat_games mark_worktime
37  http_access deny work_hours cat_streaming mark_worktime
38  http_access deny blocked_paths mark_path
39  http_access deny blocked_ext mark_filetype
40  http_access allow grp_staff
41  http_access deny all
```

Giải thích từng dòng. Cột "Trang chặn" lấy từ `70-errors.conf:6-17`. Dòng không có `mark_*` thì dùng trang mặc định của Squid, probe ghi reason `default` (spec §9.1).

| Dòng | Rule | Áp cho | Ý nghĩa | reason | Trang chặn |
|---|---|---|---|---|---|
| 5 | `deny !Safe_ports` | mọi nguồn | Port đích ngoài danh sách `Safe_ports` (`10-acl-network.conf:6-15`) | `default` | trang Squid gốc |
| 6 | `deny CONNECT !SSL_ports` | mọi nguồn | CONNECT tới port khác 443 (T9.3: `:8443`) | `default` | trang Squid gốc |
| 7 | `allow localhost manager` | localhost | Cache manager từ chính container squid | — | — |
| 8 | `deny manager` | mọi nguồn | Cache manager từ nơi khác | `default` | trang Squid gốc |
| 10 | `deny !dryrun to_localhost` | mọi nguồn, trừ dryrun | Đích là địa chỉ loopback. ACL `dst` có tra DNS, nên request dryrun được miễn để không phân giải host trong feed (spec §12.3, `docs/verify-log.md` dòng 37) | `default` | trang Squid gốc |
| 11 | `deny !dryrun to_linklocal` | như trên | Đích link-local (169.254.0.0/16, fe80::/10) | `default` | trang Squid gốc |
| 14 | `deny threat_phishing mark_phishing` | **mọi đối tượng, kể cả admin** | Host trong list phishing | `phishing` | `ERR_LAB_PHISHING` |
| 15 | `deny threat_malware mark_malware` | mọi đối tượng | Host trong list malware | `malware` | `ERR_LAB_MALWARE` |
| 17 | `deny dst_is_ip threat_ips mark_malware` | mọi đối tượng | Chỉ khi URL dùng **IP literal** thì mới so với `threat_ips`, để không tra DNS thừa | `malware` | `ERR_LAB_MALWARE` |
| 18 | `deny doh_providers mark_doh` | mọi đối tượng | DNS over HTTPS resolver đã biết | `doh` | `ERR_LAB_DOH` |
| 21 | `deny net_guest dst_is_ip mark_ip_literal` | guest | Truy cập bằng IP | `ip-literal` | `ERR_LAB_IP_LITERAL` |
| 22 | `deny net_guest cat_gambling mark_gambling` | guest | Cờ bạc | `gambling` | `ERR_LAB_GAMBLING` |
| 23 | `deny net_guest cat_social mark_social` | guest | Mạng xã hội, **mọi giờ** | `social` | `ERR_LAB_SOCIAL` |
| 24 | `deny net_guest cat_games mark_games` | guest | Game, mọi giờ | `games` | `ERR_LAB_GAMES` |
| 25 | `deny net_guest cat_streaming mark_streaming` | guest | Streaming, mọi giờ | `streaming` | `ERR_LAB_STREAMING` |
| 26 | `deny net_guest blocked_paths mark_path` | guest | URL khớp regex trong `blocked_paths.txt` | `path` | `ERR_LAB_PATH` |
| 27 | `deny net_guest blocked_ext mark_filetype` | guest | Đuôi file nguy hiểm trong URL | `filetype` | `ERR_LAB_FILETYPE` |
| 28 | `allow net_guest` | guest | Phần còn lại của guest được phép, **không cần xác thực** | — | — |
| 31 | `deny !authenticated` | nguồn không phải guest | Chưa có hoặc sai credential → **407** (ACL cuối là `proxy_auth`) | — | 407 |
| 32 | `allow grp_admin mark_group_admin` | admin | Admin được phép mọi thứ còn lại. `mark_group_admin` gắn note `policy=group-admin` để bước reply nhận ra admin | — | — |
| 33 | `deny dst_is_ip mark_ip_literal` | staff | Truy cập bằng IP | `ip-literal` | `ERR_LAB_IP_LITERAL` |
| 34 | `deny cat_gambling mark_gambling` | staff | Cờ bạc, mọi giờ | `gambling` | `ERR_LAB_GAMBLING` |
| 35 | `deny work_hours cat_social mark_worktime` | staff | Mạng xã hội **trong giờ làm** | `worktime` | `ERR_LAB_WORKTIME` |
| 36 | `deny work_hours cat_games mark_worktime` | staff | Game trong giờ làm | `worktime` | `ERR_LAB_WORKTIME` |
| 37 | `deny work_hours cat_streaming mark_worktime` | staff | Streaming trong giờ làm | `worktime` | `ERR_LAB_WORKTIME` |
| 38 | `deny blocked_paths mark_path` | staff | Path bị chặn | `path` | `ERR_LAB_PATH` |
| 39 | `deny blocked_ext mark_filetype` | staff | Đuôi file nguy hiểm | `filetype` | `ERR_LAB_FILETYPE` |
| 40 | `allow grp_staff` | staff | Phần còn lại của staff được phép | — | — |
| 41 | `deny all` | còn lại | User đã xác thực nhưng không thuộc nhóm nào. Hiện không xảy ra được: entrypoint từ chối nhóm khác `admin`/`staff` (`docker/squid/entrypoint.sh:44-47`) | `default` | trang Squid gốc |

Với HTTPS, các dòng trên chạy **hai lần** nếu kết nối bị bump: một lần trên `CONNECT host:443` (chỉ có host và port), và một lần trên từng request bên trong (có URL đầy đủ). Ở mode splice chỉ có lần đầu, nên `blocked_paths` và `blocked_ext` không bao giờ khớp với HTTPS splice (spec §2.4, §6.3).

---

## 4. `http_reply_access` (nguyên văn)

Trích nguyên văn `docker/squid/conf/conf.d/41-reply-access.conf`, khớp spec §5.4.

```squid
1  # http_reply_access: block by response MIME type (spec §5.4). Owner: POL-3.
2  http_reply_access deny net_guest blocked_mime mark_filetype_mime
3  http_reply_access allow is_admin_note
4  http_reply_access deny blocked_mime mark_filetype_mime
5  http_reply_access allow all
```

| Dòng | Rule | Ý nghĩa | reason | Trang chặn |
|---|---|---|---|---|
| 2 | `deny net_guest blocked_mime mark_filetype_mime` | Guest nhận response có MIME bị cấm | `filetype-mime` | `ERR_LAB_FILETYPE_MIME` |
| 3 | `allow is_admin_note` | Request đã được gắn `policy=group-admin` ở dòng 32 của `40-access.conf` thì được miễn lọc MIME. Dùng ACL `note` thay vì gọi lại `proxy_auth` (đã kiểm: `docs/verify-log.md` dòng 41) | — | — |
| 4 | `deny blocked_mime mark_filetype_mime` | Staff nhận MIME bị cấm | `filetype-mime` | `ERR_LAB_FILETYPE_MIME` |
| 5 | `allow all` | Còn lại | — | — |

- Log của request bị chặn ở bước này có dạng `TCP_DENIED_REPLY/403 policy=filetype-mime` (`docs/verify-log.md` dòng 40).
- Quét virus (ICAP RESPMOD) chạy **trước** bước này và không phụ thuộc nhóm: admin cũng bị chặn EICAR (T5.7).

---

## 5. Định nghĩa ACL

Tên ACL cố định theo spec §5.2. Danh sách dưới đây lấy từ file config thật. Các file list nằm trong `/etc/squid/policy/lists/`, mount từ `./policy/lists/` (ro).

### 5.1 Mạng, port, xác thực

| ACL | Loại | Giá trị | Nguồn |
|---|---|---|---|
| `net_staff` | `src` | `10.10.0.0/24` (khai báo nhưng **không** rule nào dùng) | `10-acl-network.conf:2` |
| `net_guest` | `src` | `10.20.0.0/24` | `10-acl-network.conf:3` |
| `SSL_ports` | `port` | `443` | `10-acl-network.conf:5` |
| `Safe_ports` | `port` | `80`, `443`, `21`, `70`, `210`, `1025-65535`, `280`, `488`, `591`, `777` | `10-acl-network.conf:6-15` |
| `authenticated` | `proxy_auth` | `REQUIRED` | `12-acl-auth.conf:7` |
| `grp_admin` | `proxy_auth` | `/etc/squid/auth/group_admin.txt` (entrypoint sinh) | `12-acl-auth.conf:8` |
| `grp_staff` | `proxy_auth` | `/etc/squid/auth/group_staff.txt` (entrypoint sinh) | `12-acl-auth.conf:9` |
| `localhost`, `manager`, `to_localhost`, `to_linklocal`, `CONNECT`, `all` | dựng sẵn | Squid tự định nghĩa | `docs/verify-log.md` dòng 18 |

### 5.2 Danh mục và threat (`11-acl-lists.conf`)

`local/` là seed commit trong repo; `feeds/` do `make feeds` sinh (gitignored, `make init` tạo file rỗng để Squid không fatal).

| ACL | Loại | File list | Dòng |
|---|---|---|---|
| `cat_social` | `dstdomain` | `local/social.txt`, `feeds/ut1_social_networks.txt` | 4-5 |
| `cat_games` | `dstdomain` | `local/games.txt`, `feeds/ut1_games.txt` | 6-7 |
| `cat_streaming` | `dstdomain` | `local/streaming.txt` | 8 |
| `cat_gambling` | `dstdomain` | `local/gambling.txt`, `feeds/ut1_gambling.txt` | 9-10 |
| `threat_phishing` | `dstdomain` | `local/phishing.txt`, `feeds/phishing.txt`, `feeds/ut1_phishing.txt` | 12-14 |
| `threat_malware` | `dstdomain` | `local/malware.txt`, `feeds/malware.txt`, `feeds/ut1_malware.txt` | 15-17 |
| `threat_ips` | `dst` | `feeds/threat_ips.txt` | 18 |
| `threat_sni` | `ssl::server_name` | 6 file của `threat_phishing` + `threat_malware` | 21-26 |
| `nobump_sni` | `ssl::server_name` | `local/nobump.txt` | 27 |
| `doh_providers` | `dstdomain` | `local/doh.txt` | 29 |

Seed cục bộ hiện có (`policy/lists/local/`):

| File | Nội dung |
|---|---|
| `social.txt` | `.social.lab.test`, `.facebook.com`, `.instagram.com`, `.tiktok.com`, `.x.com` |
| `games.txt` | `.games.lab.test`, `.roblox.com`, `.steampowered.com` |
| `streaming.txt` | `.stream.lab.test`, `.youtube.com`, `.googlevideo.com`, `.netflix.com` |
| `gambling.txt` | `.gamble.lab.test` |
| `phishing.txt` | `uitbank-secure-login.lab.test` |
| `malware.txt` | `.malware-cdn.lab.test` |
| `doh.txt` | `dns.lab.test`, `.cloudflare-dns.com`, `dns.google`, `.dns.quad9.net`, `doh.opendns.com`, `.dns.nextdns.io` |
| `nobump.txt` | `.uitbank.lab.test`, `.vietcombank.com.vn`, `.bidv.com.vn`, `.vssid.vn` |
| `blocked_paths.txt` | `^https?://allowed\.lab\.test/upload` |
| `never_block.txt` | Không dùng trong ACL; là allowlist khi chuẩn hóa feed (spec §12.2) |

### 5.3 Các ACL còn lại (`13-acl-misc.conf`, `14-dryrun.conf`)

| ACL | Loại | Giá trị | Nguồn |
|---|---|---|---|
| `dst_is_ip` | `dstdom_regex -n` | `^[0-9]+(\.[0-9]+){3}$` và `^\[?[0-9a-fA-F]*:[0-9a-fA-F:.]*\]?$`. `-n`: không tra DNS | `13-acl-misc.conf:5-6` |
| `blocked_ext` | `urlpath_regex -i` | `\.(exe\|msi\|scr\|bat\|cmd\|ps1\|vbs\|jar\|apk\|dmg)(\?.*)?$` | `13-acl-misc.conf:8` |
| `blocked_mime` | `rep_mime_type -i` | `^application/x-msdownload$`, `^application/x-msdos-program$`, `^application/x-dosexec$`, `^application/vnd\.android\.package-archive$` | `13-acl-misc.conf:9-12` |
| `blocked_paths` | `url_regex -i` | `local/blocked_paths.txt` | `13-acl-misc.conf:13` |
| `work_hours` | `time` hoặc `src` (tùy mode) | `include /etc/squid/policy/generated/work_hours.conf` | `13-acl-misc.conf:16` |
| `step1`, `step2`, `step3` | `at_step` | `SslBump1`, `SslBump2`, `SslBump3` | `13-acl-misc.conf:18-20` |
| `mark_<reason>` (13 ACL) | `annotate_transaction` | `policy=<reason>` | `13-acl-misc.conf:24-36` |
| `mark_group_admin` | `annotate_transaction` | `policy=group-admin` | `13-acl-misc.conf:40` |
| `is_admin_note` | `note` | `policy group-admin` | `13-acl-misc.conf:41` |
| `dryrun` | `req_header` | `X-Lab-Dryrun -i ^1$`; kèm `never_direct allow dryrun` | `14-dryrun.conf:4-5` |

Dryrun (spec §12.3): request có header `X-Lab-Dryrun: 1` không bao giờ được đi tới đích. Bị chặn thì nhận 403 như thường; lọt qua thì nhận 502 (`UPSTREAM_ERROR`) vì không có `cache_peer`. Chỉ dùng được với URL `http://`. S3, T4.5, T4.6 dùng cơ chế này để kiểm host trong feed mà không chạm tới chúng.

---

## 6. Reason, ACL đánh dấu và trang chặn

Mỗi dòng deny kết thúc bằng một `mark_<reason>`. Lý do: `deny_info` gắn vào **ACL cuối cùng** của dòng, và note `policy` được ghi vào trường 12 của `access_lab.log` (spec §5.6).

| reason | ACL đánh dấu | Trang chặn | Nơi phát sinh | Nguồn |
|---|---|---|---|---|
| `phishing` | `mark_phishing` | `ERR_LAB_PHISHING` | `40-access.conf:14` | `70-errors.conf:6` |
| `malware` | `mark_malware` | `ERR_LAB_MALWARE` | `40-access.conf:15`, `:17` | `70-errors.conf:7` |
| `doh` | `mark_doh` | `ERR_LAB_DOH` | `:18` | `70-errors.conf:8` |
| `ip-literal` | `mark_ip_literal` | `ERR_LAB_IP_LITERAL` | `:21`, `:33` | `70-errors.conf:9` |
| `gambling` | `mark_gambling` | `ERR_LAB_GAMBLING` | `:22`, `:34` | `70-errors.conf:10` |
| `social` | `mark_social` | `ERR_LAB_SOCIAL` | `:23` | `70-errors.conf:11` |
| `games` | `mark_games` | `ERR_LAB_GAMES` | `:24` | `70-errors.conf:12` |
| `streaming` | `mark_streaming` | `ERR_LAB_STREAMING` | `:25` | `70-errors.conf:13` |
| `worktime` | `mark_worktime` | `ERR_LAB_WORKTIME` | `:35-37` | `70-errors.conf:14` |
| `path` | `mark_path` | `ERR_LAB_PATH` | `:26`, `:38` | `70-errors.conf:15` |
| `filetype` | `mark_filetype` | `ERR_LAB_FILETYPE` | `:27`, `:39` | `70-errors.conf:16` |
| `filetype-mime` | `mark_filetype_mime` | `ERR_LAB_FILETYPE_MIME` | `41-reply-access.conf:2`, `:4` | `70-errors.conf:17` |
| `malware-content` | (không có, do ICAP) | `VIRUS_FOUND` của c-icap, marker `reason=malware-content` | ICAP RESPMOD | `docker/icap/Dockerfile:13`; spec §7 |
| `sni-threat` | `mark_sni_threat` | Không có trang: kết nối bị đóng (`terminate`) | `sslbump-common.conf.tmpl:10` | spec §6.2 |
| `default` | (không có) | Trang gốc của Squid, ví dụ khi deny ở dòng 5, 6, 8, 10, 11, 41 | `40-access.conf` | spec §5.6, §9.1 |

- Mọi trang `ERR_LAB_*` sinh lúc build image từ `docker/squid/errors/ERR_LAB.tmpl` + `reasons.tsv` (12 dòng), có marker `<!-- LAB-BLOCK reason=<reason> -->` (`docker/squid/errors/build-errors.sh:11-15`).
- Với `malware-content`, trường `policy` trong log là `-`. Lý do chặn chỉ nằm trong body trang (`docs/verify-log.md` dòng 35). Verdict của ICAP được ghi ở trường 17 (`X-Infection-Found`) (`60-logging.conf:9`; `docs/open-questions.md` #3).
- Request admin được ALLOW có `policy=group-admin` trong log, do `mark_group_admin` ghi đè key `policy`. Spec §5.4 chấp nhận hành vi này.

---

## 7. SslBump theo `TLS_MODE`

Nguồn: spec §6.2, §6.3; `docker/squid/templates/sslbump-*.conf.tmpl`. Mặc định `selective`. Đổi bằng `make tls-mode MODE=splice|bump|selective`.

Phần chung cho mọi mode (`sslbump-common.conf.tmpl:9-10`):

```squid
ssl_bump peek step1
ssl_bump terminate threat_sni mark_sni_threat
```

| Mode | Rule thêm sau phần chung | Staff | Guest | Host `nobump_sni` (vd `uitbank.lab.test`) | Nguồn |
|---|---|---|---|---|---|
| `splice` | `ssl_bump splice all` | splice | splice | splice | `sslbump-splice.conf.tmpl:3` |
| `bump` | `ssl_bump bump all` | bump | bump → `TLS_ERROR` (T8.9) | **bump** | `sslbump-bump.conf.tmpl:3` |
| `selective` | `ssl_bump splice nobump_sni`<br>`ssl_bump splice net_guest`<br>`ssl_bump bump all` | bump | splice | splice | `sslbump-selective.conf.tmpl:3-5` |

Hệ quả theo spec §6.3 (cho request **được cho phép**):

| Quan sát | splice | selective, Staff | selective, Guest | bump, Guest |
|---|---|---|---|---|
| Issuer client thấy | Lab Public Root CA (T7.4) | SWG Proxy CA (T8.1) | Lab Public Root CA (T8.4) | SWG Proxy CA → `TLS_ERROR` (T8.9) |
| Chặn theo path / ext / MIME trên HTTPS | Không (T7.3 `[L]`, T6.7 `[L]`) | Có (T8.2, T6.8) | Không | Có |
| ICAP quét file HTTPS | Không (T5.9 `[L]`) | Có (T5.10) | Không (T5.11 `[L]`) | Có |
| Cache HTTPS | Không (T7.8 `[L]`) | Có (T8.7) | Không | Có |
| `curl --pinnedpubkey` tới `pinned.lab.test` | OK (T7.7) | FAIL (T8.5 `[L]`) | OK | FAIL |
| `%ssl::bump_mode` trong log | `splice` (T7.5) | `bump` (T8.8) | `splice` | `bump` |

- Chặn theo **domain** (category, threat, DoH, worktime) vẫn hoạt động ở mọi mode vì dựa vào host của CONNECT (T7.1 ở mode splice).
- Request bị **deny** ở CONNECT luôn bị bump để đưa trang chặn, ở mọi mode và với mọi client (mục 9, điểm 8).

---

## 8. Giờ làm, băng thông, cache

### 8.1 Giờ làm (spec §5.5)

`scripts/set-worktime.sh` ghi `policy/generated/work_hours.conf` rồi `squid -k parse` và reconfigure (`scripts/set-worktime.sh:15-20`, `:28-39`).

| Mode | Dòng ACL | Dùng khi |
|---|---|---|
| `real` | `acl work_hours time MTWHF 08:00-17:00` | Vận hành và demo (mặc định trong `.env`) |
| `always` | `acl work_hours time 00:00-23:59` | Test chặn trong giờ (T2.4–T2.7, T7.1, seed T11.1) |
| `never` | `acl work_hours src 192.0.2.254/32` | Test ngoài giờ; mặc định của test runner (`tests/lib/model.py:17-19`) |

`work_hours` chỉ xuất hiện ở các dòng 35-37 (nhóm 3), nên **chỉ ảnh hưởng Staff**. Guest bị chặn category mọi lúc; Admin không bao giờ bị chặn category.

### 8.2 Băng thông (spec §5.7)

Render từ `docker/squid/templates/delay.conf.tmpl` thành `conf.d/51-delay.conf`:

```squid
delay_pools 1
delay_class 1 2
delay_parameters 1 -1/-1 ${GUEST_RATE_BYTES}/${GUEST_RATE_BYTES}
delay_access 1 allow net_guest
delay_access 1 deny all
```

Class 2, không giới hạn tổng (`-1/-1`), mỗi host guest tối đa `GUEST_RATE_BYTES` byte/giây (mặc định 262144). Chỉ `net_guest` bị giới hạn; staff, admin và host đi qua cổng publish không bị. Test: T10.3 (guest ≤ 1.2 × rate), T10.4 (alice > 4 × rate) (`tests/scenarios/s10_cache_bandwidth.py:25-28`).

### 8.3 Cache (spec §5.8)

`50-cache.conf`: `cache_mem 256 MB`, `maximum_object_size_in_memory 8 MB`, `cache_dir ufs /var/spool/squid 2048 16 256`, `maximum_object_size 64 MB`, giữ `refresh_pattern` mặc định của Ubuntu.

- Dòng `refresh_pattern -i (/cgi-bin/|\?) 0 0% 0` làm URL có query string không được cache, nên test cache dùng path duy nhất `/cacheable/<runid>/...` (`50-cache.conf:8-11`).
- HTTPS chỉ cache được khi bị bump.
- Test: T10.1 (HTTP, lần 2 HIT), T10.2 (`/nocache/1m.bin`, không HIT), T8.7 (HTTPS bump, lần 2 HIT), T7.8 `[L]` (HTTPS splice, không HIT).

---

## 9. Những điểm first-match dễ nhầm

`http_access` dừng ở dòng **đầu tiên** khớp (spec §5.4). Các hệ quả dưới đây suy ra từ thứ tự ở mục 3; không cái nào là bug.

1. **Threat đứng trước mọi thứ, kể cả admin.** Dòng 14-18 nằm trước `allow grp_admin` (dòng 32), nên admin vẫn bị chặn phishing, malware, DoH (T4.2). Ngược lại, admin được miễn mọi thứ từ dòng 33 trở đi: IP literal, cờ bạc, worktime, path, đuôi file (T9.5, T2.10, T2.7, T6.5).
2. **Host vừa thuộc gambling vừa thuộc phishing thì reason là `phishing`.** Dòng 14 khớp trước dòng 22/34. Tương tự: host vừa phishing vừa malware → `phishing` (dòng 14 trước 15); host vừa category vừa DoH → `doh`.
3. **`feeds/ut1_malware.txt` hiện rỗng, nên `threat_malware` chỉ gồm `feeds/malware.txt` (URLhaus) và seed `local/malware.txt`.** Archive UT1 `malware.tar.gz` không có member `malware/domains` (nó chứa `phishing/domains`, `docs/verify-log.md` dòng 46), và `update_feeds.py` chỉ nhận member đúng category (`scripts/update_feeds.py:409-421`, spec §12.2), nên nguồn này bị từ chối: bản `results/feeds_stats.json` của `make feeds` 22:23:40 ngày 16/12 ghi `ut1:malware` lỗi `archive has no malware/domains member` (bản này đã bị ghi đè, xem `docs/scenarios.md` §6.1). `feeds/malware.txt` (URLhaus) có 1090 entry từ lần `update_feeds.py --only urlhaus` lúc 23:51:24 ngày 16/12 (`results/20261216-235441/feeds_stats.json`). Quan sát ngày 04/12 "`ut1_malware.txt` giống hệt `ut1_phishing.txt` (239.993 entry), luôn ra reason `phishing`" là của bản script **trước** khi có kiểm member (`docs/verify-log.md` dòng 46, 56), không còn là trạng thái hiện tại. Khi chọn host mẫu cho T4.6 / demo malware, dùng host trong `feeds/malware.txt` (cần Auth-Key; chỉ dryrun, không truy cập) hoặc `local/malware.txt`.
4. **Thứ tự category của guest:** gambling (22) → social (23) → games (24) → streaming (25). Host thuộc hai category nhận reason của dòng đứng trước. Với staff, gambling (34) cũng đứng trước worktime (35-37).
5. **`dst_is_ip` của guest đứng trước category.** Guest truy cập bằng IP luôn nhận `ip-literal`, dù IP đó là của site cờ bạc.
6. **`threat_ips` chỉ khớp khi URL dùng IP literal** (dòng 17). Domain phân giải ra IP độc hại **không** bị chặn bởi dòng này. Đây là thiết kế để không tra DNS (spec §5.4, §12.3).
7. **Guest không bao giờ thấy 407 và không có khái niệm giờ làm.** `allow net_guest` (dòng 28) đứng trước `deny !authenticated` (dòng 31). Guest bị chặn social/games/streaming **mọi lúc** với reason `social`/`games`/`streaming`, không phải `worktime`. Guest không chịu `work_hours`.
8. **HTTPS bị chặn ở CONNECT → "Force bump action on error".** Trên cổng `ssl-bump`, Squid trả 200 cho CONNECT bị deny rồi bump bằng SWG Proxy CA để đưa trang chặn, **bỏ qua các rule `ssl_bump`**, ở cả 3 mode. Staff thấy trang chặn (T2.5, T7.1, T9.6). Guest chỉ thấy lỗi chứng chỉ, nên T1.5 và T4.3 mong đợi `TLS_ERROR` `[L]` kèm log `TCP_DENIED/200 policy=<reason>` (`docs/t15-findings.md`; `tests/scenarios/s01_network.py:9-11`; `s04_phishing.py:15-17`). Thử thách 407 thì được trả thẳng, không bump.
9. **Firefox (hoặc curl) trên host được tính là Staff/Admin, không phải Guest.** Không rule nào dùng `net_staff`; điều kiện là "không thuộc `net_guest`". Host đi vào qua cổng publish với IP nguồn ngoài `10.20.0.0/24` (trên Docker Desktop là `172.30.0.1`), nên phải xác thực, nhận chính sách theo tài khoản (`alice` → staff, `admin1` → admin), và không bị delay pool. Muốn demo đúng vai BYOD thì phải đi từ `lan_guest` (plan INF-8).
10. **Host chỉ bị chặn theo SNI khi CONNECT được phép.** Nếu CONNECT host đã thuộc `threat_phishing`/`threat_malware`, request bị deny ở dòng 14/15 (reason `phishing`/`malware`) trước khi tới `ssl_bump`. `sni-threat` chỉ xuất hiện khi CONNECT host sạch nhưng SNI độc hại (T7.6), hoặc ở transparent mode.
11. **Ở mode `bump`, `nobump_sni` không còn tác dụng.** File `sslbump-bump.conf.tmpl` chỉ có `ssl_bump bump all`, nên `uitbank.lab.test` cũng bị bump (spec §6.3).
12. **Path và đuôi file trên HTTPS chỉ chặn được khi bump.** URL của CONNECT là `host:443`, không có path, nên `blocked_paths` (regex `^https?://allowed\.lab\.test/upload`) và `blocked_ext` không khớp ở lần xét trên CONNECT. T7.3 và T6.7 (splice) vì vậy là `[L]` ALLOW.
13. **`blocked_ext` xét path URL, `blocked_mime` xét header response.** `renamed-exe.txt` (MIME `text/plain`) lọt cả hai (T6.4 `[L]`). `/dl/a1b2c3` không có đuôi nhưng bị chặn theo MIME (T6.3).
14. **`mark_group_admin` ghi đè note `policy`.** Request admin được ALLOW có `policy=group-admin`. Đây cũng là cách `http_reply_access` nhận ra admin (dòng 3 của `41-reply-access.conf`).
15. **Dryrun miễn hai rule `dst` ở dòng 10-11.** Request dryrun tới host trỏ về loopback sẽ không bị dòng 10 chặn; nó vẫn không đi đâu được vì `never_direct allow dryrun` (spec §12.3).

---

## 10. Ô chưa có test tự động

Tổng hợp từ cột "Test ID chứng minh" ở mục 2. Đây là khoảng trống về **phủ test**, không phải lỗi config.

| Ô ma trận | Ghi chú |
|---|---|
| `threat_malware` với Guest, Admin | Cùng dòng 15, áp cho mọi đối tượng |
| `threat_ips` (mọi đối tượng) | `feeds/threat_ips.txt` có 6352 IP từ URLhaus (16/12 23:51:24; `squid -k parse` không còn WARNING `empty ACL threat_ips`), nhưng chưa có case nào kiểm dòng 17 |
| `doh_providers` với Guest, Admin | |
| `dst_is_ip` với Guest | Dòng 21 |
| `blocked_paths` với Guest, Admin | Dòng 26; admin được miễn ở dòng 32 |
| `blocked_mime` với Guest | Dòng 2 của `41-reply-access.conf` |
| `threat_sni` với Guest, Admin | Guest chỉ có probe tay (`docs/t15-findings.md` dòng 37) |
| Staff + `cat_streaming` trong giờ | Có T2.4 (social), T2.6 (games), chưa có streaming |

---

## 11. Điểm lệch cần nhóm xác nhận

File này không tự chọn bên nào. Các điểm dưới đây đều không làm sai ma trận spec §5.3, nhưng có thể gây hiểu nhầm khi đọc hoặc chạy test.

| # | Chỗ A | Chỗ B | Ảnh hưởng / gợi ý |
|---|---|---|---|
| P1 | `tests/scenarios/s08_selective.py:20`: `SUPPORT_CASES` có T1.5 mong đợi `BLOCK` reason `social` | Spec §13 T1.5 và `tests/scenarios/s01_network.py:9-11`: `TLS_ERROR` `[L]` + logcheck (phương án A) | `SUPPORT_CASES` chỉ được `scripts/test_tls.py --scenario SUPPORT` dùng, runner chung không dùng. Nếu ai chạy lệnh này sẽ thấy T1.5 FAIL. Nên cập nhật theo A hoặc bỏ (file thuộc track TLS) |
| P2 | `CLAUDE.md` §6: "Template tương ứng [với mỗi reason] là `ERR_LAB_<REASON>`" | `reasons.tsv` chỉ có 12 reason. Không có `ERR_LAB_MALWARE_CONTENT` (dùng `VIRUS_FOUND` của c-icap, spec §7), `ERR_LAB_SNI_THREAT` (terminate, không có trang), `ERR_LAB_DEFAULT` (trang gốc Squid) | Chỉ là câu chữ trong `CLAUDE.md`. Spec §5.6 + §7 đã đúng với repo |
| P3 | Spec §5.3 dòng `threat_malware`, `threat_ips`: BLOCK cho mọi đối tượng | `40-access.conf:17` chỉ xét `threat_ips` khi đích là IP literal (spec §5.4 cũng vậy) | Spec và config khớp nhau, nhưng câu ở ma trận dễ hiểu thành "mọi request tới IP độc hại đều bị chặn". Gợi ý thêm chú thích vào §5.3 |
| P4 | Spec §6.3: `%ssl::bump_mode` của guest ở selective là `splice` | Request bị deny ở CONNECT bị bump ở mọi mode, log `bump` (`docs/t15-findings.md` mục 1-2) | Spec §5.6 đã nêu hạn chế này; bảng §6.3 nên ghi rõ "chỉ áp cho request được cho phép" |
| P5 | `docker/squid/errors/reasons.tsv`: trang `worktime` ghi cố định "thứ Hai đến thứ Sáu, 08:00 đến 17:00" | Khi chạy `WORK_HOURS_MODE=always`, trang vẫn hiện câu đó dù chặn cả cuối tuần | Chỉ ảnh hưởng nội dung hiển thị khi demo/test. Không đổi reason |
| P6 | Spec §5.2 coi `ut1_malware.txt` là nguồn của `threat_malware`; spec §12.1 liệt kê `malware` trong category UT1 mặc định | Nguồn này hiện không cho entry nào: archive UT1 `malware.tar.gz` không có member `malware/domains` nên `update_feeds.py` từ chối (spec §12.2), file `feeds/ut1_malware.txt` rỗng (`results/feeds_stats.json` 16/12, mục `files`). `threat_malware` có dữ liệu feed nhờ `feeds/malware.txt` (URLhaus, 1090 entry từ 16/12 23:51:24) | Không phải lệch config. Khi trình bày số liệu theo reason (`make summary`), reason `malware` đến từ seed `malware-cdn.lab.test` và từ request dryrun của T4.6 (host lấy mẫu từ `feeds/malware.txt`, không đi tới đích). Nhóm quyết định có giữ `malware` trong `UT1_CATEGORIES` hay ghi chú ở spec §12.1 |
