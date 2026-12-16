# Dàn ý báo cáo cuối kỳ (DOC-3)

> Theo spec §16 (dàn ý 7 chương) và plan §8 (phân công chương), §5.8 (việc viết báo cáo). Bản nháp do agent soạn ngày 16/12/2026, **cần rà soát trước khi commit**.
>
> Số liệu cuối lấy từ lần chạy arm64 `20261216-235441` ngày 16/12/2026 (HEAD `d19cdfb`, code giống commit `5d803ae`), tổng hợp trong [scenarios.md](../scenarios.md). amd64 chưa chạy, dự kiến 17/12 (plan §5.9).

**Quy ước cột Trạng thái**

| Trạng thái | Nghĩa |
|---|---|
| Có sẵn | Nội dung đã có trong repo và khớp cấu hình cuối, chỉ cần chuyển thành văn báo cáo |
| Cần viết lại | Đã có nguồn nhưng lỗi thời, đang ở dạng ghi chú, hoặc lệch với cấu hình cuối |
| Cần viết mới | Chưa có nguồn trong repo |
| TODO amd64 | Thiếu số liệu amd64 |
| TODO ảnh | Thiếu ảnh chụp thật (Wireshark, trang chặn, dashboard) |

## Tổng quan

| Chương | Người viết (plan §8) | Nguồn chính | Trạng thái |
|---|---|---|---|
| 1. Tổng quan | TV1 | spec §0–§1, `bao-cao-tien-do-cuoi-ki.md` §1–§2 | Cần viết lại |
| 2. Cơ sở lý thuyết | 2.1 TV1 · 2.2 TV2 · 2.3 TV3 | `tls-limitations.md`, spec §3, §6, §7, §12, plan §9 | 2.1 cần viết mới; 2.2, 2.3 cần viết lại |
| 3. Thiết kế | TV1 | `architecture.md`, `policy-matrix.md` | Có sẵn (chưa review) |
| 4. Triển khai | 4.1 TV1 · 4.2 TV2 · 4.3 TV3 | `architecture.md` §6–§10, `trung-handoff.md`, `wireshark.md`, `verify-log.md` | Cần viết lại |
| 5. Kịch bản và đánh giá | Cả nhóm, TV3 chủ trì, TV2 chủ trì số đo hiệu năng | `scenarios.md`, `results/` | Có sẵn cho arm64; TODO amd64; TODO ảnh |
| 6. Giới hạn và thảo luận | TV2 | `tls-limitations.md`, `t15-findings.md`, `open-questions.md`, `scenarios.md` | Cần viết lại |
| 7. Kết luận và hướng phát triển | TV1 | spec §14, §17, plan §6.1 | Cần viết mới |

---

## Chương 1. Tổng quan (TV1)

| Mục | Nội dung | Nguồn | Trạng thái |
|---|---|---|---|
| 1.1 Bối cảnh và mục tiêu | Vì sao cần SWG; 6 mục tiêu của đồ án | spec §0; `bao-cao-tien-do-cuoi-ki.md` §2 (vẫn dùng được) | Cần viết lại |
| 1.2 Phạm vi | Lab Docker Compose, explicit forward proxy, domain giả `*.lab.test` (RFC 6761), không dùng malware thật (chỉ EICAR), không truy cập host trong threat feed | spec §0–§2.3, CLAUDE.md §7 | Cần viết lại |
| 1.3 Nhóm và phân công | 3 track INF/POL, TLS, THR | plan §2 | Có sẵn |
| 1.4 Môi trường thực nghiệm | arm64: Mac M2, Docker Desktop, Squid 6.14 (`squid-openssl`), c-icap 0.5.10, `clamav/clamav-debian:1.4`. amd64: máy TV2/TV3 | plan §3, verify-log 22/10, `results/bench/.../metadata.json` | TODO amd64 |

## Chương 2. Cơ sở lý thuyết

| Mục | Người | Nội dung | Nguồn | Trạng thái |
|---|---|---|---|---|
| 2.1 Proxy và SWG | TV1 | Forward/reverse/transparent proxy; SWG so với NGFW, DNS filtering, CASB, SASE/SSE | plan §9.3 (tài liệu các hãng, chỉ dùng cho mục này) | Cần viết mới |
| 2.2 HTTP và TLS | TV2 | HTTP, CONNECT, TLS 1.2/1.3, PKI, SNI, ECH, HSTS, pinning; SslBump `peek`/`splice`/`bump`/`terminate` | `tls-limitations.md`; spec §3, §6; RFC 9110, RFC 8446 (plan §9.3) | Cần viết lại (đang ở dạng tài liệu thiết kế) |
| 2.3 Quét nội dung và threat intelligence | TV3 | ICAP (RFC 3507, REQMOD/RESPMOD), antivirus theo chữ ký, EICAR, phishing, threat feed (URLhaus, OpenPhish), blacklist UT1, Tranco | spec §7, §12; plan §9.2–§9.3 | Cần viết lại |

## Chương 3. Thiết kế (TV1)

| Mục | Nội dung | Nguồn | Trạng thái |
|---|---|---|---|
| 3.1 Topology | 4 network, IP cố định, cổng publish chỉ trên 127.0.0.1 | `architecture.md` §2 | Có sẵn |
| 3.2 Thành phần | squid, icap, clamav, testweb, client-staff, client-guest, goaccess, sniffer | `architecture.md` §3 | Có sẵn |
| 3.3 Chống đi vòng | `internal: true`, không có default route | `architecture.md` §4 | Có sẵn |
| 3.4 Luồng request | HTTP + ICAP, splice, bump + RESPMOD, deny ở CONNECT, terminate theo SNI, 407 | `architecture.md` §5 (Mermaid) | Có sẵn |
| 3.5 Ma trận chính sách | 3 đối tượng × đích; thứ tự `http_access` first-match | `policy-matrix.md` §1–§4, §9 | Có sẵn |
| 3.6 PKI hai CA | Lab Public Root CA (mọi máy tin) và SWG Proxy CA (chỉ staff tin) | `architecture.md` §7; spec §3 | Có sẵn |
| 3.7 Ba `TLS_MODE` | splice, bump, selective và lý do chọn selective làm mặc định | `policy-matrix.md` §7; `tls-limitations.md` | Có sẵn |

`bao-cao-tien-do-cuoi-ki.md` §3–§5 cũng mô tả topology và luồng, nhưng đã có `architecture.md` thay thế. Nếu dùng lại thì phải đối chiếu (ví dụ: dòng 250 vẫn ghi "TSV 16 trường").

## Chương 4. Triển khai

| Mục | Người | Nội dung | Nguồn | Trạng thái |
|---|---|---|---|---|
| 4.1 Hạ tầng và policy | TV1 | Compose, image Squid, render template bằng `envsubst`, `conf.d/`, auth và nhóm, ACL, trang chặn `ERR_LAB_*`, giờ làm, cache, delay pool | `architecture.md` §6, §8; `policy-matrix.md` §5–§8; README | Cần viết lại |
| 4.2 Testweb, client, TLS | TV2 | nginx `testweb` và fixture, probe JSON, PKI, template SslBump, `access_tls.log`, capture | `trung-handoff.md`; `tls-limitations.md`; `wireshark.md`; spec §8–§9 | Cần viết lại |
| 4.3 ICAP, feed, logging | TV3 | c-icap `virus_scan` + `clamd_mod` qua unix socket, fail-open/closed, `update_feeds.py` (chuẩn hóa, khử trùng chéo file, rollback), dryrun, logformat `lab` 17 trường, `log_summary.py`, GoAccess | `architecture.md` §9–§10; spec §7, §10, §12; verify-log 11/11, 04/12, 05/12 | Cần viết lại |
| 4.4 Test runner | TV3 | Model `Case`, actor, state, evidence theo `X-Lab-Test-Id`, `probe_sample` (seed 140) và `sample_filter.py` | spec §11; [scenarios.md §2](../scenarios.md) | Có sẵn |
| 4.5 Các điểm lệch so với spec | Mỗi track | Các dòng verify-log có quyết định "đã sửa spec" hoặc "chưa sửa spec" | `verify-log.md` | Cần viết lại (chọn lọc) |

## Chương 5. Kịch bản và đánh giá (TV3 chủ trì)

Theo plan §8, mỗi người viết kết quả và nhận xét cho phần của mình. TV2 chủ trì số đo hiệu năng. TV3 biên tập chung.

| Mục | Người | Nguồn | Trạng thái |
|---|---|---|---|
| 5.1 Phương pháp kiểm thử | TV3 | [scenarios.md §2](../scenarios.md) | Có sẵn |
| 5.2 Bảng tổng hợp S0–S11 | TV3 | [scenarios.md §1](../scenarios.md); `results/20261216-235441/results.md` | Có sẵn (arm64: 89 case, 76 PASS, 13 PASS (limitation), 0 FAIL, 0 SKIP); TODO amd64 |
| 5.3 Kết quả S1, S2, S6, S10 | TV1 | scenarios.md §3 | Có sẵn; TODO ảnh |
| 5.4 Kết quả S7, S8, S9 | TV2 | scenarios.md §3 | Có sẵn; TODO ảnh |
| 5.5 Kết quả S0, S3, S4, S5, S11 | TV3 | scenarios.md §3 | Có sẵn; T4.6 PASS 20/20 (URLhaus đã nạp lúc 23:51:24 ngày 16/12, 1090 entry); TODO ảnh |
| 5.6 Hiệu năng B1–B8 | TV2 | [scenarios.md §4](../scenarios.md); `results/bench/20261216-232159-1ca32a/` | Có sẵn cho arm64; TODO amd64 |
| 5.7 Thống kê log và dashboard | TV3 | [scenarios.md §5](../scenarios.md); `results/20261216-235441/log_summary.md` (bản chép của `results/log_summary.md` lúc 23:58; cộng dồn access log từ 09/11) | Có sẵn cho log; dashboard: TODO ảnh và bằng chứng |
| 5.8 Feed và false positive | TV3 | [scenarios.md §6](../scenarios.md); `results/eval_fp.md` (23:55:54); `results/20261216-235441/feeds_stats.json` | Có sẵn; TODO amd64 (`make eval-fp`). `feeds_stats.json` hiện chỉ có mục `urlhaus` (lần `update_feeds.py --only urlhaus` 23:51:24); số liệu từng nguồn OpenPhish/UT1 của bản 22:23:40 đã bị ghi đè, chỉ còn bản chép trong scenarios.md §6.1 |
| 5.9 Phân tích gói tin | TV2 | [scenarios.md §7](../scenarios.md); `captures/*.tshark.txt` | Có sẵn; TODO ảnh Wireshark |
| 5.10 Phát hiện thực nghiệm | TV3 biên tập | Mục "Phát hiện thực nghiệm" bên dưới | Cần viết lại |

### 5.10 Phát hiện thực nghiệm

Những điều nhóm phát hiện trong khi làm, có bằng chứng trong repo. Không lấy từ tài liệu bên ngoài.

| # | Phát hiện | Bằng chứng | Ảnh hưởng và cách xử lý |
|---|---|---|---|
| 1 | **Archive UT1 `malware.tar.gz` thực chất chứa danh sách phishing** | verify-log 04/12: `tar -tzvf` cho thấy archive malware chứa `phishing/domains` và có cùng kích thước 2421985 byte với `phishing.tar.gz`. Ngày 16/12, bản `feeds_stats.json` lúc 22:23:40 ghi cùng `bytes` 2430910 cho `ut1:malware` và `ut1:phishing`, `ut1:malware` có status `error` (`archive has no malware/domains member`). Bản này đã bị ghi đè (lúc 23:42:54 và 23:51:24, xem [scenarios.md §6.1](../scenarios.md)); dòng lỗi từng có trong `results/eval_fp.md` bản 23:16:41, nay cũng đã bị ghi đè | `update_feeds.py` chỉ nhận đúng member của category (spec §12.2, mục "Ghi file an toàn"). Nhờ vậy không đưa 241766 domain phishing vào list malware dưới sai nhãn. Theo verify-log 04/12, các host này vẫn bị chặn với reason `phishing` vì `threat_phishing` đứng trước |
| 2 | **Trùng lặp giữa các file cùng ACL làm Squid FATAL** | verify-log 05/12: sau `make feeds`, Squid báo `ERROR: '.0365dd.com' is a subdomain of '0365dd.com'` và `FATAL: Bungled ... 11-acl-lists.conf line 14` (OpenPhish `0365dd.com` và UT1 `.0365dd.com`, 5 cặp). Thử `squid -k parse -f`: `.p` ở file sau phủ entry ở file trước thì FATAL; `.p` trước `p` cũng FATAL; `.p` trước `x.p` chỉ WARNING; `.p` giống hệt ở hai file thì OK | Khôi phục khử trùng chéo file theo ACL (`ACL_FILES`/`COVERERS`), dựng lại từ `feeds/raw.d/`, dừng trước khi ghi nếu xung đột ở `local/`, rollback khi parse lỗi. Có test `tests/lib/test_update_feeds.py`. **Spec §12.2 còn ghi "trong cùng file", cần nhóm duyệt sửa** |
| 3 | **"Force bump action on error": deny ở CONNECT trên cổng `ssl-bump` bỏ qua rule `ssl_bump`** | [t15-findings.md](../t15-findings.md) §1: chuỗi trong binary, debug `85,5` trong `cache.log`. Thử ở cả 3 mode, thêm `ssl_bump splice net_guest`: không tác dụng. T1.5, T4.3 `[L]` | Guest/BYOD chỉ thấy lỗi chứng chỉ, không thấy trang chặn. Đã chọn phương án A (open-questions #2), giữ bảo vệ SNI-threat cho guest. Phương án B (listener riêng) bị loại vì vi phạm ma trận §5.3 |
| 4 | **Một phần bump là do deny ép, không phải do chính sách giải mã** | `results/20261216-235441/log_summary.md`: Bump 379, trong đó 65 "forced by policy denial" | Khi thống kê tỉ lệ giải mã, phải tách riêng loại này. `log_summary.py` đã tách |
| 5 | **Blocklist có ứng viên FP trong top 10k Tranco** | `results/eval_fp.md`: `ut1_games` khớp 282 domain (2.82%), gồm `gravatar.com`, `unity3d.com`, `applovin.com`. `ut1_phishing` khớp 15 domain (0.15%), gồm `bet365.com`, `football.com`, `telegra.ph`. URLhaus (`feeds/malware.txt`) khớp 5 domain (0.05%): `discord.com`, `gitlab.com`, `mega.nz`, `codeberg.org`, `gofile.io`. OpenPhish khớp 0 | `ut1_phishing` và URLhaus là list threat nên chặn mọi đối tượng, kể cả admin. `ut1_games` là list category: guest luôn bị chặn, staff bị chặn trong giờ làm, admin được miễn. Cần quyết định có thêm vào `never_block.txt` hay không. Đây là quyết định policy, cần nhóm duyệt, không tự sửa |
| 6 | Phát hiện khác (chọn đưa vào báo cáo nếu đủ chỗ) | verify-log 11/11: clamd qua TCP lỗi `File path check failure`, phải đổi sang unix socket; verify-log 04/12: reconfigure với ~670k entry đóng cổng 3128 khoảng 5 s, gây `CONN_FAIL` giả; verify-log 04/12: URLhaus bắt buộc Auth-Key từ 21/10/2026 (`HTTP/2 410`); verify-log 11/11: ACL `dst` làm request dryrun vẫn tra DNS; open-questions #1: fail-open làm bẩn cache; verify-log 07/11: key log của Squid không giải mã được TLS 1.3 upstream | Mỗi mục đã có quyết định ghi trong verify-log |

## Chương 6. Giới hạn và thảo luận (TV2)

| Mục | Nội dung | Nguồn | Trạng thái |
|---|---|---|---|
| 6.1 Splice và bump | Những gì proxy thấy và không thấy; T5.9, T6.7, T7.3, T7.8 `[L]`; hiệu năng B7/B6 | `tls-limitations.md`; scenarios.md S7, §4 | Cần viết lại |
| 6.2 Guest/BYOD không nhận được trang chặn HTTPS | T1.5, T4.3 `[L]`; phương án A và B | `t15-findings.md`; open-questions #2 | Có sẵn |
| 6.3 Giới hạn của quét nội dung | Zip mã hóa (T5.4), vượt `MaxObjectSize 10M` (T5.5), splice (T5.9, T5.11), fail-open và rủi ro làm bẩn cache (T5.13, open-questions #1, vẫn Mở) | scenarios.md S5 | Cần viết lại |
| 6.4 Giới hạn của lọc theo danh sách | Phishing zero-day (T4.8); FP (eval_fp, gồm 5 host URLhaus trong top 10k); phụ thuộc nguồn feed (URLhaus cần Auth-Key và tài khoản abuse.ch đã xác nhận email; thiếu thì T4.6 SKIP như lần chốt `20261216-231531`) | scenarios.md S4, §6 | Cần viết lại |
| 6.5 Lọc loại file | Dựa vào đuôi và MIME, không xét magic bytes (T6.4) | scenarios.md S6 | Cần viết lại |
| 6.6 Các đường bypass | QUIC/HTTP3, DoH ngoài danh sách, ECH, VPN/Tor, tunnel không phải TLS (T9.9 chưa có) | `tls-limitations.md`; scenarios.md S9 | Cần viết lại |
| 6.7 Pinning và thiết bị chưa cài CA | T8.5 `[L]`, T8.6, T8.9 | `tls-limitations.md` | Có sẵn |
| 6.8 Quyền riêng tư và pháp lý khi giải mã TLS | Danh sách `nobump`, selective bump, key log và pcap chứa nội dung nhạy cảm; Basic auth gửi dạng rõ tới proxy (thấy trong pcap) | `tls-limitations.md` (mục cuối); scenarios.md S11; Durumeric et al., NDSS 2017 (plan §9.3) | Cần viết mới: phần đối chiếu quy định Việt Nam **chưa có nguồn** |
| 6.9 Giới hạn của phép đo | Một máy, mạng Docker nội bộ, 50 mẫu, một lần chạy, điểm đo B1/B5 khác B2–B8 | scenarios.md §4 | Có sẵn; TODO amd64 |

## Chương 7. Kết luận và hướng phát triển (TV1)

### 7.1 Kết luận

Đối chiếu Definition of Done toàn dự án (spec §17):

| DoD (spec §17) | arm64 (16/12) | amd64 |
|---|---|---|
| 1. Từ clone sạch, `make init && make up` healthy trong ≤ 10 phút | Chưa có bằng chứng clone sạch trong `results/` | TODO amd64 |
| 2. P0 đạt hết; P1 đạt hoặc SKIP có lý do | `results/20261216-235441`: 0 FAIL, 0 SKIP (76 PASS, 13 PASS (limitation)) | TODO amd64 |
| 3. `squid -k parse` không có `ERROR` | T0.1 PASS. Kiểm lại 16/12 ~23:50, sau khi nạp URLhaus: 0 `ERROR`/`FATAL`, 0 WARNING (hết `empty ACL threat_ips`) | TODO amd64 |
| 4. `results.md` có ≥ 80 case, phủ ≥ 10 scenario | 89 case, 12 scenario | TODO amd64 |
| 5. `make bench`, `make summary`, `make eval-fp` sinh file | Có `bench.md`, `log_summary.md`, `eval_fp.md` | TODO amd64 |
| 6. `docs/` đủ file theo §16 | `architecture.md`, `policy-matrix.md`, `demo-runbook.md`, `scenarios.md`, `report/outline.md` chưa commit và chưa review | — |
| 7. Repo không chứa private key, htpasswd, malware, EICAR nguyên vẹn | Chưa kiểm trong phiên soạn tài liệu | — |

### 7.2 Hướng phát triển

| Hướng | Mô tả | Nguồn trong repo |
|---|---|---|
| Transparent proxy (TLS-8) | `https_port 3130 intercept ssl-bump`, REDIRECT bằng iptables/nft, container DNS. So sánh với explicit proxy: lọc theo SNI, ảnh hưởng của ECH, mất bước 407. Kèm T9.9 (tunnel không phải TLS, `tcpecho`) | spec §14 mục 1, 4; plan §6.2 TLS-8 |
| LDAP (INF-5) | `basic_ldap_auth`, `ext_ldap_group_acl`, giữ nguyên tên `grp_admin`/`grp_staff` | spec §4 (P2), §14 mục 3; plan §6.1 INF-5 |
| DLP và REQMOD | Quét dữ liệu tải **lên** qua ICAP REQMOD (lab hiện chỉ dùng RESPMOD) | Chưa có trong spec. Image c-icap đã quảng bá `Methods: RESPMOD, REQMOD` (evidence T0.3) |
| SIEM | Đẩy log `lab` (TSV, có `policy` và verdict ICAP) vào SIEM; Loki + Grafana thay GoAccess | spec §14 mục 7 |
| Nhận diện file theo magic bytes | Khắc phục T6.4 `[L]` | scenarios.md S6 |
| File mã hóa | `AlertEncrypted yes` (THR-9), đo lại T5.4 | spec §14 mục 5; plan §6.3 THR-9 |
| QUIC, DoH, ECH | Chặn UDP/443 ở egress firewall thật; danh sách DoH cập nhật; đánh giá lọc theo SNI khi có ECH | `tls-limitations.md` |
| ufdbGuard | So sánh với `dstdomain` khi list lớn (thời gian nạp, RAM, thời gian đóng cổng khi reconfigure) | spec §14 mục 6; verify-log 04/12 (reconfigure khoảng 5 s) |
| Demo trình duyệt (INF-7) | Firefox trên host với site thật, profile riêng, tắt DoH; so sánh cert bump (Instagram) và splice (`vietcombank.com.vn` trong `nobump.txt`) | plan §6.1 INF-7; `demo-runbook.md` §5 (chưa làm) |
| Guest browser BYOD (INF-8) | Service `guest-browser` (Firefox GUI) trên `lan_guest`, chỉ tin Public CA, proxy bị khóa | plan §6.1 INF-8 |
| Fail-open an toàn | Không cache object khi ICAP bị bypass | open-questions #1 |

## Phụ lục đề xuất

| Phụ lục | Nguồn | Trạng thái |
|---|---|---|
| A. Bảng kết quả đầy đủ (89 case) | `results/20261216-235441/results.md` | Có sẵn; TODO amd64 |
| B. Số liệu benchmark thô | `results/bench/20261216-232159-1ca32a/` | Có sẵn |
| C. Nhật ký kiểm chứng | `docs/verify-log.md`, `docs/open-questions.md` | Có sẵn |
| D. Hướng dẫn chạy lại | `README.md`, `docs/demo-runbook.md` | Có sẵn |
| E. Tài liệu tham khảo | plan §9.3, các link trong `tls-limitations.md`, `wireshark.md` | Cần viết lại (chuẩn hóa trích dẫn) |

Gói bằng chứng nộp kèm phải lấy từ `results/` và `captures/` (đều bị gitignore). **Không** đưa `*.keys`, `.env` hay ảnh chưa che `Proxy-Authorization` vào gói (CLAUDE.md §7, plan §5.9).

---

## Đối chiếu với bản nháp `bao-cao-tien-do-cuoi-ki.md` (số liệu ngày 11/11)

Bản nháp tiến độ chốt ngày 11/11/2026 (commit `e42055b` trên `main`). Các mục sau đã lỗi thời. Cột "Thay bằng" lấy từ kết quả ngày 16/12.

| Mục trong bản nháp | Nội dung cũ | Thay bằng | Nguồn mới |
|---|---|---|---|
| §1 (bảng thông tin) | Ngày chốt 11/11/2026; `main` @ `e42055b`; "chưa chạy lại lab" | 16/12/2026; `feat/thr-7` @ `d19cdfb` (code giống `5d803ae`); đã chạy lại đầy đủ trên arm64 | `results/20261216-235441/results.md` |
| §5.1 dòng 243 (`14-dryrun.conf`) | "công cụ cập nhật feed và S3 vẫn chưa có" | Có `update_feeds.py`; S3 4/4 PASS; T4.5 20/20 | scenarios.md S3, S4 |
| §5.1 dòng 250, §6.1 dòng 293 | Log lab "TSV 16 trường" | 17 trường; trường 17 là `X-Infection-Found` của ICAP | `conf.d/60-logging.conf`; open-questions #3 |
| §6.1, hàng "ACL và chặn web" | "S1: 7 PASS, 1 FAIL" | S1: 7 PASS, 1 PASS (limitation) (T1.5 theo phương án A) | scenarios.md S1 |
| §6.1, hàng "Logging và runner" | "74 case thuộc 9 module; audit tổng thể S11 chưa có" | 89 case, 12 scenario; S11 3/3 PASS | scenarios.md §1, S11 |
| §6.1, hàng "Dryrun cho feed" | "chưa thay thế nghiệm thu threat feed đầy đủ" | S3 4/4; T4.5 20/20; T4.6 20/20 (URLhaus) | scenarios.md S3, S4, §6 |
| §6.1, hàng "Capture và benchmark" | "kết quả đầy đủ sau tích hợp chưa được cung cấp" | B1–B8 × {html, 1m}, 50 request, tất cả PASS; 5 capture (có `icap-eicar`) | scenarios.md §4, §7 |
| §6.2 (bảng tổng) | Run `20261111-204240`: 74 case, 63 PASS, 10 PASS (limitation), 1 FAIL | Run `20261216-235441`: 89 case, 76 PASS, 13 PASS (limitation), 0 FAIL, 0 SKIP | scenarios.md §1 |
| §6.2 (P0) | Run `20261111-204332`: 54 case, 45 PASS, 8 PASS (limitation), 1 FAIL | Run `20261216-222636`: 63 case, 52 PASS, 11 PASS (limitation), 0 FAIL, 0 SKIP | `results/20261216-222636/results.md` |
| §6.2 | "S3, S4, S11 chưa có module" | S3 4/4; S4 6 PASS + 2 `[L]`; S11 3/3 | scenarios.md §1 |
| §6.3 (Cache) | T10.1: `TCP_MISS` khoảng 53,393 ms, `TCP_HIT` khoảng 27,583 ms | T10.1: `TCP_MISS` 0.055904 s, `TCP_HIT` 0.02942 s; có thêm B2/B3 50 mẫu | scenarios.md S10, §4 |
| §6.3 (Băng thông) | T10.3: guest 284.423 byte/giây | T10.3: 279151 B/s (ngưỡng 1.2 × 262144) | scenarios.md S10 |
| §6.4 | Thiếu capture ICAP, bench sau tích hợp | Có `icap-eicar` (frame 21 `X-Infection-Found`) và bench 16/12. **Ảnh Wireshark vẫn thiếu** | scenarios.md §7 |
| §7.1 (DOC-1, POL-5/6) | "file riêng theo spec và runbook demo còn thiếu"; "S1 còn 1 FAIL" | Đã có `architecture.md`, `policy-matrix.md`, `demo-runbook.md` (chưa commit, chưa review); S1 không còn FAIL | `docs/` |
| §7.2 (TLS-6, TLS-7) | "còn bằng chứng ICAP và ảnh Wireshark"; "cần bộ số đo đầy đủ sau tích hợp" | Capture và bench đã có trên arm64; còn ảnh Wireshark và amd64 | scenarios.md §4, §7 |
| §7.3 (THR-5…THR-8, DOC-3) | "Mới có ACL nguồn feed…", "Chưa có module", "thiếu script tổng hợp", "Thiếu `eval_fp.py`" | THR-5/6/7/8 đã có trên `feat/thr-7` (progress.md); DOC-3 là bản nháp này | `docs/progress.md`; scenarios.md |
| §8, hàng T1.5 | "hiện giữ FAIL" | Phương án A: `TLS_ERROR` `[L]` kèm kiểm log `TCP_DENIED/200 policy=social` | `t15-findings.md`; open-questions #2 |
| §8, hàng "Domain chưa có trong danh sách" | "chưa có bộ test S4 hoàn chỉnh" | S4 có đủ; T4.8 `[L]` chứng minh giới hạn zero-day | scenarios.md S4 |
| §9 (đối chiếu spec §17) | "74 case/9 module so với yêu cầu 80 case/10 scenario" | 89 case, 12 scenario trên arm64; còn chờ amd64 | Chương 7.1 ở trên |
| §10 (demo) | Bước 6 "Công khai T1.5 còn FAIL"; "`make feeds`, `make summary`, `make eval-fp` hiện còn placeholder" | Dùng `demo-runbook.md`; ba lệnh trên đã sinh file thật | `docs/demo-runbook.md`; scenarios.md §5, §6 |
| §11 | "63 PASS, 10 PASS chứng minh giới hạn và 1 FAIL trên 74 case" | 76 PASS, 13 PASS (limitation), 0 FAIL, 0 SKIP trên 89 case (arm64) | scenarios.md §1 |

Các mục **vẫn dùng được** sau khi đối chiếu: §2 (mục tiêu), §3–§5 (topology, luồng, vai trò file cấu hình), nhưng nên thay bằng `architecture.md`/`policy-matrix.md` để tránh hai nguồn. §8 (giới hạn: fail-open, splice, zip mã hóa, magic bytes, pinning, DoH/QUIC) vẫn đúng về nội dung.
