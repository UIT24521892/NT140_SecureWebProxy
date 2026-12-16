# T1.5 / T4.3: guest HTTPS bị chặn ra `TLS_ERROR` (open-questions #2)

Ngày 2026-12-04, Claude trên arm64 (Docker 29.6.1, Squid 6.14 `squid-openssl`), nền `origin/main` @ `01eb611`. Các bảng dưới đây ghi kết quả trước khi phương án A được triển khai. Checkout chính đã cập nhật spec và kỳ vọng kiểm thử theo A.

## 1. Squid bump CONNECT bị deny trên cổng `ssl-bump` khi gửi trang lỗi

- `squid.conf.documented` (TAG `ssl_bump`, `http_port ssl-bump`, `deny_info`) **không** mô tả trường hợp này. Bằng chứng lấy từ binary và debug log.
- Binary `/usr/sbin/squid` có chuỗi `Force bump action on error`.
- Đặt tạm `debug_options ALL,1 85,5`, chạy guest tới `https://social.lab.test/`, `cache.log` ghi:
  ```
  85,5| client_side_request.cc(1416) sslBumpAccessCheck: SslBump applies. Force bump action on error UNKNOWN
  85,5| client_side_request.cc(1556) sslBumpStart: Confirming client-first-bumped CONNECT tunnel on FD ... local=10.20.0.10:3128 remote=10.20.0.101:...
  ```
- Như vậy, trong luồng trang lỗi đã khảo sát, khi `http_access` deny CONNECT trên cổng `ssl-bump` (trừ phản hồi xác thực 407), Squid **bỏ qua các rule `ssl_bump`**. Nó trả `200 Connection established`, bump kiểu client-first bằng cert ký bởi SWG Proxy CA, rồi mới gửi trang 403 bên trong TLS.
- Guest không tin Proxy CA nên curl dừng ở bước verify: `SSL certificate problem: self-signed certificate in certificate chain`, exit 60. Probe phân loại `TLS_ERROR` (spec §9.1, bước 3).
- Kiểm chứng ngược: cho guest tạm tin Proxy CA (`--cacert` bản sao của CA, xóa ngay sau đó) thì nhận được `issuer: CN=NT140 SWG Proxy CA`, `HTTP/1.1 403 Forbidden`, `X-Squid-Error: ERR_LAB_SOCIAL 0`, `<!-- LAB-BLOCK reason=social -->`. Policy chạy đúng, chỉ có kênh đưa trang chặn là lỗi.

## 2. Các phương án đã thử

Probe chạy bằng tay qua `tests/probe/probe.sh` và `tests/probe/sni_probe.py`. Log lấy từ `logs/squid/access_lab.log`.

| # | Thay đổi | Guest `https://social` | Guest `https://uitbank-secure-login/login` (≈T4.3) | Ghi chú |
|---|---|---|---|---|
| 0 | Không đổi (selective) | `TLS_ERROR`, connect=200, exit 60. Log `TCP_DENIED/200 bump policy=social` | `TLS_ERROR`, exit 60. Log `TCP_DENIED/200 bump policy=phishing` | Hiện trạng |
| 0' | Không đổi, `TLS_MODE=splice` và `bump` | `TLS_ERROR`, log `bump` ở cả 2 mode | — | Mode **không** ảnh hưởng |
| C | Thêm `ssl_bump splice net_guest` **trước** `peek step1` | `TLS_ERROR`, log `TCP_DENIED/200 bump policy=social` | — | Rule `ssl_bump` không có tác dụng (khớp với mục 1). Guest allowed vẫn `splice` |
| B | Listener riêng cho guest **không** có `ssl-bump` (diff ở mục 3) | **`BLOCK:social`**, connect=403, exit 56, reason lấy từ `X-Squid-Error`. Log `TCP_DENIED/403 policy=social bump=-` | **`BLOCK:phishing`**, connect=403. Log `TCP_DENIED/403 policy=phishing` | Có tác dụng phụ, xem bên dưới |

Phương án đã cân nhắc nhưng **không** thử:
- Ký cert giả cho guest bằng Lab Public Root CA. Cách này vi phạm tách CA ở spec §3: proxy sẽ giữ key của root mà mọi máy đều tin.
- `deny_info TCP_RESET`: không ra 403. Ngoài ra `deny_info` gắn theo `mark_<reason>`, nên trang chặn HTTP (T1.2…) cũng mất theo.

### Tác dụng phụ của B: so sánh trên cùng bộ probe (selective)

| Kiểm tra | Hiện trạng (0) | B |
|---|---|---|
| Guest SNI giả: `CONNECT allowed.lab.test`, SNI `uitbank-secure-login.lab.test` | `TLS_ERROR`, log `terminate policy=sni-threat` | **`ALLOW`**, log `TCP_TUNNEL`, không peek |
| Guest gửi dữ liệu không phải TLS qua CONNECT 443 (`on_unsupported_protocol`) | log `NONE_NONE_ABORTED ... peek` | **`TCP_TUNNEL`**, không kiểm giao thức |
| `%ssl::bump_mode` của guest được ALLOW (T8.4) | `splice` | `-` |
| Staff (alice): allowed, `/upload`, phishing, SNI giả | bump / BLOCK:path / BLOCK:phishing / terminate | giống hệt |
| Host `curl -x http://127.0.0.1:3128` | 407 | 407 (cổng publish vẫn chạy) |

### Kết quả runner

| Lệnh | Hiện trạng | B |
|---|---|---|
| `make test S=S1` | T1.5 FAIL (cũng thấy trong P0 bên dưới) | **8/8 PASS** |
| `make test S=S7` | — | 6 PASS + 2 limitation |
| `make test S=S8` | — | 8 PASS + 1 limitation (T8.9 guest/bump vẫn `TLS_ERROR` đúng mong đợi) |
| `make test S=S9` | — | 8/8 PASS |
| `make test P=P0` | 54 case: 45 PASS, 8 limitation, **1 FAIL (T1.5)** | 54 case: **46 PASS, 8 limitation, 0 FAIL** |

- S4 chưa có module nên T4.3 chỉ được kiểm bằng probe tay ở bảng trên.
- Không có test nào cho SNI giả từ guest, nên các tác dụng phụ ở bảng trước **không** hiện ra trong P0.

## 3. Diff của phương án B (chỉ thử trong container, KHÔNG có trong repo)

Các file thuộc track TLS (`docker/squid/templates/`):

- `sslbump-common.conf.tmpl`: bỏ dòng `http_port 3128 ssl-bump ...`.
- `sslbump-selective.conf.tmpl` và `sslbump-splice.conf.tmpl`: thêm vào đầu file
  ```squid
  http_port 127.0.0.1:3128 ssl-bump tls-cert=... tls-key=... generate-host-certificates=on dynamic_cert_mem_cache_size=16MB
  http_port 10.10.0.10:3128 ssl-bump ...   # lan_staff
  http_port 10.30.0.10:3128 ssl-bump ...   # svc
  http_port 172.30.0.10:3128 ssl-bump ...  # wan (cổng publish)
  http_port 10.20.0.10:3128                # lan_guest: no ssl-bump -> denied CONNECT gets 403
  ```
- `sslbump-bump.conf.tmpl`: giữ `http_port 3128 ssl-bump ...` như cũ, vì mode bump phải bump cả guest (T8.9).
- `squid -k parse` không có ERROR/FATAL. `squid -k reconfigure` mở lại listener khi đổi mode (cache.log: `Accepting HTTP Socket connections at ... local=10.20.0.10:3128`), không cần restart.

## 4. Đánh đổi so với spec

| | A: giữ config, đổi expect T1.5/T4.3 | B: listener guest không `ssl-bump` |
|---|---|---|
| Ma trận §5.3, dòng `threat_sni` (Guest = TERMINATE) | Giữ | **Vi phạm** (guest đi tunnel thẳng) |
| §6.1 (`on_unsupported_protocol`), §6.2 (`peek step1` áp cho mọi client), §6.3 (`bump_mode` guest = `splice`) | Giữ | **Phải sửa** cả ba mục |
| §13 T1.5/T4.3 `BLOCK` | Phải sửa (thành `TLS_ERROR` + logcheck `policy`, có thể đánh dấu `[L]`) | Giữ, nhưng chỉ ở mode selective/splice. Ở mode bump, guest vẫn `TLS_ERROR` |
| Trải nghiệm guest | Thấy lỗi cert, không thấy trang chặn | curl/probe đọc được 403 và `X-Squid-Error`. Trình duyệt thường không hiển thị body của 403 trả cho CONNECT, chỉ báo lỗi tunnel/proxy (hiểu biết chung, **chưa kiểm** trong lab) |
| Phạm vi sửa | `tests/scenarios/s01_network.py`, sau này S4, cùng spec §13 (POL/THR) | Template TLS (track TV2), hard-code 4 IP của squid vào template, spec §6 |
| Bằng chứng chặn | Log `TCP_DENIED/200 policy=social` | Log `TCP_DENIED/403 policy=social` |

## 5. Phương án A đã chọn

Giữ config hiện tại. T1.5 và T4.3 yêu cầu `TLS_ERROR` (`[L]`) và kiểm ngay trong cùng probe rằng log CONNECT của test ID có `TCP_DENIED/200` với `policy=social` hoặc `policy=phishing`.

1. Trong luồng trang lỗi trên Squid 6.14 đã đo, `Force bump action on error` chạy trước mọi rule `ssl_bump`. Không có directive nào (theo `squid.conf.documented`) để tắt việc này trên một cổng `ssl-bump`.
2. B đổi lấy một case PASS nhưng **mất bảo vệ SNI-threat và kiểm tra giao thức cho guest**, trái ma trận §5.3. Đó lại chính là nhóm máy BYOD ít được kiểm soát nhất. Test hiện tại không bắt được hồi quy này.
3. A đúng với thực tế triển khai SWG và khớp câu “Hạn chế cần đưa vào báo cáo” đã có ở spec §5.6. Việc chặn vẫn có hiệu lực và có log làm bằng chứng.

Nếu nhóm vẫn chọn B, cần tối thiểu:
- sửa spec §5.3, §6.1, §6.2, §6.3;
- TV2 đồng ý đổi template;
- thêm test SNI giả cho guest, để ghi rõ đó là `[L]`.
