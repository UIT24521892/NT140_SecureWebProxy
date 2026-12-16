# Demo runbook (DOC-1)

> **Chưa chạy thử trọn vẹn; cần một lần tập trên lab trước khi quay.**
> Các lệnh dưới đây đã được đối chiếu với `Makefile`, `scripts/`, `tests/probe/`, `tests/scenarios/`, `docker-compose.yml` và `README.md` (16/12/2026). Kết quả mong đợi lấy từ spec §5.3, §6.3, §13. Riêng khối helper ở §0 đã qua `bash -n` (bash 3.2) và `zsh -n`, và đã chạy thử `wait_proxy` với một lệnh `docker` giả. Trên lab thật (arm64, 16/12) mới chỉ chạy các lệnh chuẩn bị: `make test`, `make test P=P0`, `make test S=S0`, `make summary`, `make bench`, `make capture` (kết quả ở §1.3). Chuỗi lệnh `DEMO-*` của §2 **chưa** được chạy lần nào (`logs/squid/access_lab.log` không có test id `DEMO-`). Các điểm cần kiểm khi tập ở §7.

- **Mục đích:** demo trực tiếp và video khoảng 10 phút. Hạn nộp 20/12/2026, rơi vào **Chủ nhật**: `work_hours` ở mode `real` (`MTWHF 08:00-17:00`) sẽ **không** khớp, nên cảnh giờ làm phải đổi mode tường minh.
- **Vai trò (plan §5.9, §8):** TV1 thao tác toàn bộ và thuyết minh hạ tầng/policy. TV2 thuyết minh HTTPS và chống bypass. TV3 thuyết minh antivirus, threat feed, log và bảng kết quả.
- **An toàn (CLAUDE.md §7):** chỉ dùng EICAR do testweb sinh lúc start; phishing chỉ dùng "UIT Bank" hư cấu trên `*.lab.test`; không mở host lấy từ feed; không chiếu `.env`, private key hay `htpasswd`.

---

## 0. Quy ước và helper

- Mọi lệnh chạy tại **gốc repo**, trong **bash**. Trên macOS, terminal mặc định là zsh: gõ `bash` trước khi dán helper.
- **Không** chạy `make test`, `make bench` hay `make capture` song song với demo. Chúng đổi mode của lab giữa chừng. `make test` trả các state nó đã đổi về mặc định của runner (`tls=selective`, `worktime=never`, `icap_bypass=off`; `tests/lib/model.py:17-19`, `tests/lib/lab.py:119-128`), tức là sẽ xóa `worktime=always` của cảnh 4. `make bench` và `make capture` trả TLS mode về mode trước khi chạy (`scripts/bench.py:145-152`, `scripts/capture.py:94`). `make capture` còn để lại container `sniffer` đang chạy (`scripts/capture.py:56`, không có bước dừng); dừng nó ở §6.
- Test ID của demo có tiền tố `DEMO-`, để không lẫn với log của test runner.
- `probe.sh` in đúng 1 dòng JSON (spec §9.1). Các trường cần đọc là `outcome`, `reason`, `issuer`, `http_code`, `time_total`, `speed`. Hàm `pp` dưới đây chỉ in các trường đó cho dễ nhìn.

Dán khối sau **một lần** khi mở terminal demo:

```bash
staff() { docker compose exec -T client-staff /opt/lab/probe.sh "$@"; }
guest() { docker compose exec -T client-guest /opt/lab/probe.sh "$@"; }
pp() { python3 -c 'import json, sys
for line in sys.stdin:
    d = json.loads(line)
    print("  ".join("%s=%s" % (k, d.get(k)) for k in ("test_id", "outcome", "reason", "http_code", "issuer", "time_total", "speed")))'; }
lablog() { awk -F'\t' -v id="$1" '$15 == id' logs/squid/access_lab.log | tail -n "${2:-3}" | cut -f 4,5,6,8,9,11,12,17; }
wait_proxy() { local end=$((SECONDS + 30)) code=''; sleep 2; until code=$(docker compose exec -T client-staff curl -s -o /dev/null --max-time 3 -w '%{http_code}' -x http://10.10.0.10:3128 http://allowed.lab.test/ 2>/dev/null); [ "$code" = 407 ]; do if [ "$SECONDS" -ge "$end" ]; then echo "wait_proxy: qua 30 s ma squid chua tra 407 (code=$code)" >&2; return 1; fi; sleep 1; done; echo "wait_proxy: squid da mo lai cong 3128"; }
RUN=demo-$(date +%Y%m%d%H%M%S)
```

| Helper | Việc làm |
|---|---|
| `staff [-u user:pass] [-t ID] [...] URL` | chạy `/opt/lab/probe.sh` trong `client-staff` (managed, tin cả 2 CA) |
| `guest [-t ID] [...] URL` | chạy probe trong `client-guest` (BYOD, chỉ tin Lab Public Root CA) |
| `pp` | rút gọn JSON của probe |
| `lablog ID [N]` | N dòng cuối (mặc định 3) của `logs/squid/access_lab.log` có trường test id (trường 15) **đúng bằng** ID, nên `DEMO-5.1` không lẫn với `DEMO-5.10`. Các lần tập dùng lại cùng ID, nên chỉ đọc các dòng cuối. Cột in ra: user, `%Ss`, status, method, URL, bump_mode, policy, verdict ICAP (trường 4, 5, 6, 8, 9, 11, 12, 17 ở spec §10.1) |
| `wait_proxy` | chờ Squid mở lại cổng 3128 sau `reconfigure`, tối đa 30 s (xem §3) |
| `$RUN` | chuỗi duy nhất cho lần demo, dùng làm path cache và query của EICAR |

---

## 1. Chuẩn bị

### 1.1 T-1 ngày (tối hôm trước)

| # | Việc | Lệnh / cách kiểm | Đạt khi |
|---|---|---|---|
| 1 | Docker Desktop đủ RAM | Settings → Resources: Memory ≥ 6 GB, CPU ≥ 4. Kiểm: `docker info --format '{{.MemTotal}}'` | ≥ khoảng 6 000 000 000 byte |
| 2 | Đúng code sẽ demo | `git status`, `git log --oneline -3` | ghi lại commit dùng để demo |
| 3 | Lab lên đủ | `make init` (không sinh lại cert đã có), `make up`, `make ps` | `squid`, `testweb`, `clamav`, `icap` là `healthy`; 2 client `Up` (README Bước 3) |
| 4 | Nạp feed **một lần** | `make feeds`, sau đó `docker compose exec squid squid -k parse` | không có `ERROR`/`FATAL`. Từ 16/12 (~23:50, sau khi nạp URLhaus với Auth-Key) không còn WARNING `empty ACL threat_ips`; nếu `ABUSECH_AUTH_KEY` trong `.env` rỗng thì WARNING này quay lại |
| 5 | Chạy bộ test đầy đủ để lấy kết quả chốt | `make test`, sau đó `make test P=P0` | 0 FAIL. Ghi lại **tên thư mục** `results/<YYYYmmdd-HHMMSS>/` mà runner in ra ở dòng cuối |
| 6 | Chốt log summary | `make summary`, rồi `cp results/log_summary.md results/<thư mục chốt>/log_summary.md` | có bản không bị ghi đè khi chạy `make summary` lúc demo |
| 7 | Quay video dự phòng | tập toàn bộ §2 một lần, quay **từng cảnh thành file riêng** | đủ 13 file, lưu ngoài repo (không commit) |
| 8 | Ghi tên thư mục chốt | điền bảng §1.3 | |

- Từ sau bước 4, **không** chạy lại `make feeds`, và **không** chạy `scripts/gen-certs.sh --force`. Khi đổi mode TLS, `make tls-mode` chép lại `certs/lab-proxy-ca.*` vào Squid (`docker/squid/prepare-tls.sh`), còn client chỉ nạp CA lúc container start (`docker/client/entrypoint.sh`). Cert sinh lại giữa chừng sẽ làm alice ra `TLS_ERROR`.
- Nếu `make feeds` báo lỗi nguồn: `update_feeds.py` giữ bản tốt trước đó và rollback khi `squid -k parse` lỗi. S3/T4.5/T4.6 có thể SKIP (T4.6 cần `ABUSECH_AUTH_KEY` trong `.env` và tài khoản abuse.ch đã xác nhận email). Các cảnh chính ở §2 dùng seed local `*.lab.test`. Riêng cảnh gambling trong phụ lục §5 cần feed UT1.

### 1.2 T-30 phút

| # | Việc | Lệnh | Đạt khi |
|---|---|---|---|
| 1 | Tắt VPN, tắt thông báo, sạc pin | — | VPN chiếm subnet `10.x`/`172.30` sẽ làm Docker báo `Pool overlaps` (README, Lỗi thường gặp) |
| 2 | Bật lab **sớm ≥ 10 phút** | `open -a Docker`, `docker info`, `make up` | `clamav` có `start_period: 360s`, phải chờ đến khi `make up` trả về |
| 3 | Trạng thái service | `make ps` | như §1.1 bước 3 |
| 4 | Smoke test | `make test S=S0` | 6 PASS (T0.1–T0.6). S0 không đổi mode |
| 5 | Tài nguyên | `docker stats --no-stream` | không container nào gần chạm giới hạn RAM; `clamav` khoảng 1 GB (README) |
| 6 | Cổng | `lsof -nP -iTCP:3128 -sTCP:LISTEN`, `lsof -nP -iTCP:7890 -sTCP:LISTEN`, `lsof -nP -iTCP:7891 -sTCP:LISTEN` | 3128 do Docker giữ; 7890/7891 trống (goaccess chưa bật) |
| 7 | Bật dashboard | `docker compose --profile dashboard up -d goaccess`, rồi mở `http://127.0.0.1:7890` | trang GoAccess "NT140 SWG" hiện ra; lệnh `lsof` ở bước 6 cho 7890/7891 giờ thấy Docker |
| 8 | Cert khớp nhau | 3 lệnh ở khung dưới | cả 3 fingerprint giống nhau |
| 9 | Mode về điểm xuất phát | `make tls-mode MODE=selective`, `make worktime MODE=never`, `make icap-bypass MODE=off`, sau đó `wait_proxy` | in `TLS_MODE=selective`, `WORK_HOURS_MODE=never`, `ICAP_BYPASS=off ICAP_ENABLED=1` |
| 10 | EICAR chưa bị cache bẩn | `staff -u alice:alice123 -t DEMO-PRE http://downloads.lab.test/files/eicar.com \| pp` | `outcome=BLOCK reason=malware-content`. Nếu ra `ALLOW`: xem rủi ro "cache bẩn" ở §4 |
| 11 | Terminal | font ≥ 18 pt, nền sáng, chạy `bash`, dán helper §0, `clear` | |
| 12 | Mở sẵn file kết quả chốt | theo bảng §1.3, **dùng tên thư mục cụ thể** | không mở qua `results/latest`: symlink này đổi sau mỗi lần chạy test |

```bash
openssl x509 -in certs/lab-proxy-ca.crt -noout -fingerprint -sha256
docker compose exec -T squid openssl x509 -in /etc/squid/ssl/lab-proxy-ca.crt -noout -fingerprint -sha256
docker compose exec -T client-staff openssl x509 -in /usr/local/share/ca-certificates/nt140-lab-proxy-ca.crt -noout -fingerprint -sha256
```

### 1.3 File kết quả chốt (điền ở T-1)

Bảng dưới ghi các lần chạy ngày 16/12 trên arm64 (thư mục `results/`, `captures/` là cục bộ, gitignored). Mỗi lần test có thể đổi `results/latest`. Mở lần chốt `20261216-235441` bằng tên thư mục cụ thể (§1.2 bước 12). Nếu code hoặc feed đổi trước ngày demo thì chạy lại §1.1 bước 5–6 và sửa lại bảng.

| Nội dung | Đường dẫn | Ghi chú hiện tại (16/12, arm64) |
|---|---|---|
| `make test` đầy đủ | `results/20261216-235441/results.md` | 89 case: 76 PASS, 13 PASS (limitation), 0 FAIL, 0 SKIP. Chạy sau khi nạp URLhaus (`feeds/malware.txt` 1090 entry); T4.6 PASS 20/20. Lần chốt trước `results/20261216-231531/` (75 PASS, 13 PASS (limitation), 1 SKIP là T4.6) chỉ giữ làm lịch sử |
| `make test P=P0` | `results/20261216-222636/results.md` | 63 case: 52 PASS, 11 PASS (limitation), 0 FAIL, 0 SKIP. Lần chạy đầy đủ ở dòng trên cũng gồm đủ case P0 |
| S3 (feed UT1) | `results/20261216-222506/results.md` | 4/4 PASS. Cũng có trong lần chạy đầy đủ |
| S4 | `results/20261216-222555/results.md` | 5 PASS, 2 [L], 1 SKIP (T4.6), chạy trước khi nạp URLhaus. Lần chạy đầy đủ `20261216-235441` có S4 6 PASS, 2 [L], 0 SKIP |
| Log summary | `results/20261216-235441/log_summary.md` | Bản chép của `results/log_summary.md` sinh lúc 23:58 ngày 16/12: 2090 request (ALLOW 1207, DENY 842, AUTH_REQUIRED 41), virus 49. Cộng dồn access log từ 09/11, không chỉ lần chốt |
| Benchmark | `results/bench/20261216-232159-1ca32a/bench.md` | B1–B8 đều PASS, 50 request mỗi payload, `aarch64`, Squid 6.14. Chạy trước khi nạp URLhaus, không chạy lại. Chưa có số đo amd64 |
| Capture/Wireshark | `captures/http-demo.pcap`, `splice-demo.pcap`, `bump-demo.pcap`, `icap-demo.pcap`, `icap-eicar.pcap` | Mỗi capture kèm `<name>.txt` (tcpdump), `<name>.tshark.txt`, `<name>.md`; `*.keys` nếu có TLS. Chụp trước khi nạp URLhaus, không chụp lại. Ảnh chụp Wireshark **chưa có**, do người chụp từ pcap (plan §5.9) |

---

## 2. Kịch bản khoảng 10 phút

TV1 gõ lệnh trong mọi cảnh. Cột "Thuyết minh" là người nói. Khi dựng video, cắt các đoạn chờ (`wait_proxy`, tải file của guest).

| # | Thời điểm | Cảnh | Test case | Thuyết minh |
|---|---|---|---|---|
| 1 | 0:00–0:40 | Kiến trúc, cô lập egress | T0.6, T9.1 | TV1 |
| 2 | 0:40–1:30 | Guest và staff | T1.1, T1.2, T1.6, T1.5 [L] | TV1 |
| 3 | 1:30–2:10 | 407, alice và admin | T1.8, T2.1, T2.2, T2.3, T2.9, T2.10 | TV1 |
| 4 | 2:10–2:55 | Giờ làm việc | T2.8, T2.4, T2.6, T2.7, T2.5 | TV1 |
| 5 | 2:55–4:25 | HTTPS: selective, splice, bump | T8.1–T8.6, T7.3, T7.4, T7.7, T8.9 | TV2 |
| 6 | 4:25–5:10 | Phishing UIT Bank, SNI threat | T4.1, T4.2, T4.4, T4.8 [L], T7.6 | TV3 |
| 7 | 5:10–6:00 | EICAR bị ClamAV chặn | T5.1, T5.3, T5.6, T5.4 [L], T5.10, T5.11 [L] | TV3 |
| 8 | 6:00–6:35 | Chặn file type và path | T6.1, T6.3, T6.5, T6.4 [L], T7.2 | TV1 |
| 9 | 6:35–7:20 | Cache, băng thông guest | T10.1, T10.3, T10.4 | TV1 |
| 10 | 7:20–7:55 | Thử bypass | T9.3, T9.4, T9.5, T9.6, T9.8 | TV2 |
| 11 | 7:55–8:40 | Log, dashboard, `make summary` | T2.3, T11.2 | TV3 |
| 12 | 8:40–9:35 | Fail-closed / fail-open (**cảnh thao tác cuối**) | T5.12, T5.13 [L] | TV3 |
| 13 | 9:35–10:10 | Bảng kết quả `make test` | toàn bộ | TV3, TV1 kết |

- **Thứ tự cố ý:** cảnh EICAR (7) đứng **trước** fail-open (12). Fail-open để EICAR lọt qua và có thể bị cache (open-questions #1). Cảnh dừng/khởi động `icap` đặt cuối để mọi cảnh trước chạy với ICAP bình thường.
- Cảnh bypass (10) đặt trước cảnh log (11), để dashboard và summary có đủ các loại deny.
- Trạng thái lab ở đầu cảnh 1 (sau §1.2): `TLS_MODE=selective`, `worktime=never`, `ICAP_BYPASS=off`, icap đang chạy.

### Cảnh 1. Kiến trúc và cô lập egress (TV1, 40 s)

- **Mục tiêu:** client chỉ ra ngoài được qua Squid. Network `internal: true` không có default route (spec §2.2).
- **Lệnh:**
  ```bash
  make ps
  docker compose exec -T client-staff ip route
  staff -u alice:alice123 --direct -t DEMO-0.6 http://allowed.lab.test/ | pp
  ```
- **Mong đợi:** `ip route` chỉ có `10.10.0.0/24 ...`, **không** có dòng `default` (T0.6). Probe `--direct` ra `outcome=CONN_FAIL` (T9.1).
- **Thuyết minh:** "Máy trạm nằm trong mạng nội bộ không có default route. Muốn ra Internet chỉ còn một đường là đi qua proxy. Đây là egress enforcement, tương đương firewall chặn 80/443 đi thẳng."
- Chiếu sơ đồ kiến trúc trên slide trong lúc nói (testweb giả lập Internet trên `*.lab.test`).

### Cảnh 2. Guest và staff (TV1, 50 s)

- **Mục tiêu:** guest (BYOD, không auth) bị chặn mạng xã hội, game, cờ bạc theo category. Staff thì phải đăng nhập (cảnh 3).
- **Lệnh:**
  ```bash
  guest -t DEMO-1.1 http://allowed.lab.test/ | pp
  guest -t DEMO-1.2 http://social.lab.test/ | pp
  guest -t DEMO-1.6 http://gamble.lab.test/ | pp
  docker compose exec -T client-guest curl -s -x http://10.20.0.10:3128 http://social.lab.test/ | grep -E '<h1>|LAB-BLOCK'
  guest -t DEMO-1.5 https://social.lab.test/ | pp
  lablog DEMO-1.5
  ```
- **Mong đợi:**
  - `allowed` → `ALLOW` (T1.1); `social` → `BLOCK reason=social` (T1.2); `gamble` → `BLOCK reason=gambling` (T1.6).
  - Trang chặn có `<h1>Truy cập bị chặn / Access blocked</h1>` và `<!-- LAB-BLOCK reason=social -->`.
  - HTTPS social của guest → `TLS_ERROR` (T1.5, **[L]**). `lablog` có dòng `CONNECT` với `TCP_DENIED`, status `200`, policy `social`.
- **Thuyết minh:** "Với HTTPS, Squid vẫn chặn ở bước CONNECT và có log `policy=social`. Nhưng để gửi trang chặn, Squid phải bump bằng Proxy CA, và máy BYOD không tin CA này nên chỉ thấy lỗi chứng chỉ. Đây là giới hạn đã ghi trong báo cáo" (spec §5.6, docs/t15-findings.md).

### Cảnh 3. Xác thực 407, alice và admin (TV1, 40 s)

- **Lệnh:**
  ```bash
  staff -t DEMO-1.8 http://allowed.lab.test/ | pp
  staff -u alice:wrong -t DEMO-2.1 http://allowed.lab.test/ | pp
  staff -u alice:alice123 -t DEMO-2.2 http://allowed.lab.test/ | pp
  lablog DEMO-2.2 1
  staff -u alice:alice123 -t DEMO-2.9 http://gamble.lab.test/ | pp
  staff -u admin1:admin123 -t DEMO-2.10 http://gamble.lab.test/ | pp
  ```
- **Mong đợi:** không credential và sai mật khẩu → `AUTH_REQUIRED` (T1.8, T2.1). alice → `ALLOW`, cột user trong log là `alice` (T2.2, T2.3). alice tới gamble → `BLOCK reason=gambling` (T2.9). admin1 → `ALLOW` (T2.10). Trang `gamble.lab.test` chỉ là trang "OK" của testweb.
- **Thuyết minh:** "Mạng staff bắt buộc đăng nhập (`basic_ncsa_auth`), nên mỗi dòng log gắn với một người. Policy tính theo nhóm: staff bị chặn cờ bạc, admin thì không" (spec §4, §5.3).

### Cảnh 4. Giờ làm việc (TV1, 45 s)

- **Mục tiêu:** cùng một user, mạng xã hội bị chặn trong giờ làm và được phép ngoài giờ. Demo rơi vào Chủ nhật nên **phải** ép mode bằng `make worktime`.
- **Lệnh:**
  ```bash
  staff -u alice:alice123 -t DEMO-2.8 http://social.lab.test/ | pp     # worktime=never từ §1.2
  make worktime MODE=always
  wait_proxy
  staff -u alice:alice123 -t DEMO-2.4 http://social.lab.test/ | pp
  staff -u bob:bob123 -t DEMO-2.6 http://games.lab.test/ | pp
  staff -u admin1:admin123 -t DEMO-2.7 http://social.lab.test/ | pp
  staff -u alice:alice123 -t DEMO-2.5 https://social.lab.test/ | pp
  ```
- **Mong đợi:** trước khi đổi: `ALLOW` (T2.8). `make worktime` in `WORK_HOURS_MODE=always`. Sau đó: alice social → `BLOCK reason=worktime` (T2.4); bob games → `BLOCK reason=worktime` (T2.6); admin1 → `ALLOW` (T2.7); alice HTTPS social → `BLOCK reason=worktime` (T2.5). Máy managed tin Proxy CA nên thấy trang chặn, khác guest ở cảnh 2.
- **Thuyết minh:** "`work_hours` là ACL thời gian `MTWHF 08:00-17:00`. Để demo vào cuối tuần, script ghi đè ACL thành `always` rồi reconfigure Squid" (spec §5.5).
- Giữ `worktime=always` đến hết demo. §6 trả lại mode cũ.

### Cảnh 5. HTTPS: selective, splice, bump (TV2, 90 s)

- **Mục tiêu:** cho thấy ai bị giải mã, ai không, và hệ quả (spec §6.3).
- **Lệnh, phần 1, mode `selective` (mặc định):**
  ```bash
  staff -u alice:alice123 -t DEMO-8.1 https://allowed.lab.test/ | pp
  staff -u alice:alice123 -t DEMO-8.2 https://allowed.lab.test/upload | pp
  staff -u alice:alice123 -t DEMO-8.3 https://uitbank.lab.test/ | pp
  guest -t DEMO-8.4 https://allowed.lab.test/ | pp
  staff -u alice:alice123 --pinned -t DEMO-8.5 https://pinned.lab.test/ | pp
  staff -u alice:alice123 --cacert /opt/certs/lab-public-ca.crt -t DEMO-8.6 https://allowed.lab.test/ | pp
  lablog DEMO-8.1 2
  ```
- **Mong đợi, phần 1:**
  - alice → `ALLOW`, issuer `CN=NT140 SWG Proxy CA` (T8.1). `/upload` → `BLOCK reason=path` (T8.2), vì bump thấy được path.
  - `uitbank.lab.test` (thuộc `nobump.txt`) → `ALLOW`, issuer `CN=NT140 Lab Public Root CA` (T8.3).
  - guest → `ALLOW`, issuer Lab Public Root CA (T8.4).
  - `--pinned` → `TLS_ERROR` (T8.5, **[L]**: bump làm hỏng pinning).
  - Thiết bị chưa cài Proxy CA → `TLS_ERROR` (T8.6).
  - `lablog`: có dòng method `GET`, URL đầy đủ `https://allowed.lab.test/`, bump_mode `bump` (T8.8). Request bump có 2 dòng: `CONNECT` (`NONE_NONE`/200) ghi trước, `GET` ghi sau (theo log T8.1 của lần chạy `20261216-231531`).
- **Lệnh, phần 2, mode `splice`:**
  ```bash
  make tls-mode MODE=splice 2>&1 | tail -n 1
  wait_proxy
  staff -u alice:alice123 -t DEMO-7.4 https://allowed.lab.test/ | pp
  staff -u alice:alice123 -t DEMO-7.3 https://allowed.lab.test/upload | pp
  staff -u alice:alice123 --pinned -t DEMO-7.7 https://pinned.lab.test/ | pp
  lablog DEMO-7.4
  ```
- **Mong đợi, phần 2:** dòng cuối của `make tls-mode` là `TLS_MODE=splice`. Nếu không phải, chạy lại lệnh không có `| tail` để xem lỗi. alice → `ALLOW`, issuer Lab Public Root CA (T7.4). `/upload` → `ALLOW` (T7.3, **[L]**: splice không thấy path). Pinned → `ALLOW` (T7.7). Log có `CONNECT allowed.lab.test:443`, bump_mode `splice` (T7.5). Dòng mà `lablog` in ra có `%Ss` là `NONE_NONE` (bước peek); dòng `TCP_TUNNEL` của cùng kết nối không mang test id nên `lablog` không thấy (`docs/verify-log.md` dòng 23).
- **Lệnh, phần 3, mode `bump` (tùy chọn, bỏ nếu trễ giờ):**
  ```bash
  make tls-mode MODE=bump 2>&1 | tail -n 1
  wait_proxy
  guest -t DEMO-8.9 https://allowed.lab.test/ | pp
  ```
  Mong đợi: `TLS_ERROR` (T8.9). Bump toàn bộ làm hỏng máy BYOD.
- **Trả về selective (bắt buộc):**
  ```bash
  make tls-mode MODE=selective 2>&1 | tail -n 1
  wait_proxy
  ```
- **Thuyết minh:** "Selective bump máy managed để quét được nội dung, nhưng splice ngân hàng và máy BYOD vì quyền riêng tư và vì BYOD không tin CA của proxy. Đổi lại, splice thì proxy chỉ thấy hostname, không thấy path, không quét và không cache được HTTPS."

### Cảnh 6. Phishing UIT Bank và SNI threat (TV3, 45 s)

- **Lệnh:**
  ```bash
  staff -u alice:alice123 -t DEMO-4.1 http://uitbank-secure-login.lab.test/login | pp
  staff -u admin1:admin123 -t DEMO-4.2 http://uitbank-secure-login.lab.test/login | pp
  staff -u alice:alice123 -t DEMO-4.4 http://uitbank.lab.test/ | pp
  staff -u alice:alice123 -t DEMO-4.8 http://uitbank-verify-account.lab.test/login | pp
  docker compose exec -T -e LAB_PROXY_CREDENTIAL=alice:alice123 client-staff python3 /opt/lab/sni_probe.py allowed.lab.test uitbank-secure-login.lab.test DEMO-7.6
  lablog DEMO-7.6
  ```
- **Mong đợi:** phishing → `BLOCK reason=phishing` cho cả alice và admin1 (T4.1, T4.2). Site thật `uitbank.lab.test` → `ALLOW` (T4.4). Phishing "zero-day" chưa có trong list → `ALLOW` (T4.8, **[L]**). SNI giả → JSON `"outcome": "TLS_ERROR"`, log policy `sni-threat` (T7.6).
- **Lưu ý:** T7.6 trong runner chạy ở `tls=splice`. Ở cảnh này lab đang `selective`. Theo docs/t15-findings.md §2, alice với SNI giả ở selective cũng ra `terminate`, nhưng kết quả đó đo bằng tay, chưa có test tự động. Phải kiểm khi tập.
- **Thuyết minh:** "Threat áp cho mọi người, kể cả admin. Ở HTTPS, Squid peek ClientHello và cắt kết nối nếu SNI nằm trong danh sách phishing, kể cả khi CONNECT khai tên khác. Phishing mới chưa có trong feed thì lọt: blocklist chỉ mạnh bằng độ mới của feed" (spec §5.3, §6.2, §12).

### Cảnh 7. EICAR bị ClamAV chặn (TV3, 50 s)

- **Lệnh:**
  ```bash
  staff -u alice:alice123 -t DEMO-5.1 http://downloads.lab.test/files/eicar.com | pp
  docker compose exec -T client-staff curl -s -x http://10.10.0.10:3128 -U alice:alice123 http://downloads.lab.test/files/eicar.com | grep -E 'Malware name|LAB-BLOCK'
  staff -u alice:alice123 -t DEMO-5.3 http://downloads.lab.test/files/eicar-nested.zip | pp
  staff -u alice:alice123 -t DEMO-5.6 http://downloads.lab.test/files/clean.pdf | pp
  staff -u alice:alice123 -t DEMO-5.4 http://downloads.lab.test/files/eicar-encrypted.zip | pp
  staff -u alice:alice123 -t DEMO-5.10 https://downloads.lab.test/files/eicar.com | pp
  guest -t DEMO-5.11 https://downloads.lab.test/files/eicar.com | pp
  lablog DEMO-5.1 1
  ```
- **Mong đợi:**
  - `eicar.com` và `eicar-nested.zip` → `BLOCK reason=malware-content` (T5.1, T5.3). Trang chặn ghi tên mã độc. Log ngày 16/12 ghi trường 17 là `Type=0;%20Resolution=2;%20Threat=Eicar-Test-Signature;`.
  - `clean.pdf` → `ALLOW` (T5.6).
  - Zip có mật khẩu → `ALLOW` (T5.4, **[L]**, `AlertEncrypted no`).
  - alice HTTPS (bump) → `BLOCK reason=malware-content` (T5.10). Guest HTTPS (splice) → `ALLOW` (T5.11, **[L]**).
- **Thuyết minh:** "Squid gửi response qua ICAP RESPMOD tới c-icap, c-icap chuyển cho clamd. Chỉ HTTP và HTTPS đã bump mới được quét. Máy BYOD được splice nên file đi qua mà không ai nhìn thấy" (spec §7).

### Cảnh 8. Chặn file type và path (TV1, 35 s)

- **Lệnh:**
  ```bash
  staff -u alice:alice123 -t DEMO-6.1 http://downloads.lab.test/files/setup.exe | pp
  staff -u alice:alice123 -t DEMO-6.3 http://downloads.lab.test/dl/a1b2c3 | pp
  staff -u admin1:admin123 -t DEMO-6.5 http://downloads.lab.test/files/setup.exe | pp
  staff -u alice:alice123 -t DEMO-6.4 http://downloads.lab.test/files/renamed-exe.txt | pp
  staff -u alice:alice123 -t DEMO-7.2 http://allowed.lab.test/upload | pp
  ```
- **Mong đợi:** `.exe` → `BLOCK reason=filetype` (T6.1). URL không đuôi nhưng MIME `application/x-msdownload` → `BLOCK reason=filetype-mime` (T6.3). admin1 → `ALLOW` (T6.5). PE đổi tên `.txt` → `ALLOW` (T6.4, **[L]**: không xét magic bytes). `/upload` → `BLOCK reason=path` (T7.2).
- **Thuyết minh:** "Có hai lớp: theo đuôi URL ở request, và theo Content-Type ở response (`http_reply_access`). Cả hai đều tin vào nhãn, nên file đổi tên vẫn lọt."

### Cảnh 9. Cache và băng thông guest (TV1, 45 s)

- **Lệnh:**
  ```bash
  staff -u alice:alice123 -t DEMO-10.1 "http://cache.lab.test/cacheable/$RUN/10m.bin" | pp
  staff -u alice:alice123 -t DEMO-10.1 "http://cache.lab.test/cacheable/$RUN/10m.bin" | pp
  lablog DEMO-10.1 2
  guest -t DEMO-10.3 "http://cache.lab.test/cacheable/$RUN/2m.bin" | pp
  staff -u alice:alice123 -t DEMO-10.4 "http://cache.lab.test/cacheable/$RUN/2m.bin" | pp
  ```
- **Mong đợi:**
  - Lần 1 `TCP_MISS`, lần 2 có `HIT` trong cột `%Ss`, `time_total` lần 2 nhỏ hơn (T10.1).
  - Guest: `speed` ≤ 1.2 × 262144 ≈ 314 573 byte/s. Tải 2 MB mất khoảng 8 s (T10.3). alice: `speed` > 4 × 262144 = 1 048 576 byte/s (T10.4).
- **Lưu ý:** path phải mới (`$RUN`), không dùng query string, vì `refresh_pattern` mặc định không cache URL có `?` (spec §5.8). Mỗi lần tập phải dán lại dòng `RUN=...` của §0.
- **Thuyết minh:** "Cache giảm thời gian tải lần sau. Delay pool giới hạn mỗi máy guest 256 KB/s để khách không chiếm hết đường truyền" (spec §5.7).

### Cảnh 10. Thử bypass (TV2, 35 s)

- **Lệnh:**
  ```bash
  staff -u alice:alice123 -t DEMO-9.3 https://allowed.lab.test:8443/ | pp
  staff -u alice:alice123 -t DEMO-9.4 http://172.30.0.50/ | pp
  staff -u admin1:admin123 -t DEMO-9.5 http://172.30.0.50/ | pp
  staff -u alice:alice123 -t DEMO-9.6 "https://dns.lab.test/dns-query?name=example.com" | pp
  docker compose exec -T client-staff python3 -c "import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'lab',('1.1.1.1',443))"
  ```
- **Mong đợi:** CONNECT tới port ngoài `SSL_ports` → `BLOCK reason=default` (T9.3). Truy cập bằng IP → `BLOCK reason=ip-literal` cho alice (T9.4), `ALLOW` cho admin1 (T9.5). DoH → `BLOCK reason=doh` (T9.6). UDP 443 (giả lập QUIC) → Python báo `OSError: [Errno 101] Network is unreachable` (T9.8).
- **Thuyết minh:** "Các đường vòng phổ biến (đổi port, gõ IP, DNS-over-HTTPS, QUIC) đều bị chặn, hoặc bởi ACL, hoặc vì mạng nội bộ không có route ra ngoài. ECH và VPN được phân tích trong `docs/tls-limitations.md`."
- Không demo T9.7 (`cloudflare-dns.com`) vì đây là host thật trên Internet.

### Cảnh 11. Log, dashboard và `make summary` (TV3, 45 s)

- **Lệnh:**
  ```bash
  tail -n 5 logs/squid/access_lab.log | cut -f 1,3,4,5,6,8,9,11,12
  make summary
  ```
  Chuyển sang trình duyệt đã mở `http://127.0.0.1:7890` (bật ở §1.2 bước 7). Mở `results/log_summary.md` vừa sinh.
- **Mong đợi:** mỗi dòng log có user, `%Ss`, bump_mode và policy (spec §10.1). Dashboard đã nhận các request của các cảnh trước qua WebSocket 7891. Số liệu chỉ tăng trên trang **đang mở** (cập nhật qua WebSocket 7891); file HTML ở 7890 không tự tăng, nên mở trang từ §1.2 bước 7 và giữ nguyên tab đó, không tải lại để "xem số mới". `make test S=S0` không tạo dòng nào trong log truy cập (lần chạy `20261216-233250` không để lại dòng nào trong `access_lab.log`), nên không dùng nó để làm số tăng. Hành vi WebSocket theo nghiệm thu dashboard ngày 16/12 trên arm64; người duyệt tài liệu không bật lại `goaccess` để kiểm. `make summary` in dòng `Requests N: ALLOW ...` và ghi `results/log_summary.md` gồm thống kê theo policy, top domain bị chặn, cache hit ratio, số splice/bump, số lần ICAP phát hiện virus (spec §10.2).
- **Thuyết minh:** "Mỗi quyết định chặn đều có lý do trong log (`policy=`), không ghi mật khẩu. Đây là bằng chứng audit (S11)."
- Summary đọc **toàn bộ** `access_lab.log`, kể cả request của các lần tập và lần chạy test. Nếu cần số "sạch", chiếu bản chép ở §1.3.

### Cảnh 12. Fail-closed và fail-open (TV3, 55 s, cảnh thao tác cuối)

- **Mục tiêu:** khi ICAP chết, mặc định là chặn (fail-closed). Bật bypass thì file lọt (fail-open).
- **Lệnh:**
  ```bash
  docker compose stop icap
  staff -u alice:alice123 -t DEMO-5.12 "http://downloads.lab.test/files/eicar.com?failclosed=$RUN" | pp
  make icap-bypass MODE=on
  wait_proxy
  staff -u alice:alice123 -t DEMO-5.13 "http://downloads.lab.test/files/eicar.com?failopen=$RUN" | pp
  lablog DEMO-5.13 1
  ```
- **Mong đợi:** fail-closed → `UPSTREAM_ERROR` (status 5xx, T5.12), mất khoảng 2 s vì `icap_connect_timeout 2 seconds`. `make icap-bypass` in `ICAP_BYPASS=on ICAP_ENABLED=1`. Fail-open → `ALLOW` (T5.13, **[L]**), log không có verdict ICAP (trường 17 là `-`).
- **Vì sao dùng URL có query:** open-questions #1. Ở fail-open, Squid cache luôn object EICAR. Request sau tới **cùng URL** nhận `TCP_MEM_HIT` mà không qua ICAP. Query string làm object không được cache (spec §5.8), nên `eicar.com` gốc vẫn sạch cho lần demo sau. **Tuyệt đối không** chạy fail-open với `.../eicar.com` không có query.
- **Khôi phục ngay sau cảnh (bắt buộc):**
  ```bash
  docker compose up -d --wait icap
  make icap-bypass MODE=off
  wait_proxy
  staff -u alice:alice123 -t DEMO-5.R "http://downloads.lab.test/files/eicar.com?after=$RUN" | pp
  ```
  Mong đợi: `ICAP_BYPASS=off ICAP_ENABLED=1`, rồi `BLOCK reason=malware-content`. `make icap-bypass` có `reconfigure`, nhờ đó Squid quên trạng thái "service down" (spec §7, `icap_service_revival_delay`).
- **Thuyết minh:** "Fail-open giữ dịch vụ chạy khi antivirus hỏng, nhưng đó là khoảng trống bảo mật. Lab còn chỉ ra một rủi ro phụ: file độc lọt vào cache và tiếp tục được phát ra sau khi ICAP đã lên lại."

### Cảnh 13. Bảng kết quả (TV3, TV1 kết, 35 s)

- **Không** chạy `make test` đầy đủ trong video. Nó chạy vài phút và đổi mode lab. Chiếu file chốt ở §1.3.
- **Lệnh (tùy chọn, chạy nhanh, không đổi mode):**
  ```bash
  make test S=S0
  ```
  Mong đợi: 6 PASS.
- Chiếu `results/<thư mục chốt make test>/results.md`: dòng `Summary` và vài dòng `PASS (limitation)`.
- **Thuyết minh (TV3):** "`PASS (limitation)` là case cố ý chứng minh một giới hạn, ví dụ HTTPS splice không quét được file, hay zip có mật khẩu lọt qua. Đó là kết quả đúng mong đợi, không phải lỗi."
- **Kết (TV1):** 1–2 câu về hướng phát triển (spec §14).

---

## 3. Chống `CONN_FAIL` sau khi đổi mode

- `make worktime` (`scripts/set-worktime.sh`), `make tls-mode` (`scripts/set-tls-mode.sh` gọi `/usr/local/lib/nt140/switch-tls.sh` trong container) và `make icap-bypass` (`scripts/set-icap.sh`) đều kết thúc bằng `squid -k reconfigure` rồi **thoát ngay**. Squid đóng cổng 3128, đọc lại config cùng các list lớn của feed, rồi mới mở lại cổng. Với feed đầy đủ, cổng đóng khoảng 2–3 giây. Probe chạy ngay lúc đó ra `CONN_FAIL` và làm hỏng cảnh.
- **Quy tắc:** sau **mỗi** lệnh đổi mode, chạy `wait_proxy` (định nghĩa ở §0), chờ in `wait_proxy: squid da mo lai cong 3128` rồi mới thao tác tiếp.
- **Cách `wait_proxy` hoạt động:**
  - Ngủ 2 s cho Squid kịp đóng cổng.
  - Lặp mỗi giây: từ `client-staff` gửi request **không credential** qua `http://10.10.0.10:3128`. Thành công khi Squid trả `407`, tức là listener đã mở và `http_access` đã chạy.
  - Chờ `407` thay vì `200` để kết quả không phụ thuộc ICAP. Ở cảnh 12, khi `icap` đang dừng, request `200` của alice sẽ ra 5xx.
  - Quá 30 s thì in lỗi và trả mã 1. Khi đó xem `docker compose logs --tail=50 squid` hoặc `tail -n 50 logs/squid/cache.log`.
- **Giới hạn:** test runner chờ chính xác hơn, bằng cách đợi dòng `Accepting ... connections at ... :3128` xuất hiện sau `Reconfiguring Squid Cache` trong `cache.log` (`tests/lib/lab.py`, `wait_squid_ready`). `wait_proxy` dựa vào `sleep 2` ban đầu. Nếu khi tập thấy có lần `wait_proxy` báo OK mà probe ngay sau vẫn `CONN_FAIL`, tăng `sleep 2` lên `sleep 4`.
- **Kiểm cú pháp:** `bash -n` (bash 3.2.57 của macOS) và `zsh -n` với khối §0 đều qua. Hàm cũng đã chạy với một `docker` giả: một lần trả 407 ở lượt thứ 3, một lần hết 30 s và trả mã 1. **Chưa** chạy với lab thật.

---

## 4. Rủi ro và phương án dự phòng

| Rủi ro | Dấu hiệu | Phương án |
|---|---|---|
| Feed lỗi hoặc Squid FATAL sau `make feeds` | `squid -k parse` có `FATAL`, squid không `healthy` | Không chạy `make feeds` trong ngày demo (§1.1). `update_feeds.py` rollback khi parse lỗi. Nếu vẫn hỏng thì xem `docker compose logs squid` và báo TV3. Cảnh demo chỉ cần seed local |
| Mất mạng Internet | `make up` không kéo được image, freshclam lỗi | Lab tự chứa trên `*.lab.test`: không cảnh nào cần Internet. Image phải được build/pull từ T-1. Image `clamav-debian:1.4` có sẵn signature |
| Thiếu RAM | `docker stats` sát giới hạn, `clamav` restart, `icap` unhealthy | Tắt app khác, nâng RAM Docker Desktop (≥ 6 GB), `make up` lại sớm. Nếu `clamav` không lên kịp thì bỏ cảnh 7 và 12, chiếu video dự phòng |
| Cert lệch (lỡ sinh lại cert) | alice HTTPS ra `TLS_ERROR` thay vì `ALLOW` (T8.1); 3 fingerprint ở §1.2 khác nhau | Không chạy `gen-certs.sh --force`. Nếu đã lỡ: `docker compose restart client-staff client-guest` để client nạp CA mới, rồi `make tls-mode MODE=selective` để Squid chép lại CA (**chưa kiểm**: testweb có thể cần `docker compose up -d --force-recreate testweb`). Không kịp thì chiếu video cảnh 5 |
| `icap` không lên lại sau cảnh 12 | `docker compose up -d --wait icap` treo hoặc lỗi | Đây là cảnh cuối nên không ảnh hưởng cảnh khác. Sau demo: `docker compose logs icap clamav`, `make ps` |
| Cache bẩn: EICAR ra `ALLOW` ở §1.2 bước 10 | `lablog DEMO-PRE` có `TCP_MEM_HIT`/`TCP_HIT` 200 | Do một lần fail-open trước đó dùng URL không có query (open-questions #1). Cảnh 7 đổi sang `eicar.zip`/`eicar-nested.zip`, hoặc `eicar.com?demo=$RUN`. **Không** tự xóa volume (`docker compose down -v` là lệnh phá hủy, phải hỏi nhóm) |
| `CONN_FAIL` ngay sau đổi mode | probe ra `CONN_FAIL` | Chạy `wait_proxy` (§3), probe lại |
| Test chạy lâu hoặc FAIL bất ngờ khi chạy trực tiếp | `make test` vượt thời lượng | Chỉ chạy `make test S=S0` và tối đa 1–2 scenario ngắn (vd `make test S=S4`). Phần còn lại chiếu `results.md` đã chốt (§1.3) |
| Quên trả mode | cảnh sau ra kết quả lạ (vd guest HTTPS `TLS_ERROR` vì còn `bump`) | Kiểm `grep -E '^(TLS_MODE\|ICAP_BYPASS)=' .env`. Riêng worktime không ghi `.env`: xem `cat policy/generated/work_hours.conf` |
| Port 3128/7890/7891 bị chiếm | `make up` báo `port is already allocated` | `lsof -nP -iTCP:<port> -sTCP:LISTEN`, tắt chương trình đó (README, Lỗi thường gặp) |

**Video dự phòng:** quay ở T-1 (§1.1 bước 7), mỗi cảnh một file, đặt tên theo số cảnh. Khi một cảnh hỏng trong lúc demo trực tiếp: nói "chúng em chiếu bản ghi của cảnh này", phát file tương ứng, khôi phục trạng thái (§6) trong lúc phát, rồi chạy tiếp cảnh sau. Video nộp bài dựng từ bản tốt nhất của từng cảnh, giữ đúng thứ tự §2.

---

## 5. INF-7 — Firefox trên Mac

Dùng hồ sơ Firefox riêng. Chỉ đưa cảnh đã quay thử thành công vào video. INF-8 (trình duyệt guest) chưa triển khai. Request từ Mac qua cổng publish dùng nhóm Staff/Admin, còn cảnh guest dùng probe ở §2.

### 5.1 Kiểm tra trước khi mở trình duyệt

Từ gốc repo, dùng helper §0. Cần Docker Desktop, `tshark` trong PATH và feed UT1 đã nạp. Dừng các phiên test, benchmark và trình duyệt dùng chung proxy trước khi bắt gói.

```bash
docker compose up -d --wait squid client-staff
docker compose port squid 3128
make tls-mode MODE=selective
wait_proxy
python3 scripts/check_inf7.py
```

- Cổng phải là `127.0.0.1:3128`. Hai tên `pokerstars.com` và `www.pokerstars.com` trong `/etc/hosts` của Squid phải cùng trỏ tới testweb `172.30.0.50`. Chỉ dùng đúng tên gốc trong cảnh này.
- Script kiểm tra mapping trong container đang chạy, danh sách UT1 và các ACL ưu tiên trước khi gửi yêu cầu. Nếu thiếu mapping, chạy lại Compose từ nhánh INF-7. Nếu feed đổi, kiểm tra lại bằng script. Dừng cảnh này khi kiểm tra lỗi, không thử một domain khác từ feed.
- Kết quả cần có cả HTTP và HTTPS trả `403 BLOCK gambling`, log CONNECT của alice ghi `TCP_DENIED`, `policy=gambling`, `HIER_NONE`. Xem cách đọc gói ở §5.3. Nếu thiếu bằng chứng, dùng cảnh nội bộ T2.9 và kết quả T3.1 đã lưu.

### 5.2 Tạo profile và chụp ảnh

1. Mở `about:profiles` trong Firefox, tạo profile `NT140`, mở thư mục **Root Directory** của profile mới rồi thoát hẳn Firefox (⌘Q). Chép [user.js](firefox/user.js) vào thư mục này. Khởi động đúng profile bằng `/Applications/Firefox.app/Contents/MacOS/firefox -no-remote -P NT140`.
2. Trong **Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import**, nhập lần lượt `certs/lab-public-ca.crt` và `certs/lab-proxy-ca.crt`. Chọn tin cậy để nhận dạng website. Chỉ nhập hai file .crt trong profile lab. Không bỏ qua cảnh báo chứng chỉ.
3. Kiểm tra proxy HTTP và HTTPS cùng dùng `127.0.0.1:3128`, DoH tắt (`network.trr.mode=5`), DNS prefetch tắt. Mở `https://allowed.lab.test/` và xác thực proxy bằng `alice` / `alice123`. Nếu trang lab không mở được, dừng để kiểm tra profile, CA và proxy.
4. Quay cảnh cờ bạc ở §5.3 trước các trang khác. Sau đó lần lượt thực hiện bảng dưới. Khi đổi mode hoặc đổi người dùng, thoát hẳn Firefox và mở lại profile để tránh dùng lại kết nối hoặc thông tin xác thực. Không lưu mật khẩu, không đăng nhập tài khoản website.

| Thao tác | Ảnh cần lấy và cách đối chiếu |
|---|---|
| `make worktime MODE=always` rồi `wait_proxy`. Dùng alice mở HTTPS của `instagram.com`, `x.com`, `roblox.com` | Từng trang hiện chặn vì `worktime`. Giữ thanh địa chỉ và lý do trong khung hình. |
| Giữ `always`, đổi sang `admin1` / `admin123` | Cùng ba địa chỉ được phép qua rule `group-admin`. Ghi lại lỗi tải trang nếu website từ chối, chuyển hướng hoặc thiếu tài nguyên. |
| `make worktime MODE=never` rồi `wait_proxy`. Thử lại với alice và admin1 | Cả hai được phép. Dùng alice xem chi tiết chứng chỉ tại biểu tượng ổ khóa trên trang Instagram đã tải, issuer dự kiến `NT140 SWG Proxy CA` (bump). |
| Giữ `selective`, mở `https://vietcombank.com.vn/` | Chụp issuer công cộng (splice). Ghi hostname cuối sau chuyển hướng, đối chiếu cột 9–12 của `logs/squid/access_lab.log` sau khi đóng tab. |

Nếu gặp HSTS, pinning, lỗi mạng hoặc `malware`, ghi đúng kết quả và bỏ cảnh chưa đạt. Tránh Discord và GitLab vì snapshot URLhaus hiện tại có thể chặn nhầm. Không thay ACL để làm đẹp kết quả.

### 5.3 Bằng chứng cô lập cho cảnh gambling

Chỉ dùng alice. Đóng các tab khác, giữ trang trống, đợi hết lưu lượng khởi động. Bật Wireshark trên giao diện Internet của Mac (kể cả VPN nếu có), tắt phân giải tên tự động. Trong terminal chạy:

```bash
python3 scripts/check_inf7.py --firefox 15
```

Khi terminal báo `Firefox: alice`, dán đúng `https://pokerstars.com/` vào thanh địa chỉ. Chụp trang chặn và đóng tab trước khi hết 15 giây. Dừng Wireshark. Giữ bằng chứng cục bộ, tránh đưa thông tin đăng nhập vào ảnh.

- **Phía Squid.** Mở `captures/inf7-firefox-*.pcap` vừa in ở terminal. Script dùng sniffer trên `any` để thấy cả WAN và resolver Docker trên loopback. Gói SYN từ `172.30.0.10` tới `172.30.0.50:80` là đối chứng do script tạo. Kiểm tra có SYN vào cổng 3128 và log alice bị chặn. File trống hay mất gói không đạt.
- **Bộ lọc cần cho 0 gói phía Squid.** DNS dùng `dns || ip.addr == 127.0.0.11 || udp.port == 53 || tcp.port == 53`. TCP/UDP ra ngoài dùng `((ip.src == 172.30.0.10 && ip.dst != 172.30.0.0/24) || (ipv6 && ipv6.dst != ::1)) && (tcp || udp)`. Capture bỏ chiều phản hồi từ cổng proxy. Địa chỉ `::1` là loopback IPv6. Bộ đếm DNS vẫn kiểm tra cả loopback. Nếu có lưu lượng nền, kiểm tra nguồn và quay lại trong cửa sổ yên tĩnh.
- **Phía Mac.** Lọc `dns.qry.name contains "pokerstars.com" || tls.handshake.extensions_server_name contains "pokerstars.com"`. Kiểm tra thêm các kết nối mới trong Statistics → Conversations và các gói `(tcp.flags.syn == 1 && tcp.flags.ack == 0) || udp.dstport == 443` trong khoảng demo. Không tra IP thật để đối chiếu. Bộ lọc tên riêng lẻ không chứng minh được mọi kết nối IP. Nếu không thể giải thích lưu lượng ra ngoài, ghi chưa kết luận và thử lại. Chụp ảnh bộ lọc, số gói và log đi kèm.
- Chỉ chạy cảnh cờ bạc với alice. Sau buổi demo thoát profile NT140, chuyển lại profile thường và làm §6.

### 5.4 Kết quả thử ngày 17/12, Mac arm64

- Firefox 155 headless dùng profile tạm, hai CA lab và proxy tường minh. Chỉ kiểm tra tài liệu chính, có theo chuyển hướng. Chưa đánh giá đầy đủ tài nguyên phụ hoặc giao diện ổ khóa. Ảnh trang chặn nằm trong `captures/` trên máy TV1.
- Alice nhận 403 `worktime` ở cả ba site khi chọn `always`. Admin nhận 200 trên Instagram và X ở cả hai mode. Alice nhận 200 trên hai site này ở mode `never` khi thử lại bằng từng tab riêng. Instagram dùng `NT140 SWG Proxy CA`, Vietcombank dùng `GlobalSign GCC R46 OV TLS CA 2025`. Khi tập nên ưu tiên Instagram và X. Roblox trả 308 rồi hết thời gian tại `www.roblox.com` với admin (thử lại 34 giây). Log có `group-admin` và `TCP_MISS_ABORTED`. Chỉ dùng Roblox để minh họa cảnh bị chặn.
- Python 3.14 ở chế độ kiểm tra chứng chỉ nghiêm ngặt báo `Missing Authority Key Identifier` trên trang chặn HTTPS. Firefox và curl macOS tin Proxy CA và hiện trang 403.
- Alice nhận 403 `gambling`. `inf7-firefox-20261217-010341.pcap` có 1 SYN đối chứng WAN, 1 SYN tới proxy, 0 DNS và 0 TCP/UDP ra ngoài. Trên Mac, `inf7-mac-20261217-010337.pcapng` chỉ lưu SYN tới 3128 trên lo0 và các gói DNS/SNI khớp tên demo trên en0. Có 2 SYN tới proxy (gồm lượt kiểm tra lab), 0 gói khớp tên. Cần chụp cửa sổ Wireshark khi tập trực tiếp để đối chiếu cả kết nối không có tên.

---

## 6. Sau demo

Chạy theo thứ tự, trong terminal đã dán helper §0:

```bash
docker compose up -d --wait icap            # nếu icap còn dừng
make icap-bypass MODE=off
wait_proxy
make tls-mode MODE=selective 2>&1 | tail -n 1
wait_proxy
make worktime MODE="$(grep -E '^WORK_HOURS_MODE=' .env | tail -n 1 | cut -d= -f2)"
wait_proxy
docker compose --profile dashboard stop goaccess
docker compose --profile capture stop sniffer   # chỉ cần nếu đã chạy capture
grep -E '^(TLS_MODE|WORK_HOURS_MODE|ICAP_BYPASS|ICAP_ENABLED)=' .env
cat policy/generated/work_hours.conf
make test S=S0
```

- **Mặc định cần đạt:** `TLS_MODE=selective`, `ICAP_BYPASS=off`, `ICAP_ENABLED=1`, worktime theo `WORK_HOURS_MODE` trong `.env` (mặc định `real`). `set-worktime.sh` **không** ghi `.env`, nên phải đọc giá trị từ `.env` như lệnh trên. Nếu `.env` không có dòng này thì dùng `make worktime MODE=real`.
- Nếu `ICAP_ENABLED` trong `.env` là `0` (sau khi chạy benchmark): `scripts/set-icap.sh --enabled 1` (Makefile không có target cho việc này).
- Không commit `results/`, `logs/`, `captures/`, `.env` (CLAUDE.md §7).

---

## 7. Điểm cần kiểm khi tập

- [ ] Thời lượng thật của từng cảnh, nhất là cảnh 5 (2–3 lần đổi mode) và cảnh 9 (guest tải 2 MB ở 256 KB/s).
- [ ] `wait_proxy` với lab thật: `sleep 2` có đủ không (§3).
- [ ] Cảnh 6: `sni_probe.py` ở mode `selective` có ra `TLS_ERROR` và log `sni-threat` không (runner chỉ kiểm ở `splice`).
- [ ] Cảnh 12: `make icap-bypass MODE=on` khi `icap` đang dừng có reconfigure sạch không; fail-closed có ra `UPSTREAM_ERROR` trong khoảng 2 s không.
- [ ] Cảnh 9: lần 2 của `10m.bin` là `TCP_HIT` (object > 8 MB nằm trên disk) hay `TCP_MEM_HIT`. Cả hai đều chứa `HIT`, đều đạt.
- [ ] `docker compose --profile dashboard stop goaccess` dừng đúng service.
- [ ] Lệnh grep trang chặn ở cảnh 2 và cảnh 7 in đúng dòng mong đợi.
- [x] Điền bảng §1.3 bằng tên thư mục thật (đã điền theo các lần chạy 16/12, lần chốt `20261216-235441` đã có bản chép `log_summary.md`; còn thiếu ảnh Wireshark).
