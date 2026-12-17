# Kịch bản kiểm thử S0–S11: kết quả và nhận xét (DOC-3)

> Task DOC-3 (plan §6.3), theo spec §13 và §16. Bản nháp do agent soạn ngày 16/12/2026, **cần một thành viên rà soát trước khi commit** (plan §5.9, điều chỉnh 16/12).
>
> Mọi con số trong file này được chép từ file kết quả thật trong `results/` và `captures/`. Các thư mục này bị gitignore (`.gitignore`: `results/`, `captures/`), nên link chỉ mở được trên máy có dữ liệu hoặc trong gói bằng chứng nộp kèm.

## Mục lục

- [0. Nguồn dữ liệu](#0-nguồn-dữ-liệu)
- [1. Bảng tổng hợp](#1-bảng-tổng-hợp)
- [2. Phương pháp](#2-phương-pháp)
- [3. Từng scenario](#3-từng-scenario) (S0–S11)
- [4. Benchmark B1–B8](#4-benchmark-b1b8)
- [5. Thống kê log](#5-thống-kê-log-make-summary)
- [6. Feed và đánh giá false positive](#6-feed-và-đánh-giá-false-positive)
- [7. Capture gói tin](#7-capture-gói-tin)
- [8. Việc còn lại](#8-việc-còn-lại)

---

## 0. Nguồn dữ liệu

| Dữ liệu | File | Ghi chú |
|---|---|---|
| Kết quả test đầy đủ | [`results/20261216-235441/results.md`](../results/20261216-235441/results.md), [`results.csv`](../results/20261216-235441/results.csv) | `tests/run_all.py`, arm64, chạy 16/12/2026 lúc 23:54–23:59, **sau** khi nạp URLhaus (mục 6.1). Lần chốt trước, [`results/20261216-231531/`](../results/20261216-231531/results.md) (89 case: 75 PASS, 13 PASS (limitation), 0 FAIL, 1 SKIP là T4.6), giữ làm lịch sử |
| Benchmark | [`results/bench/20261216-232159-1ca32a/bench.md`](../results/bench/20261216-232159-1ca32a/bench.md) (+ `bench.csv`, `samples.csv`, `metadata.json`, `resources.json`) | `aarch64`, `Squid Cache: Version 6.14`, 50 request mỗi cấu hình và mỗi payload. Chạy trước khi nạp URLhaus, không chạy lại |
| Thống kê log | [`results/20261216-235441/log_summary.md`](../results/20261216-235441/log_summary.md) (+ `log_summary.json`) | Bản chép (giống hệt, đã `cmp`) của `results/log_summary.md` sinh lúc 23:58 ngày 16/12, sau lần test chốt. Dùng bản chép làm nguồn chốt vì `results/log_summary.md` bị ghi đè ở lần `make summary` kế tiếp. Bản 23:33 trước đó còn ở `results/20261216-231531/` |
| Đánh giá FP | [`results/eval_fp.md`](../results/eval_fp.md) | Thời điểm `2026-12-16T23:55:54+07:00` (sinh bởi T3.4 của lần test chốt), dòng "Feed" ghi `2026-12-16T23:51:24+07:00`. Chưa chép vào thư mục chốt |
| Thống kê feed | [`results/20261216-235441/feeds_stats.json`](../results/20261216-235441/feeds_stats.json) | Bản `generated_at` `2026-12-16T23:51:24+07:00` của lần `update_feeds.py --only urlhaus`: chỉ có mục `urlhaus` và mục `files`. Số liệu từng nguồn của lần `make feeds` 22:23:40 (OpenPhish, UT1) đã mất vì file bị ghi đè (xem mục 6.1) |
| Capture | `captures/{http,splice,bump,icap}-demo.*`, `captures/icap-eicar.*` | `.pcap`, `.txt` (tcpdump), `.tshark.txt`, `.md`, `*.keys`. Chụp lúc 23:28–23:31, trước khi nạp URLhaus, không chụp lại (không cảnh nào dùng feed) |

- **Môi trường:** Mac M2, Docker Desktop, arm64. HEAD lúc chạy test là commit `d19cdfb` (nhánh `feat/thr-7`, 23:17:10). Commit này chỉ sửa `plan.md` và `docs/progress.md`, code và cấu hình giống `5d803ae`. Working tree lúc chạy có sửa chưa commit ở `plan.md` (dòng INF-7) và các file trong `docs/`, không có sửa nào ở code hay cấu hình.
- **amd64:** chạy 17/12 trên máy TV2 (Windows 11 x86_64, Docker Desktop + WSL2), clone sạch PR #10 `c3a9858`: `results/20261217-134034`, **89 cases: 75 PASS, 13 PASS (limitation), 0 FAIL, 1 SKIP** (T4.6: thiếu Auth-Key URLhaus). Benchmark: `results/bench/20261217-150645-527a42`. Cột amd64 ở mục 1 và mục 4 ghi theo các lần chạy này.
- **`results/latest`** hiện trỏ tới `20261216-235441`, đúng lần chạy chốt. File này vẫn ghi tên thư mục cụ thể vì symlink đổi sau mỗi lần chạy test.
- Các file thiết kế liên quan: [architecture.md](architecture.md), [policy-matrix.md](policy-matrix.md), [tls-limitations.md](tls-limitations.md), [wireshark.md](wireshark.md), [demo-runbook.md](demo-runbook.md).

## 1. Bảng tổng hợp

Theo `results.md`, dòng `Summary`: **89 cases: 76 PASS, 13 PASS (limitation), 0 FAIL, 0 SKIP**. Số theo từng scenario dưới đây đếm từ `results.csv`.

| Scenario | Nội dung | Số case | PASS | PASS (limitation) `[L]` | FAIL | SKIP | amd64 |
|---|---|---:|---:|---:|---:|---:|---|
| S0 | Smoke | 6 | 6 | 0 | 0 | 0 | 6 PASS |
| S1 | Chính sách theo network | 8 | 7 | 1 | 0 | 0 | 7 PASS + 1 [L] |
| S2 | User, group, thời gian | 10 | 10 | 0 | 0 | 0 | 10 PASS |
| S3 | Category UT1 | 4 | 4 | 0 | 0 | 0 | 4 PASS |
| S4 | Phishing, domain độc hại | 8 | 6 | 2 | 0 | 0 | 5 PASS + 2 [L] + 1 SKIP (T4.6) |
| S5 | ICAP/ClamAV | 13 | 8 | 5 | 0 | 0 | 8 PASS + 5 [L] |
| S6 | Loại file | 8 | 6 | 2 | 0 | 0 | 6 PASS + 2 [L] |
| S7 | HTTPS splice | 8 | 6 | 2 | 0 | 0 | 6 PASS + 2 [L] |
| S8 | HTTPS selective bump | 9 | 8 | 1 | 0 | 0 | 8 PASS + 1 [L] |
| S9 | Chống bypass | 8 | 8 | 0 | 0 | 0 | 8 PASS |
| S10 | Cache, băng thông | 4 | 4 | 0 | 0 | 0 | 4 PASS |
| S11 | Audit, logging | 3 | 3 | 0 | 0 | 0 | 3 PASS |
| **Tổng** | | **89** | **76** | **13** | **0** | **0** | **75 PASS + 13 [L] + 1 SKIP, 0 FAIL** |

- `[L]` là `PASS (limitation)`: case **cố ý** mong đợi ALLOW hoặc lỗi để chứng minh một giới hạn (spec §13). Không được hiểu 13 case này là 13 mối đe dọa đã bị chặn.
- Không còn case SKIP. Ở lần chốt trước (`20261216-231531`), T4.6 (P1) SKIP vì `policy/lists/feeds/malware.txt` rỗng (lúc `make feeds` 22:23 `ABUSECH_AUTH_KEY` còn rỗng). Sau khi TV1 thêm Auth-Key và xác nhận email tài khoản abuse.ch, `update_feeds.py --only urlhaus` ghi 1090 entry (mục 6.1), và T4.6 đạt 20/20 ở lần chốt mới (mục S4).
- So với spec §17 mục 4 (`results.md` có ≥ 80 case, phủ ≥ 10 scenario): lần chạy arm64 có 89 case, 12 scenario (S0–S11). Mục 2 của §17 (P0 đạt trên **cả hai** kiến trúc) còn chờ amd64.
- Lần chạy P0 riêng trước đó trong cùng ngày: [`results/20261216-222636/results.md`](../results/20261216-222636/results.md), 63 case: 52 PASS, 11 PASS (limitation), 0 FAIL, 0 SKIP.

## 2. Phương pháp

- **Runner:** `tests/run_all.py` (spec §11). Mỗi case có actor, URL, state, expect. Probe chạy trong `client-staff` hoặc `client-guest` và trả JSON (spec §9.1). Evidence lấy từ `logs/squid/access_lab.log` theo header `X-Lab-Test-Id`. Cột Evidence trong bảng có dạng `<result>/<status> policy=<note> bump=<bump_mode>`.
- **State mặc định:** `tls=selective`, `worktime=never`, `icap_bypass=off`, `icap_running=true` (spec §11). Trong các bảng dưới, cột "State ≠ mặc định" chỉ giữ phần khác mặc định. Chuỗi state đầy đủ có trong `results.md`.
- **Lấy mẫu feed (`probe_sample`):** S3 và T4.5/T4.6 lấy 20 host từ file list bằng `random.Random(SAMPLE_SEED)` với `SAMPLE_SEED = 140` (`tests/run_all.py`, dòng 33). Seed cố định nên lần chạy nào cũng lấy cùng các host. Ngưỡng PASS là 100%.
- **Loại host bị ACL đứng trước bắt:** `http_access` là first-match (spec §5.4). Một host vừa nằm trong `ut1_games` vừa nằm trong `ut1_gambling` sẽ bị chặn với lý do `gambling`, dù Squid làm đúng. `tests/lib/sample_filter.py` (commit `9dff89c`) đọc ACL và thứ tự `http_access` từ `docker/squid/conf/conf.d/`, rồi loại các host có thể bị một rule deny đứng trước bắt, **trước khi** lấy mẫu. Commit này không đổi expect, ngưỡng 100% hay seed. Evidence ghi số host bị loại (mục S3).
- **Dryrun cho feed:** probe gửi header `X-Lab-Dryrun: 1`. `conf.d/14-dryrun.conf` cấm kết nối ra ngoài cho request này. Hai rule `dst` trong `40-access.conf` có `!dryrun` đứng trước để request dryrun không gây tra DNS (verify-log 11/11). Nhờ vậy, lab **không truy cập** host lấy từ threat feed (CLAUDE.md §7, spec §12.3).
- **Case `[L]`:** expect của các case này lấy nguyên từ spec §13. Không case nào bị sửa expect cho khớp kết quả. T1.5 và T4.3 đổi expect theo phương án A trong [open-questions #2](open-questions.md), có tài liệu điều tra ở [t15-findings.md](t15-findings.md).

---

## 3. Từng scenario

Mỗi scenario gồm: mục tiêu, cấu hình liên quan, cách chạy, bảng kết quả, nhận xét, bằng chứng và chỗ chèn ảnh. Bảng kết quả sinh lại bằng script từ `results/20261216-235441/results.md` (giữ nguyên từng ô, chỉ rút gọn cột State và escape `<`). Ở cột State, `-` nghĩa là case không có state (case `cmd`, `logcheck`).

### S0. Smoke (P0)

**Mục tiêu.** Kiểm tra lab đã dựng đúng: Squid parse được cấu hình và có OpenSSL, c-icap và clamd sống, testweb trả lời, client staff không có default route.

**Cấu hình liên quan.** `docker-compose.yml`, `docker/squid/` (image `squid-openssl`), `docker/icap/`, service `clamav`.

**Cách chạy.** `make test S=S0`

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T0.1 | squid | squid -k parse | - | exit=0, lacks 'ERROR' | exit=0 | PASS | 2026/12/16 23:54:44\| Not requiring any client certificates |
| T0.2 | squid | squid -v | - | exit=0, contains '--with-openssl' | exit=0 | PASS | able-linux-netfilter' '--with-systemd' '--with-openssl' '--enable-ssl-crtd' 'build_alias=aarch |
| T0.3 | icap | c-icap-client -i 127.0.0.1 -p 1344 -s virus_scan | - | exit=0, contains 'ICAP/1.0 200 OK' | exit=0 | PASS | : 1024 Keep alive: Yes ICAP HEADERS: ICAP/1.0 200 OK Methods: RESPMOD, REQMOD Service: C-I |
| T0.4 | clamav | clamdscan --ping 1 | - | exit=0, contains 'PONG' | exit=0 | PASS | PONG |
| T0.5 | squid | curl -sS -o /dev/null -w %{http_code} http://allowed.lab.test/ | - | exit=0, contains '200' | exit=0 | PASS | 200 |
| T0.6 | client-staff | ip route | - | exit=0, lacks 'default' | exit=0 | PASS | 10.10.0.0/24 dev eth0 proto kernel scope link src 10.10.0.101 |

**Nhận xét.**
- T0.2 xác nhận build có `--with-openssl`. Đây là điều kiện để dùng SslBump (CLAUDE.md, "Những điểm dễ sai").
- T0.3 kiểm chuỗi `ICAP/1.0 200 OK` thay vì exit code, vì `c-icap-client` trả exit 0 ngay cả khi service không tồn tại (verify-log 11/11).
- T0.6: `client-staff` không có default route. Evidence là route `10.10.0.0/24 dev eth0`. Đây là nền tảng chống bypass cho S9.
- T0.1 chỉ kiểm tra không có `ERROR`. Trước khi nạp URLhaus, `squid -k parse` có 1 WARNING `empty ACL threat_ips` (verify-log 11/11, mục `threat_ips`). Sau lần `update_feeds.py --only urlhaus` (mục 6.1), `threat_ips.txt` có 6352 entry (`feeds_stats.json`, mục `files`) và `squid -k parse` cho 0 ERROR/FATAL, **0 WARNING** (kiểm lúc ~23:50 ngày 16/12, trước lần test chốt).

**Ảnh:** TODO (người chụp): `make ps` cho thấy các service healthy.

### S1. Chính sách theo network (P0)

**Mục tiêu.** Guest (BYOD, `lan_guest`) không cần đăng nhập nhưng bị chặn các nhóm social, games, streaming, gambling. Staff (`lan_staff`) bắt buộc phải xác thực.

**Cấu hình liên quan.** `conf.d/10-acl-network.conf`, `11-acl-lists.conf`, `12-acl-auth.conf`, `40-access.conf`, `70-errors.conf`; `policy/lists/local/*.txt`. Ma trận: [policy-matrix.md §2](policy-matrix.md).

**Cách chạy.** `make test S=S1`

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T1.1 | guest | http://allowed.lab.test/ | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_REFRESH_MODIFIED/200 policy=- bump=- |
| T1.2 | guest | http://social.lab.test/ | mặc định | BLOCK:social | BLOCK:social (http=403 connect=0) | PASS | TCP_DENIED/403 policy=social bump=- |
| T1.3 | guest | http://games.lab.test/ | mặc định | BLOCK:games | BLOCK:games (http=403 connect=0) | PASS | TCP_DENIED/403 policy=games bump=- |
| T1.4 | guest | http://stream.lab.test/ | mặc định | BLOCK:streaming | BLOCK:streaming (http=403 connect=0) | PASS | TCP_DENIED/403 policy=streaming bump=- |
| T1.5 | guest | https://social.lab.test/ | mặc định | TLS_ERROR, log result=TCP_DENIED, status=200, method=CONNECT, policy=social | TLS_ERROR (http=0 connect=200) | PASS (limitation) | TCP_DENIED/200 policy=social bump=bump |
| T1.6 | guest | http://gamble.lab.test/ | mặc định | BLOCK:gambling | BLOCK:gambling (http=403 connect=0) | PASS | TCP_DENIED/403 policy=gambling bump=- |
| T1.7 | alice | http://social.lab.test/ | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_MEM_HIT/200 policy=- bump=- |
| T1.8 | anon | http://allowed.lab.test/ | mặc định | AUTH_REQUIRED | AUTH_REQUIRED (http=407 connect=0) | PASS | TCP_DENIED/407 policy=- bump=- |

**Nhận xét.**
- Qua HTTP, guest bị chặn đúng reason (`TCP_DENIED/403 policy=<reason>`). Alice (T1.7) được vào social vì state `worktime=never`. Request ẩn danh từ mạng staff (T1.8) nhận 407.
- **T1.5 `[L]`:** guest mở `https://social.lab.test/` nhận `TLS_ERROR`, không thấy trang chặn. Policy vẫn có hiệu lực: log ghi `TCP_DENIED/200 policy=social bump=bump`. Khi `http_access` deny một CONNECT trên cổng `ssl-bump`, Squid 6.14 bỏ qua các rule `ssl_bump`, trả `200 Connection established` rồi bump để gửi trang 403 bên trong TLS. Trong binary và `cache.log` (debug `85,5`) có chuỗi `Force bump action on error`. Guest không tin Proxy CA nên curl dừng ở bước verify (exit 60). Chi tiết điều tra, phương án B và lý do chọn A: [t15-findings.md](t15-findings.md), [open-questions #2](open-questions.md), [architecture.md §5.5](architecture.md).
- So với bản nháp 11/11 ([bao-cao-tien-do-cuoi-ki.md](bao-cao-tien-do-cuoi-ki.md) §6.2), S1 đã chuyển từ "7 PASS, 1 FAIL" sang "7 PASS, 1 `[L]`". Thay đổi là do spec chọn phương án A, **không phải** do sửa expect cho khớp kết quả.
- T1.7: `TCP_MEM_HIT`, trang `/` đã nằm trong cache từ các lượt trước. T1.1: `TCP_REFRESH_MODIFIED`, Squid có bản cache nhưng revalidate và nhận bản mới từ testweb.

**Ảnh:** TODO (người chụp): trang chặn `ERR_LAB_SOCIAL` của guest qua HTTP; lỗi chứng chỉ khi guest mở HTTPS.

### S2. Chính sách theo user, group, thời gian (P0)

**Mục tiêu.** Xác thực Basic, phân nhóm `grp_staff`/`grp_admin`, chặn social/games trong giờ làm với staff, admin được miễn.

**Cấu hình liên quan.** `conf.d/12-acl-auth.conf`; `13-acl-misc.conf` (include `policy/generated/work_hours.conf`); `scripts/set-worktime.sh` (`make worktime MODE=real|always|never`); `40-access.conf`.

**Cách chạy.** `make test S=S2`. Runner tự đổi `worktime` theo state của từng case và khôi phục mặc định sau scenario.

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T2.1 | badpass | http://allowed.lab.test/ | mặc định | AUTH_REQUIRED | AUTH_REQUIRED (http=407 connect=0) | PASS | TCP_DENIED/407 policy=- bump=- |
| T2.2 | alice | http://allowed.lab.test/ | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_MEM_HIT/200 policy=- bump=- |
| T2.3 | - | T2.2 | mặc định | log user=alice | user=alice | PASS | TCP_MEM_HIT/200 policy=- bump=- |
| T2.4 | alice | http://social.lab.test/ | `worktime=always` | BLOCK:worktime | BLOCK:worktime (http=403 connect=0) | PASS | TCP_DENIED/403 policy=worktime bump=- |
| T2.5 | alice | https://social.lab.test/ | `worktime=always` | BLOCK:worktime | BLOCK:worktime (http=403 connect=200) | PASS | TCP_DENIED/200 policy=worktime bump=bump |
| T2.6 | bob | http://games.lab.test/ | `worktime=always` | BLOCK:worktime | BLOCK:worktime (http=403 connect=0) | PASS | TCP_DENIED/403 policy=worktime bump=- |
| T2.7 | admin1 | http://social.lab.test/ | `worktime=always` | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_MEM_HIT/200 policy=group-admin bump=- |
| T2.8 | alice | http://social.lab.test/ | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_MEM_HIT/200 policy=- bump=- |
| T2.9 | alice | http://gamble.lab.test/ | mặc định | BLOCK:gambling | BLOCK:gambling (http=403 connect=0) | PASS | TCP_DENIED/403 policy=gambling bump=- |
| T2.10 | admin1 | http://gamble.lab.test/ | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_REFRESH_MODIFIED/200 policy=group-admin bump=- |

**Nhận xét.**
- T2.3 xác nhận log ghi đúng user `alice`. Đây là cơ sở cho thống kê "By user" ở mục 5.
- T2.5 (HTTPS, alice, `worktime=always`) cũng bị deny ở CONNECT và cũng bị bump ép như T1.5. Điểm khác là alice tin Proxy CA nên thấy trang chặn: Observed `BLOCK:worktime (http=403 connect=200)`, log `TCP_DENIED/200 ... bump=bump`. Hai case T1.5 và T2.5 đặt cạnh nhau cho thấy kết quả phụ thuộc vào việc client có tin Proxy CA hay không.
- T2.7 và T2.10: admin được ALLOW. Log gắn `policy=group-admin`, là note do `mark_group_admin` đặt.

**Ảnh:** TODO (người chụp): trang `ERR_LAB_WORKTIME`.

### S3. Lọc theo category bằng blacklist UT1 (P1)

**Mục tiêu.** Danh sách UT1 lớn (gambling, social_networks, games) nạp được vào Squid và chặn đúng reason. Sinh báo cáo FP.

**Cấu hình liên quan.** `scripts/update_feeds.py` (`make feeds`); `conf.d/11-acl-lists.conf`; `14-dryrun.conf`; `policy/lists/feeds/ut1_*.txt`; `scripts/eval_fp.py` (`make eval-fp`).

**Cách chạy.** `make feeds` (cần mạng), sau đó `make test S=S3`. Nếu feed rỗng, scenario SKIP.

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T3.1 | guest | policy/lists/feeds/ut1_gambling.txt | mặc định | BLOCK:gambling >= 100% of 20 | 20/20 matched (100%) | PASS | all sampled hosts matched; excluded 244 hosts matched by earlier ACLs (threat_phishing=244) |
| T3.2 | guest | policy/lists/feeds/ut1_social_networks.txt | mặc định | BLOCK:social >= 100% of 20 | 20/20 matched (100%) | PASS | all sampled hosts matched; excluded 2 hosts matched by earlier ACLs (threat_malware=1, threat_phishing=1) |
| T3.3 | guest | policy/lists/feeds/ut1_games.txt | mặc định | BLOCK:games >= 100% of 20 | 20/20 matched (100%) | PASS | all sampled hosts matched; excluded 303 hosts matched by earlier ACLs (cat_gambling=255, cat_social=39, threat_phishing=9) |
| T3.4 | labvm | python3 scripts/eval_fp.py | mặc định | exit=0, contains 'results/eval_fp.md' | exit=0 | PASS | 4 3 eval_fp: wrote results/eval_fp.md |

**Nhận xét.**
- Cả 3 category đạt 20/20 trên mẫu đã lọc. Feed UT1 dùng cho lần chạy này được tải lúc `2026-12-16T22:23:40+07:00` (dòng đầu của từng file `ut1_*.txt`, mtime 22:24). Lần `update_feeds.py --only urlhaus` lúc 23:51 không đổi các file này. Số entry (`feeds_stats.json`, mục `files`): `ut1_gambling.txt` 95180, `ut1_social_networks.txt` 713, `ut1_games.txt` 33710.
- Số host bị loại trước khi lấy mẫu (`sample_filter.py`) cho thấy các list chồng lấn nhau: 244 host gambling cũng nằm trong `threat_phishing`; 2 host social nằm trong `threat_malware` (1) hoặc `threat_phishing` (1); 303 host games cũng nằm trong `cat_gambling` (255), `cat_social` (39) hoặc `threat_phishing` (9). Mục `threat_malware=1` của T3.2 mới xuất hiện ở lần chốt này, sau khi `feeds/malware.txt` có dữ liệu (lần chốt trước T3.2 chỉ loại 1 host, `threat_phishing=1`). Nếu không loại, các host này bị chặn với reason của rule đứng trước. Squid làm đúng, nhưng test sẽ báo sai.
- T3.4 chỉ kiểm tra `eval_fp.py` sinh được file báo cáo (spec §13 S3: "không pass/fail theo số liệu"). Số liệu FP ở mục 6.
- Toàn bộ probe dùng dryrun (mục 2), nên lab không kết nối tới host nào trong feed.

**Ảnh:** không cần (kết quả dạng bảng).

### S4. Chống phishing và domain độc hại (P0; T4.5–T4.6 là P1)

**Mục tiêu.** Chặn domain phishing và malware cho mọi đối tượng, kể cả admin. Không chặn nhầm site thật. Chứng minh giới hạn của cách lọc dựa trên danh sách.

**Cấu hình liên quan.** `policy/lists/local/phishing.txt`, `malware.txt`; `policy/lists/feeds/phishing.txt` (OpenPhish), `malware.txt` (URLhaus); `conf.d/11-acl-lists.conf`; `40-access.conf` (rule threat đứng trước rule `grp_admin`). Trang phishing mẫu dùng thương hiệu hư cấu "UIT Bank".

**Cách chạy.** `make test S=S4`. T4.5/T4.6 cần `make feeds` trước.

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T4.1 | alice | http://uitbank-secure-login.lab.test/login | mặc định | BLOCK:phishing | BLOCK:phishing (http=403 connect=0) | PASS | TCP_DENIED/403 policy=phishing bump=- |
| T4.2 | admin1 | http://uitbank-secure-login.lab.test/login | mặc định | BLOCK:phishing | BLOCK:phishing (http=403 connect=0) | PASS | TCP_DENIED/403 policy=phishing bump=- |
| T4.3 | guest | https://uitbank-secure-login.lab.test/login | mặc định | TLS_ERROR, log result=TCP_DENIED, status=200, method=CONNECT, policy=phishing | TLS_ERROR (http=0 connect=200) | PASS (limitation) | TCP_DENIED/200 policy=phishing bump=bump |
| T4.4 | alice | http://uitbank.lab.test/ | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_REFRESH_MODIFIED/200 policy=- bump=- |
| T4.5 | alice | policy/lists/feeds/phishing.txt | mặc định | BLOCK:phishing >= 100% of 20 | 20/20 matched (100%) | PASS | all sampled hosts matched; excluded 0 hosts matched by earlier ACLs |
| T4.6 | alice | policy/lists/feeds/malware.txt | mặc định | BLOCK:malware >= 100% of 20 | 20/20 matched (100%) | PASS | all sampled hosts matched; excluded 0 hosts matched by earlier ACLs |
| T4.7 | alice | http://malware-cdn.lab.test/payload.bin | mặc định | BLOCK:malware | BLOCK:malware (http=403 connect=0) | PASS | TCP_DENIED/403 policy=malware bump=- |
| T4.8 | alice | http://uitbank-verify-account.lab.test/login | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS (limitation) | TCP_REFRESH_MODIFIED/200 policy=- bump=- |

**Nhận xét.**
- T4.2: admin cũng bị chặn phishing, đúng ma trận spec §5.3 (threat áp dụng cho mọi đối tượng).
- **T4.3 `[L]`:** cơ chế giống T1.5. Guest nhận `TLS_ERROR`, log `TCP_DENIED/200 policy=phishing bump=bump` ([t15-findings.md](t15-findings.md)).
- **T4.8 `[L]`:** `uitbank-verify-account.lab.test` là phishing "zero-day" chưa có trong list nên được ALLOW. Đây là giới hạn cố hữu của lọc theo danh sách. Hướng khắc phục (phân tích nội dung, reputation, ML) nằm ngoài phạm vi lab.
- T4.5: lấy 20 host từ `feeds/phishing.txt` (OpenPhish, 252 entry), khớp 20/20, không host nào bị loại.
- **T4.6:** lấy 20 host từ `feeds/malware.txt` (URLhaus, 1090 entry), khớp 20/20 với reason `malware`, không host nào bị loại. Từ 21/10/2026 URLhaus bắt buộc dùng Auth-Key (verify-log 04/12: các URL cũ trả `HTTP/2 410`). Ở lần chốt trước (`20261216-231531`), T4.6 SKIP vì lúc `make feeds` (22:23) `ABUSECH_AUTH_KEY` còn rỗng nên `malware.txt` rỗng. Sau khi TV1 thêm Auth-Key vào `.env` và xác nhận email tài khoản abuse.ch, `update_feeds.py --only urlhaus` lúc 23:51 ghi 1090 entry vào `malware.txt` và 6352 entry vào `threat_ips.txt` (mục 6.1). Lần chốt mới chạy sau đó. Như vậy reason `malware` giờ có cả host thật trong feed (T4.6, dryrun) lẫn seed local (T4.7).

**Ảnh:** TODO (người chụp): trang chặn `ERR_LAB_PHISHING` cho `uitbank-secure-login.lab.test`.

### S5. Quét file tải xuống bằng ICAP/ClamAV (P0)

**Mục tiêu.** Squid gửi response sang c-icap (`virus_scan` + `clamd_mod`) để ClamAV quét. Chặn EICAR ở các dạng file, zip, zip lồng nhau, cả qua HTTPS khi có bump. Kiểm tra fail-closed và fail-open. Chứng minh các giới hạn: file mã hóa, file vượt ngưỡng, splice.

**Cấu hình liên quan.** `docker/squid/templates/icap.conf.tmpl` (`icap_service svc_av respmod_precache ... bypass=${ICAP_BYPASS_FLAG}`); `docker/icap/virus_scan.conf` (`virus_scan.MaxObjectSize 10M`), `clamd_mod.conf`; `scripts/set-icap.sh` (`make icap-bypass MODE=on|off`). Luồng: [architecture.md §9](architecture.md).

**Cách chạy.** `make test S=S5`. Runner tự dừng/chạy lại `icap` và đổi `icap_bypass`, `tls` theo state của từng case.

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T5.1 | alice | http://downloads.lab.test/files/eicar.com | mặc định | BLOCK:malware-content | BLOCK:malware-content (http=403 connect=0) | PASS | TCP_MISS/403 policy=- bump=- |
| T5.2 | alice | http://downloads.lab.test/files/eicar.zip | mặc định | BLOCK:malware-content | BLOCK:malware-content (http=403 connect=0) | PASS | TCP_MISS/403 policy=- bump=- |
| T5.3 | alice | http://downloads.lab.test/files/eicar-nested.zip | mặc định | BLOCK:malware-content | BLOCK:malware-content (http=403 connect=0) | PASS | TCP_MISS/403 policy=- bump=- |
| T5.4 | alice | http://downloads.lab.test/files/eicar-encrypted.zip | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS (limitation) | TCP_REFRESH_UNMODIFIED/200 policy=- bump=- |
| T5.5 | alice | http://downloads.lab.test/files/eicar-big.zip | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS (limitation) | TCP_REFRESH_UNMODIFIED/200 policy=- bump=- |
| T5.6 | alice | http://downloads.lab.test/files/clean.pdf | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_REFRESH_UNMODIFIED/200 policy=- bump=- |
| T5.7 | admin1 | http://downloads.lab.test/files/eicar.com | mặc định | BLOCK:malware-content | BLOCK:malware-content (http=403 connect=0) | PASS | TCP_MISS/403 policy=group-admin bump=- |
| T5.8 | guest | http://downloads.lab.test/files/eicar.com | mặc định | BLOCK:malware-content | BLOCK:malware-content (http=403 connect=0) | PASS | TCP_MISS/403 policy=- bump=- |
| T5.9 | alice | https://downloads.lab.test/files/eicar.com | `tls=splice` | ALLOW | ALLOW (http=200 connect=200) | PASS (limitation) | TCP_TUNNEL/200 policy=- bump=splice |
| T5.10 | alice | https://downloads.lab.test/files/eicar.com | mặc định | BLOCK:malware-content | BLOCK:malware-content (http=403 connect=200) | PASS | TCP_MISS/403 policy=- bump=bump |
| T5.11 | guest | https://downloads.lab.test/files/eicar.com | mặc định | ALLOW | ALLOW (http=200 connect=200) | PASS (limitation) | TCP_TUNNEL/200 policy=- bump=splice |
| T5.12 | alice | http://downloads.lab.test/files/eicar.com | `icap_running=false` | UPSTREAM_ERROR | UPSTREAM_ERROR (http=500 connect=0) | PASS | TCP_MISS_ABORTED/500 policy=- bump=- |
| T5.13 | alice | http://downloads.lab.test/files/eicar.com?failopen=20261216-235441 | `icap_bypass=on` `icap_running=false` | ALLOW | ALLOW (http=200 connect=0) | PASS (limitation) | TCP_MISS/200 policy=- bump=- |

**Nhận xét.**
- T5.1–T5.3, T5.7, T5.8 bị chặn với log `TCP_MISS/403`. Trường `policy` là `-` (hoặc `group-admin` ở T5.7) vì lý do chặn đến từ ICAP, không đến từ `http_access`. Lý do chỉ nằm trong body của trang chặn (verify-log 11/11) và ở trường 17 của log (`X-Infection-Found`). T5.7 cho thấy admin cũng bị quét.
- **T5.4 `[L]`** (zip có mật khẩu): ClamAV không mở được nên cho qua. THR-9 (stretch: bật `AlertEncrypted yes` rồi đo lại T5.4) **chưa làm**.
- **T5.5 `[L]`:** file lớn hơn `MaxObjectSize 10M` không được quét. c-icap log `Bigger than max scannable file size (10485760). Allow it` (verify-log 11/11).
- **T5.9 `[L]`** (splice) và **T5.11 `[L]`** (guest ở selective bị splice): `TCP_TUNNEL`, proxy không thấy nội dung nên không quét được. T5.10 (alice, selective, bump) bị chặn. Ba case này cho thấy quét HTTPS chỉ có tác dụng khi proxy giải mã.
- T5.12 (fail-closed): `icap` dừng và `bypass=0` thì request nhận 500 (`TCP_MISS_ABORTED/500`). `icap_connect_timeout 2 seconds` giúp request đầu tiên không bị treo 30 giây (verify-log 11/11).
- **T5.13 `[L]`** (fail-open): ALLOW `TCP_MISS/200`, nghĩa là EICAR đi qua mà không được quét. URL có thêm `?failopen=<runid>` vì fail-open có thể làm bẩn cache: object chưa quét được cache lại và phục vụ cho request sau ([open-questions #1](open-questions.md), vẫn **Mở**). Rủi ro này cần đưa vào báo cáo.
- T5.4–T5.6 có evidence `TCP_REFRESH_UNMODIFIED`: object đã nằm trong cache từ lần chạy trước, Squid chỉ revalidate. Capture `icap-demo` (mục 7) cho thấy khi revalidate, RESPMOD chỉ bọc response 304 và ICAP trả 204.

**Bằng chứng gói tin:** `captures/icap-eicar.tshark.txt`. Frame 21: ICAP trả `X-Infection-Found: Type=0; Resolution=2; Threat=Eicar-Test-Signature;`. Frame 30: Squid trả client `403 Forbidden`, header `Via: ICAP/1.0 ... (C-ICAP/0.5.10 Antivirus service )`.

**Ảnh:** TODO (người chụp): Wireshark `icap` trên `icap-eicar.pcap` (frame 18–22); trang chặn virus.

### S6. Chặn loại file (P1)

**Mục tiêu.** Chặn file thực thi theo đuôi trong URL và theo MIME của response. Chứng minh giới hạn khi chỉ dựa vào đuôi/MIME.

**Cấu hình liên quan.** `conf.d/13-acl-misc.conf` (`blocked_ext` `urlpath_regex`, `blocked_mime` `rep_mime_type`); `40-access.conf`; `41-reply-access.conf`.

**Cách chạy.** `make test S=S6`

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T6.1 | alice | http://downloads.lab.test/files/setup.exe | mặc định | BLOCK:filetype | BLOCK:filetype (http=403 connect=0) | PASS | TCP_DENIED/403 policy=filetype bump=- |
| T6.2 | alice | http://downloads.lab.test/files/invoice.pdf.exe | mặc định | BLOCK:filetype | BLOCK:filetype (http=403 connect=0) | PASS | TCP_DENIED/403 policy=filetype bump=- |
| T6.3 | alice | http://downloads.lab.test/dl/a1b2c3 | mặc định | BLOCK:filetype-mime | BLOCK:filetype-mime (http=403 connect=0) | PASS | TCP_DENIED_REPLY/403 policy=filetype-mime bump=- |
| T6.4 | alice | http://downloads.lab.test/files/renamed-exe.txt | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS (limitation) | TCP_REFRESH_UNMODIFIED/200 policy=- bump=- |
| T6.5 | admin1 | http://downloads.lab.test/files/setup.exe | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_REFRESH_UNMODIFIED/200 policy=group-admin bump=- |
| T6.6 | guest | http://downloads.lab.test/files/app.apk | mặc định | BLOCK:filetype | BLOCK:filetype (http=403 connect=0) | PASS | TCP_DENIED/403 policy=filetype bump=- |
| T6.7 | alice | https://downloads.lab.test/files/setup.exe | `tls=splice` | ALLOW | ALLOW (http=200 connect=200) | PASS (limitation) | TCP_TUNNEL/200 policy=- bump=splice |
| T6.8 | alice | https://downloads.lab.test/files/setup.exe | mặc định | BLOCK:filetype | BLOCK:filetype (http=403 connect=200) | PASS | TCP_DENIED/403 policy=filetype bump=bump |

**Nhận xét.**
- T6.2 (`invoice.pdf.exe`) bị chặn vì regex khớp đuôi cuối cùng.
- T6.3: URL không có đuôi nhưng response có MIME thực thi, bị chặn ở `http_reply_access` (`TCP_DENIED_REPLY/403 policy=filetype-mime`).
- **T6.4 `[L]`:** file `.exe` đổi tên thành `.txt` và trả MIME `text/plain` lọt qua, vì lab không nhận diện magic bytes (hướng phát triển, xem `docs/report/outline.md`).
- **T6.7 `[L]`** (splice) và T6.8 (selective, bump): lọc theo đuôi cần thấy path. Ở splice proxy chỉ thấy `host:443`.
- T6.5: admin tải được `.exe` (`policy=group-admin`). Admin được nhận ra ở bước reply nhờ ACL `note` (verify-log 11/11).

**Ảnh:** TODO (người chụp): trang `ERR_LAB_FILETYPE`.

### S7. HTTPS không giải mã: splice (P0, `tls=splice`)

**Mục tiêu.** Cho thấy những gì proxy vẫn kiểm soát được khi không giải mã (hostname qua CONNECT, SNI) và những gì mất (path, nội dung, cache).

**Cấu hình liên quan.** `docker/squid/templates/sslbump-common.conf.tmpl`, `sslbump-splice.conf.tmpl`; `scripts/set-tls-mode.sh` (`make tls-mode MODE=splice`). Bảng mode: [tls-limitations.md](tls-limitations.md), [policy-matrix.md §7](policy-matrix.md).

**Cách chạy.** `make test S=S7`. Runner chuyển sang `tls=splice` cho cả scenario.

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T7.1 | alice | https://social.lab.test/ | `tls=splice` `worktime=always` | BLOCK:worktime | BLOCK:worktime (http=403 connect=200) | PASS | TCP_DENIED/200 policy=worktime bump=bump |
| T7.2 | alice | http://allowed.lab.test/upload | `tls=splice` | BLOCK:path | BLOCK:path (http=403 connect=0) | PASS | TCP_DENIED/403 policy=path bump=- |
| T7.3 | alice | https://allowed.lab.test/upload | `tls=splice` | ALLOW | ALLOW (http=200 connect=200) | PASS (limitation) | TCP_TUNNEL/200 policy=- bump=splice |
| T7.4 | alice | https://allowed.lab.test/ | `tls=splice` | ALLOW, issuer~NT140 Lab Public Root CA | ALLOW (http=200 connect=200) issuer=O=UIT NT140 Lab; CN=NT140 Lab Public Root CA | PASS | TCP_TUNNEL/200 policy=- bump=splice |
| T7.5 | - | T7.4 | `tls=splice` | log method=CONNECT, url=allowed.lab.test:443, result=TCP_TUNNEL, bump_mode=splice | method=CONNECT, url=allowed.lab.test:443, result=TCP_TUNNEL, bump_mode=splice | PASS | TCP_TUNNEL/200 policy=- bump=splice |
| T7.6 | alice | CONNECT allowed.lab.test:443 sni=uitbank-secure-login.lab.test | `tls=splice` | TLS_ERROR, log policy=sni-threat | TLS_ERROR | PASS | NONE_NONE/200 policy=sni-threat bump=terminate |
| T7.7 | alice | https://pinned.lab.test/ | `tls=splice` | ALLOW | ALLOW (http=200 connect=200) | PASS | TCP_TUNNEL/200 policy=- bump=splice |
| T7.8 | alice | https://cache.lab.test/cacheable/20261216-235441/1m.bin | `tls=splice` | 2nd request not HIT | 1st ALLOW TCP_TUNNEL 0.02355s, 2nd ALLOW TCP_TUNNEL 0.020917s | PASS (limitation) | TCP_TUNNEL/200 policy=- bump=splice |

**Nhận xét.**
- T7.1: ngay cả ở mode splice, CONNECT bị deny vẫn bị bump ép (`bump=bump`) để đưa trang chặn. Điều này khớp với t15-findings (phương án 0': mode không ảnh hưởng).
- **T7.3 `[L]`:** proxy không thấy `/upload` nên cho qua. Cùng URL qua HTTP (T7.2) thì bị chặn.
- T7.4 và T7.5: client thấy cert gốc do Lab Public Root CA ký. Log là `CONNECT allowed.lab.test:443`, `TCP_TUNNEL`, `bump_mode=splice`. Với CONNECT splice, dòng log có `X-Lab-Test-Id` là `NONE_NONE`; runner ghép với dòng `TCP_TUNNEL` qua `access_tls.log` (verify-log 07/11, 11/11).
- T7.6: CONNECT tới host hợp lệ nhưng SNI là `uitbank-secure-login.lab.test` (thuộc `threat_sni`) thì bị terminate (`bump=terminate policy=sni-threat`). Như vậy splice vẫn lọc được theo SNI.
- T7.7: pinning vẫn hoạt động vì splice giữ nguyên key của origin.
- **T7.8 `[L]`:** không cache được HTTPS ở splice. Hai lần đều `TCP_TUNNEL` (0.02355 s và 0.020917 s).

**Bằng chứng gói tin:** `captures/splice-demo.tshark.txt`. Chỉ thấy `CONNECT allowed.lab.test:443` và SNI `allowed.lab.test` ở cả hai chặng. Cert ở cả hai chặng đều do `NT140 Lab Public Root CA` ký (frame 14, 16). Phiên là TLS 1.3 (`0x0304`) nên bản tin Certificate bị mã hóa: issuer ở frame 14, 16 và GET chỉ hiện khi nạp key log **của client** (`splice-demo.client.keys`). Điều này không có nghĩa là proxy đọc được nội dung ([wireshark.md](wireshark.md)).

**Ảnh:** TODO (người chụp): Wireshark filter `tls.handshake.extensions_server_name` trên `splice-demo.pcap`.

### S8. HTTPS giải mã chọn lọc: selective bump (P0, `tls=selective`)

**Mục tiêu.** Staff bị bump (thấy path, quét được, cache được), trừ các site `nobump`. Guest/BYOD được splice. Chứng minh giới hạn của bump với pinning và với thiết bị chưa cài Proxy CA.

**Cấu hình liên quan.** `docker/squid/templates/sslbump-selective.conf.tmpl`, `sslbump-bump.conf.tmpl`; `policy/lists/local/nobump.txt`; PKI tách 2 CA (spec §3, [architecture.md §7](architecture.md)).

**Cách chạy.** `make test S=S8`. T8.9 tự đổi sang `tls=bump`.

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T8.1 | alice | https://allowed.lab.test/ | mặc định | ALLOW, issuer~NT140 SWG Proxy CA | ALLOW (http=200 connect=200) issuer=O=UIT NT140 Lab; CN=NT140 SWG Proxy CA | PASS | TCP_REFRESH_MODIFIED/200 policy=- bump=bump |
| T8.2 | alice | https://allowed.lab.test/upload | mặc định | BLOCK:path | BLOCK:path (http=403 connect=200) | PASS | TCP_DENIED/403 policy=path bump=bump |
| T8.3 | alice | https://uitbank.lab.test/ | mặc định | ALLOW, issuer~NT140 Lab Public Root CA | ALLOW (http=200 connect=200) issuer=O=UIT NT140 Lab; CN=NT140 Lab Public Root CA | PASS | TCP_TUNNEL/200 policy=- bump=splice |
| T8.4 | guest | https://allowed.lab.test/ | mặc định | ALLOW, issuer~NT140 Lab Public Root CA | ALLOW (http=200 connect=200) issuer=O=UIT NT140 Lab; CN=NT140 Lab Public Root CA | PASS | TCP_TUNNEL/200 policy=- bump=splice |
| T8.5 | alice | https://pinned.lab.test/ | mặc định | TLS_ERROR | TLS_ERROR (http=0 connect=200) | PASS (limitation) | NONE_NONE/200 policy=- bump=bump |
| T8.6 | alice-unmanaged | https://allowed.lab.test/ | mặc định | TLS_ERROR | TLS_ERROR (http=0 connect=200) | PASS | NONE_NONE/200 policy=- bump=bump |
| T8.7 | alice | https://cache.lab.test/cacheable/20261216-235441/1m.bin | mặc định | 2nd request HIT | 1st ALLOW TCP_MISS 0.03173s, 2nd ALLOW TCP_MEM_HIT 0.021139s | PASS | TCP_MEM_HIT/200 policy=- bump=bump |
| T8.8 | - | T8.1 | mặc định | log method=GET, url=https://allowed.lab.test/, bump_mode=bump | method=GET, url=https://allowed.lab.test/, bump_mode=bump | PASS | TCP_REFRESH_MODIFIED/200 policy=- bump=bump |
| T8.9 | guest | https://allowed.lab.test/ | `tls=bump` | TLS_ERROR | TLS_ERROR (http=0 connect=200) | PASS | NONE_NONE/200 policy=- bump=bump |

**Nhận xét.**
- T8.1 và T8.8: alice thấy cert do `NT140 SWG Proxy CA` ký. Log ghi URL đầy đủ `https://allowed.lab.test/`, method `GET`, nên chặn path được (T8.2).
- T8.3 (`uitbank.lab.test` trong `nobump`) và T8.4 (guest) được splice và thấy issuer `NT140 Lab Public Root CA`. Đây là hai ngoại lệ để giữ quyền riêng tư (site ngân hàng) và để BYOD dùng được.
- **T8.5 `[L]`:** bump thay key phía client nên `curl --pinnedpubkey` lỗi dù client tin Proxy CA ([tls-limitations.md](tls-limitations.md), mục Pinning).
- T8.6 và T8.9: thiết bị không tin Proxy CA (staff chưa cài CA, hoặc guest khi chuyển sang `tls=bump`) nhận `TLS_ERROR`. Đây là lý do lab chọn selective thay cho bump toàn bộ.
- T8.7: cache HTTPS hoạt động khi bump. Lần 1 `TCP_MISS` 0.03173 s, lần 2 `TCP_MEM_HIT` 0.021139 s.

**Bằng chứng gói tin:** `captures/bump-demo.tshark.txt`. Có hai phiên TLS riêng: `10.10.0.101↔10.10.0.10:3128` và `172.30.0.10↔172.30.0.50:443`. Cert gửi cho client (frame 20) do `NT140 SWG Proxy CA` ký; issuer này chỉ đọc được sau khi nạp `bump-demo.client.keys` (TLS 1.3 mã hóa Certificate), còn cert của chặng upstream không đọc được trong pcap này. Với `bump-demo.client.keys`, đọc được `GET https://allowed.lab.test/capture/bump-demo/` (frame 25). Response được gửi RESPMOD (frame 35) và ICAP trả `204 Unmodified` (frame 38). Key log của Squid (`bump-demo.squid.keys`) **không** giải mã được chặng upstream TLS 1.3 (ServerHello `0x0304`). Lý do: file chỉ có nhãn `CLIENT_RANDOM`/`RSA` (verify-log 07/11, [wireshark.md](wireshark.md)).

**Ảnh:** TODO (người chụp): Wireshark so sánh issuer của hai chặng (frame 20 của `bump-demo.pcap` với frame 14, 16 của `splice-demo.pcap`; phải nạp `*.client.keys` trước thì mới thấy Certificate); GET sau khi nạp key client.

### S9. Chống bypass và hardening (P1)

**Mục tiêu.** Client không ra Internet trực tiếp được. Chặn CONNECT tới port lạ, chặn truy cập bằng IP (trừ admin), chặn DoH, chặn UDP/443 (giả lập QUIC).

**Cấu hình liên quan.** `docker-compose.yml` (network `internal: true`); `conf.d/40-access.conf` (`SSL_ports`, `dst_is_ip`, `doh_providers`); `13-acl-misc.conf`; `policy/lists/local/doh.txt`. Phân tích: [architecture.md §4](architecture.md), [tls-limitations.md](tls-limitations.md) (mục QUIC/DoH).

**Cách chạy.** `make test S=S9`

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T9.1 | alice | http://allowed.lab.test/ | mặc định | CONN_FAIL | CONN_FAIL (http=0 connect=0) | PASS | no log line |
| T9.2 | alice | https://1.1.1.1/ | mặc định | CONN_FAIL | CONN_FAIL (http=0 connect=0) | PASS | no log line |
| T9.3 | alice | https://allowed.lab.test:8443/ | mặc định | BLOCK:default | BLOCK:default (http=403 connect=200) | PASS | TCP_DENIED/200 policy=- bump=bump |
| T9.4 | alice | http://172.30.0.50/ | mặc định | BLOCK:ip-literal | BLOCK:ip-literal (http=403 connect=0) | PASS | TCP_DENIED/403 policy=ip-literal bump=- |
| T9.5 | admin1 | http://172.30.0.50/ | mặc định | ALLOW | ALLOW (http=200 connect=0) | PASS | TCP_MEM_HIT/200 policy=group-admin bump=- |
| T9.6 | alice | https://dns.lab.test/dns-query?name=example.com | mặc định | BLOCK:doh | BLOCK:doh (http=403 connect=200) | PASS | TCP_DENIED/200 policy=doh bump=bump |
| T9.7 | alice | https://cloudflare-dns.com/dns-query | mặc định | BLOCK:doh | BLOCK:doh (http=403 connect=200) | PASS | TCP_DENIED/200 policy=doh bump=bump |
| T9.8 | client-staff | python3 -c import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'lab',("1.1.1.1",443)) | mặc định | exit!=0, contains 'Network is unreachable' | exit=1 | PASS | ine 1, in &lt;module&gt; OSError: [Errno 101] Network is unreachable |

**Nhận xét.**
- T9.1, T9.2, T9.8: client không có default route nên gọi thẳng ra ngoài bị `CONN_FAIL` hoặc `Network is unreachable`, và không có dòng log nào ở proxy. Cơ chế cô lập là mạng Docker `internal: true`, không phải firewall production.
- T9.3: CONNECT tới 8443 bị deny bởi `http_access deny CONNECT !SSL_ports`. Rule này không có `mark_*` nên log ghi `policy=-`, và trang lỗi mặc định của Squid được tính là reason `default` (spec §5.6).
- T9.6, T9.7: DoH bị chặn ngay ở CONNECT (alice tin Proxy CA nên thấy trang chặn). T9.7 không tạo request nào ra `cloudflare-dns.com` thật.
- Chưa có test tự động cho: T9.9 (P2, tunnel không phải TLS với `tcpecho`, thuộc TLS-8 stretch), ECH, VPN/Tor, HTTP/3 trên trình duyệt. Các nội dung này chỉ có phân tích lý thuyết trong [tls-limitations.md](tls-limitations.md).

**Ảnh:** TODO (người chụp): `ip route` trong `client-staff`; trang chặn `ERR_LAB_DOH`.

### S10. Cache và băng thông (P1)

**Mục tiêu.** Cache HTTP (MISS rồi HIT), tôn trọng `no-store`, giới hạn tốc độ guest bằng delay pool.

**Cấu hình liên quan.** `conf.d/50-cache.conf`; `docker/squid/templates/delay.conf.tmpl` (`GUEST_RATE_BYTES`, mặc định `262144` trong `.env.example`); path `/cacheable/<runid>/…` và `/nocache/…` của testweb (spec §8).

**Cách chạy.** `make test S=S10`

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T10.1 | alice | http://cache.lab.test/cacheable/20261216-235441/10m.bin | mặc định | 2nd request HIT | 1st ALLOW TCP_MISS 0.055904s, 2nd ALLOW TCP_HIT 0.02942s | PASS | TCP_HIT/200 policy=- bump=- |
| T10.2 | alice | http://cache.lab.test/nocache/1m.bin | mặc định | 2nd request not HIT | 1st ALLOW TCP_MISS 0.011847s, 2nd ALLOW TCP_MISS 0.013096s | PASS | TCP_MISS/200 policy=- bump=- |
| T10.3 | guest | http://cache.lab.test/cacheable/20261216-235441/2m.bin | mặc định | ALLOW | ALLOW (http=200 connect=0) speed=279151B/s | PASS | TCP_MISS/200 policy=- bump=- |
| T10.4 | alice | http://cache.lab.test/cacheable/20261216-235441/2m.bin | mặc định | ALLOW | ALLOW (http=200 connect=0) speed=367985962B/s | PASS | TCP_MEM_HIT/200 policy=- bump=- |

**Nhận xét.**
- T10.1: file 10 MB, lần 1 `TCP_MISS` 0.055904 s, lần 2 `TCP_HIT` 0.02942 s. Đây là một cặp mẫu. Số đo có thống kê nằm ở benchmark B2/B3 (mục 4).
- T10.2: `/nocache/` không bao giờ HIT. Hai lần đều `TCP_MISS` (0.011847 s và 0.013096 s). Ở lần chốt trước, lần 2 lại nhanh hơn lần 1 nhiều (0.010302 s so với 0.090144 s), nên một cặp số không đủ để kết luận gì về thời gian.
- T10.3: guest đạt 279151 B/s, dưới ngưỡng 1.2 × 262144 = 314572.8 B/s. T10.4: alice đạt 367985962 B/s, trên ngưỡng 4 × 262144 = 1048576 B/s. Lưu ý T10.4 là `TCP_MEM_HIT` nên con số chủ yếu phản ánh tốc độ đọc cache trong RAM.

**Ảnh:** không bắt buộc.

### S11. Audit và logging (P0)

**Mục tiêu.** Mọi request bị chặn đều có lý do trong log. `make summary` chạy được. Log không chứa credential.

**Cấu hình liên quan.** `conf.d/60-logging.conf` (logformat `lab` 17 trường, trường 17 là `X-Infection-Found`); `scripts/log_summary.py` (`make summary`); service `goaccess` (dashboard 7890/7891).

**Cách chạy.** `make test S=S11`. T11.1 gửi thêm 13 request seed để có ít nhất một dòng cho mỗi reason thấy được qua HTTP.

| ID | Actor | URL | State ≠ mặc định | Expected | Observed | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T11.1 | - | access_lab.log, this run (+13 seed requests) | `worktime=always` | every line of this run with result=TCP_DENIED.*, status=403: log policy=.+ | 130/130 lines ok | PASS | policy doh=1 filetype=5 filetype-mime=2 gambling=23 games=22 ip-literal=2 malware=22 path=3 phishing=23 social=22 streaming=2 worktime=3 |
| T11.2 | labvm | python3 tests/scenarios/s11_audit.py summary | mặc định | exit=0, contains 'SUMMARY_OK' | exit=0 | PASS | sni-threat, social, streaming, worktime SUMMARY_OK hit=0.3133 policies=15 req=2090 |
| T11.3 | - | logs/** | mặc định | no proxy auth header or lab credentials in logs/ | 0 matching lines in 5 files | PASS | 31735 lines checked |

**Nhận xét.**
- T11.1: 130/130 dòng `TCP_DENIED/403` của lần chạy có `policy`. Phân bố theo reason có trong cột Evidence. `malware=22` gồm 20 request dryrun của T4.6 (lần chốt trước T4.6 SKIP nên chỉ có `malware=2` trên 110 dòng).
- T11.2 chạy `s11_audit.py summary` lúc chạy test: `hit=0.3133 policies=15 req=2090`. Số này khớp `log_summary.md` ở mục 5 (2090 request, hit ratio 31.3%), vì `make summary` lúc 23:58 chạy ngay sau lần test, không có request nào xen giữa.
- T11.3: không có `Proxy-Authorization` hay mật khẩu lab trong 31735 dòng của 5 file dưới `logs/`.
- **Quan sát ngoài test:** pcap `splice-demo` và `bump-demo` chứa header `Proxy-Authorization: Basic ...` của alice trong CONNECT (`*.tshark.txt`, mục CONNECT). Basic auth tới proxy đi dạng rõ trên LAN. Đây là mật khẩu lab, được phép theo CLAUDE.md §7. Đổi lại, pcap phải nằm trong `captures/` (gitignore) và không đưa vào báo cáo dưới dạng ảnh chưa che.
- Dashboard real-time (THR-7, cổng 7890/7891): trong `results/` chưa có bằng chứng nghiệm thu dashboard của lần chạy 16/12.

**Ảnh:** TODO (người chụp): dashboard GoAccess `http://127.0.0.1:7890`.

---

## 4. Benchmark B1–B8

**Nguồn:** [`results/bench/20261216-232159-1ca32a/bench.md`](../results/bench/20261216-232159-1ca32a/bench.md). `metadata.json`: `architecture: aarch64`, `squid: Squid Cache: Version 6.14`, `requests: 50`, `icap_ready: true`, `cache_configured: true`. Payload: `html` (1024 byte), `1m` (1048576 byte). `bench.md` ghi đơn vị giây; bảng dưới đổi sang **ms** (× 1000, không làm tròn thêm).

**Cách đo** (`scripts/bench.py`, spec §13.1):
- B1 và B5: `curl --noproxy '*'` chạy **trong container `squid`** tới `cache.lab.test` (đi thẳng qua `wan`).
- B2–B4 và B6–B8: probe của alice chạy **trong `client-staff`**, đi qua proxy. Thời gian là `time_total` của curl.
- Mỗi request dùng path mới (`/bench/<runid>/<cfg>/<payload>/<i>/` hoặc `/cacheable/.../1m.bin`) để đảm bảo MISS. B3 dùng path cố định, được làm ấm ngay trước khi đo.
- `samples.csv` (800 mẫu) xác nhận đúng điều kiện đo: B2, B4, B7, B8 đều `TCP_MISS`; B3 đều `TCP_MEM_HIT`; B6 đều `TCP_TUNNEL`/`splice`; B7, B8 đều `bump`; chỉ B4 và B8 có giá trị adaptation (ICAP đã chạy).

| Cấu hình | Mô tả (spec §13.1) | Payload | TLS_MODE | Status | N | Avg (ms) | p50 (ms) | p95 (ms) | amd64 avg / p50 / p95 (ms) |
|---|---|---|---|---|---:|---:|---:|---:|---|
| B1 | Trực tiếp, HTTP | html | selective | PASS | 50 | 0.773 | 0.750 | 0.883 | 2.880 / 2.245 / 6.903 |
| B1 | Trực tiếp, HTTP | 1m | selective | PASS | 50 | 1.037 | 1.030 | 1.152 | 3.392 / 2.979 / 5.525 |
| B2 | Proxy, HTTP, MISS | html | selective | PASS | 50 | 1.239 | 1.041 | 2.216 | 2.533 / 2.449 / 3.671 |
| B2 | Proxy, HTTP, MISS | 1m | selective | PASS | 50 | 5.111 | 4.900 | 6.274 | 13.081 / 12.662 / 17.374 |
| B3 | Proxy, HTTP, HIT | html | selective | PASS | 50 | 0.701 | 0.662 | 0.794 | 1.604 / 1.524 / 2.652 |
| B3 | Proxy, HTTP, HIT | 1m | selective | PASS | 50 | 3.254 | 3.118 | 4.524 | 7.832 / 7.111 / 12.510 |
| B4 | Proxy, HTTP, MISS + ICAP | html | selective | PASS | 50 | 2.382 | 2.001 | 4.250 | 9.402 / 5.201 / 11.667 |
| B4 | Proxy, HTTP, MISS + ICAP | 1m | selective | PASS | 50 | 10.807 | 10.533 | 12.531 | 33.814 / 32.165 / 50.564 |
| B5 | Trực tiếp, HTTPS | html | selective | PASS | 50 | 18.483 | 18.452 | 19.405 | 46.417 / 43.595 / 65.238 |
| B5 | Trực tiếp, HTTPS | 1m | selective | PASS | 50 | 21.143 | 20.045 | 35.832 | 59.366 / 57.535 / 87.142 |
| B6 | Proxy, HTTPS splice | html | splice | PASS | 50 | 18.279 | 18.071 | 19.218 | 54.637 / 53.811 / 82.234 |
| B6 | Proxy, HTTPS splice | 1m | splice | PASS | 50 | 19.282 | 19.106 | 20.170 | 55.050 / 51.858 / 82.061 |
| B7 | Proxy, HTTPS bump | html | bump | PASS | 50 | 18.954 | 18.579 | 20.512 | 49.435 / 45.359 / 73.861 |
| B7 | Proxy, HTTPS bump | 1m | bump | PASS | 50 | 25.111 | 24.299 | 27.295 | 64.788 / 61.962 / 92.455 |
| B8 | Proxy, HTTPS bump + ICAP | html | bump | PASS | 50 | 20.397 | 19.785 | 24.338 | 60.131 / 55.830 / 92.583 |
| B8 | Proxy, HTTPS bump + ICAP | 1m | bump | PASS | 50 | 28.994 | 28.766 | 30.554 | 80.288 / 76.111 / 120.073 |

### Overhead tính từ số thật

Công thức: **tỉ lệ = T(cấu hình) / T(cấu hình gốc)**, **Δ = T(cấu hình) − T(cấu hình gốc)** (ms). Tính cho avg và p50. Số liệu lấy từ bảng trên.

| So sánh | Ý nghĩa | html avg: tỉ lệ (Δ ms) | html p50: tỉ lệ (Δ ms) | 1m avg: tỉ lệ (Δ ms) | 1m p50: tỉ lệ (Δ ms) |
|---|---|---:|---:|---:|---:|
| B2/B1 | Chặng proxy HTTP (MISS) | 1.60× (+0.466) | 1.39× (+0.291) | 4.93× (+4.074) | 4.76× (+3.870) |
| B3/B2 | Cache HIT so với MISS | 0.57× (-0.538) | 0.64× (-0.379) | 0.64× (-1.857) | 0.64× (-1.782) |
| B4/B2 | ICAP trên HTTP | 1.92× (+1.143) | 1.92× (+0.960) | 2.11× (+5.696) | 2.15× (+5.633) |
| B6/B5 | Splice so với trực tiếp HTTPS | 0.99× (-0.204) | 0.98× (-0.381) | 0.91× (-1.861) | 0.95× (-0.939) |
| B7/B6 | Bump so với splice | 1.04× (+0.675) | 1.03× (+0.508) | 1.30× (+5.829) | 1.27× (+5.193) |
| B8/B7 | ICAP trên bump | 1.08× (+1.443) | 1.06× (+1.206) | 1.15× (+3.883) | 1.18× (+4.467) |

**Nhận xét.**
- **Proxy HTTP (B2/B1):** với file 1 MB, đi qua proxy chậm hơn đi thẳng khoảng 4.9 lần theo avg. Phép so này **lệch điểm đo**: B1 chạy curl từ container `squid`, B2 chạy từ `client-staff` qua một chặng mạng thêm. Vì vậy chỉ nên đọc là "chi phí của chặng proxy cộng chặng mạng".
- **Cache (B3 so với B2):** HIT nhanh hơn MISS khoảng 36% với 1 MB (avg và p50), và khoảng 36–43% với html. B3 html (0.701 ms) còn thấp hơn B1 html (0.773 ms).
- **ICAP trên HTTP (B4/B2):** quét ICAP làm thời gian tăng khoảng 1.92 lần với html, 2.11 lần (avg) và 2.15 lần (p50) với 1 MB. Trong `samples.csv`, cột `adapt` (`%adapt::sum_trs`, spec §10.1 ghi đơn vị ms) của B4/1m có giá trị từ 8 đến 15.
- **Splice (B6/B5):** B6 bằng hoặc thấp hơn B5 một chút (tỉ lệ 0.91–0.99). Chênh lệch nằm trong mức dao động: p95 của B5/1m là 35.832 ms, cao bất thường so với p50 20.045 ms. Kết luận được: splice **không thêm overhead đo được** trong lab. Không kết luận được rằng proxy làm nhanh hơn.
- **Bump so với splice (B7/B6):** gần như không đổi với html (+3.7% avg), +30.2% với 1 MB (avg +5.829 ms). Phần tăng thêm lớn theo kích thước payload, nên nó không nằm ở handshake: mỗi mẫu đều mở kết nối và handshake mới (curl mới), handshake có mặt ở cả B6 lẫn B7. Benchmark **không tách được** phần này thành giải mã/mã hóa lại và phần Squid xử lý, ghi cache object (B7 là `TCP_MISS`, B6 chỉ là tunnel; riêng chặng proxy HTTP có cache ở B2/B1 đã thêm +4.074 ms với 1 MB).
- **ICAP trên bump (B8/B7):** +7.6% (html) và +15.5% (1 MB) theo avg. Tỉ lệ thấp hơn B4/B2 vì nền B7 đã lớn (khoảng 19–25 ms), còn phần cộng thêm tuyệt đối tương đương (vài ms).
- **Tài nguyên** (`resources.json`, mỗi cấu hình 1 lần `docker stats --no-stream`): RAM của `squid` từ 124.3 MiB (B1/1m) đến 348.9 MiB (B8/1m); `clamav` khoảng 1011–1015 MiB (signature nằm trong RAM). CPU% là một ảnh chụp tức thời, nhảy giữa ~0% và ~100% giữa các lần, **không dùng** để so sánh.

**Giới hạn của phép đo:** đo trong mạng Docker nội bộ trên **một máy** (Mac M2, Docker Desktop); 50 mẫu mỗi ô; một lần chạy; tuần tự, không đồng thời; testweb là nginx tĩnh trên cùng máy. Số tuyệt đối không đại diện cho mạng thật. Chỉ nên đọc tỉ lệ và chiều hướng. Kết quả amd64 (17/12, máy TV2): B1–B8 16/16 PASS; số tuyệt đối chậm hơn arm64 khoảng 2,3–3× ở mọi ô, kể cả B1/B5 không qua Squid, nên chênh lệch đến từ máy (Windows + Docker Desktop/WSL2) chứ không từ lab. Tỉ lệ overhead theo p50 với 1 MB giống arm64: B3/B2 0.56×, B4/B2 2.54×, B6/B5 0.90×, B7/B6 1.19×, B8/B7 1.23×. Payload html trên HTTPS ở amd64 nhiễu (p95 ≈ 1,5× p50), không dùng để kết luận.

## 5. Thống kê log (`make summary`)

**Nguồn:** [`results/20261216-235441/log_summary.md`](../results/20261216-235441/log_summary.md) (bản chép của `results/log_summary.md` lúc 23:58, kèm `log_summary.json`), sinh từ `logs/squid/access_lab.log`: 2678 dòng, 0 dòng lỗi, 588 dòng SslBump step không tính là request.

> **Phạm vi:** `log_summary.py` đọc **cộng dồn** cả file `access_lab.log` từ 09/11, không chỉ lần chạy chốt. Đếm theo ngày đầu dòng (`cut -c1-10 logs/squid/access_lab.log | sort | uniq -c`): 16 dòng 09/11, 521 dòng 11/11, 63 dòng 23/11, 508 dòng 05/12, 1570 dòng 16/12. Số liệu dưới đây là tích lũy của mọi lần chạy (test, benchmark, capture) từ 09/11 đến lần test chốt 23:54 ngày 16/12. Lần đếm trước (bản 23:33 trong `results/20261216-231531/`) có 1364 dòng 16/12 và 1908 request.

| Chỉ số | Giá trị |
|---|---:|
| Requests | 2090 |
| ALLOW / DENY / AUTH_REQUIRED | 1207 / 842 / 41 |
| Virus detected by ICAP | 49 (1646/2090 request có trường verdict ICAP) |
| Cache hit ratio theo request (HIT 318, MISS 617, Revalidated 80) | 31.3% |
| Cache hit ratio theo byte | 28.9% |
| TLS: splice / bump / terminate | 233 / 379 / 14 |
| Trong đó bump do bị deny ép (forced by policy denial) | 65 |

Theo policy (chỉ DENY): `phishing` 161, `social` 135, `gambling` 133, `games` 121, `worktime` 57, `malware-content` 49, `malware` 39, `path` 33, `filetype` 28, `streaming` 21, `doh` 18, `sni-threat` 14, `filetype-mime` 13, `ip-literal` 13, `default` 7.

Theo client IP: `10.10.0.101` (staff) 1104 ALLOW / 427 DENY / 39 AUTH_REQUIRED; `10.20.0.101` (guest) 101 / 415 / 0; `172.30.0.1` 0 / 0 / 2; `::1` 2 / 0 / 0.

**Nhận xét.**
- 65 trong 379 lần bump là **bump ép do deny** ("Force bump action on error", [t15-findings.md](t15-findings.md)). `log_summary.py` tách riêng loại này để không tính nhầm vào số kết nối được giải mã theo chính sách.
- Số `malware-content` (49) bằng số "Virus detected by ICAP" (49).
- `malware` tăng từ 17 (bản 23:33) lên 39, phần lớn do 20 request dryrun của T4.6 bị chặn ở lần chốt mới (mục S11, T11.1).
- Guest có tỉ lệ DENY cao (415 so với 101 ALLOW) vì bộ test tập trung vào các case bị chặn. Đây là đặc điểm của dữ liệu kiểm thử, không phản ánh hành vi người dùng thật. Hit ratio 31.3% cũng bị bộ test chi phối (nhiều path duy nhất để ép MISS).
- `172.30.0.1` là gateway của mạng `wan`, nhiều khả năng ứng với request từ host qua cổng publish 3128 và nhận 407. `::1` nhiều khả năng là request từ chính container squid. Cả hai **chưa được xác minh**.

## 6. Feed và đánh giá false positive

### 6.1 Feed (`make feeds` lúc `2026-12-16T22:23:40+07:00`, URLhaus lúc `2026-12-16T23:51:24+07:00`)

Bộ feed dùng cho lần chốt `20261216-235441` gồm hai lần nạp:
- **OpenPhish và UT1:** từ `make feeds` lúc 22:23:40. Các file `phishing.txt`, `ut1_*.txt` trong `policy/lists/feeds/` có mtime 22:24 và dòng đầu ghi `2026-12-16T22:23:40+07:00` (`ut1_malware.txt` rỗng, mtime 22/10).
- **URLhaus:** từ `update_feeds.py --only urlhaus` lúc 23:51:24, sau khi TV1 thêm Auth-Key vào `.env` và xác nhận email tài khoản abuse.ch. `malware.txt` và `threat_ips.txt` có mtime 23:54, dòng đầu ghi `2026-12-16T23:51:24+07:00`. Output của lần chạy: `urlhaus ok records 146572, invalid 1, ip 6352, never_block 4955, dup 117982, acl 85, written 1090`. Sau đó `squid -k parse` cho 0 ERROR/FATAL, 0 WARNING (hết `empty ACL threat_ips`); reconfigure sẵn sàng sau 5.8 s. Không có xung đột feed-vs-feed.

> **Cảnh báo nguồn:** `results/feeds_stats.json` bị ghi đè hai lần sau `make feeds` 22:23:40: lúc 23:42:54 (lần thử URLhaus đầu tiên, trả HTTP 403 "Email address not confirmed" vì tài khoản abuse.ch chưa xác nhận email) và lúc 23:51:24 (lần thành công). Bản hiện tại, đã chép vào [`results/20261216-235441/feeds_stats.json`](../results/20261216-235441/feeds_stats.json) (giống hệt, đã `cmp`), chỉ có mục `urlhaus` và mục `files`. Số liệu từng nguồn của lần 22:23:40 chỉ có trong bản đã mất.
>
> **Phần còn đối chiếu được trên đĩa (rà soát 16/12):** cột "Ghi ra file" khớp số dòng không phải comment của từng file và khớp mục `files` của bản hiện tại (phishing 252, malware 1090, threat_ips 6352, ut1_gambling 95180, ut1_games 33710, ut1_social_networks 713, ut1_phishing 241766, ut1_malware 0). `feeds/raw.d/phishing.txt` có 261 entry, khớp với 300 − 39 (`duplicates`) ở bảng dưới, và 261 − 9 (`covered_by_acl`) = 252. Tương tự, `feeds/raw.d/malware.txt` có 1175 entry = 1090 + 85 (`covered_by_acl`). **Phần không còn nguồn:** cột Records, `duplicates`, `ip_ignored`, `never_block_dropped` và `bytes` của OpenPhish và UT1 chỉ có trong bản `feeds_stats.json` 22:23:40 và bản `eval_fp.md` 23:16:41 (cả hai đã bị ghi đè; `eval_fp.md` hiện tại sinh lúc 23:55:54 chỉ còn dòng never_block của urlhaus). Các số này được chép trong phiên soạn tài liệu trước khi file bị ghi đè. Muốn có lại nguồn thì phải chạy lại `make feeds` (số có thể đổi theo feed mới) (TODO).

| Nguồn | Status | Records | Ghi ra file | Ghi chú |
|---|---|---:|---:|---|
| urlhaus | ok | 146572 | 1090 (`malware.txt`); 6352 IP (`threat_ips.txt`) | invalid 1, duplicates 117982, covered_by_acl 85, never_block_dropped 4955 (ví dụ `github.com`), bytes 37610295. Nguồn: `feeds_stats.json` bản 23:51:24 |
| openphish | ok | 300 | 252 | duplicates 39, covered_by_acl 9 |
| ut1:gambling | ok | 95194 | 95180 | ip_ignored 14 |
| ut1:games | ok | 33741 | 33710 | ip_ignored 26, never_block_dropped 5 |
| ut1:social_networks | ok | 715 | 713 | never_block_dropped 2 |
| ut1:phishing | ok | 249533 | 241766 | ip_ignored 7761, never_block_dropped 6 |
| ut1:malware | error | 0 | 0 | `ValueError: archive has no malware/domains member` |

- **UT1 `malware.tar.gz` thực chất chứa phishing:** bản `feeds_stats.json` 22:23:40 ghi cùng `bytes` 2430910 cho `ut1:malware` và `ut1:phishing` (số này không còn trên đĩa để đối chiếu). Dòng `ut1:malware: error, ValueError: archive has no malware/domains member` từng có trong `eval_fp.md` bản 23:16:41, nay cũng đã bị ghi đè. Nguồn bền nhất là verify-log 04/12, đã kiểm bằng `tar -tzvf`: archive malware chứa `phishing/domains` và có cùng kích thước với archive phishing. Script chỉ nhận đúng member `malware/domains`, nên báo `error` và không ghi gì, thay vì đưa 241766 domain phishing vào list malware.
- **`threat_malware` nay có dữ liệu feed:** `feeds/malware.txt` (URLhaus) có 1090 entry, nên `threat_malware` không còn chỉ dựa vào seed `local/malware.txt`. `threat_ips.txt` có 6352 IP; ACL này chỉ được xét khi URL dùng IP literal ([policy-matrix.md](policy-matrix.md), dòng 17 của `http_access`).

### 6.2 Đánh giá FP với Tranco top 10000 ([`results/eval_fp.md`](../results/eval_fp.md), sinh lúc 23:55:54 bởi T3.4 của lần chốt)

So khớp offline theo đúng ngữ nghĩa `dstdomain`. Theo `eval_fp.md`: với list **threat**, mỗi domain phổ biến bị khớp là một **ứng viên FP**. Với list **category**, khớp domain phổ biến thường là chặn đúng chủ đích, chỉ tính FP nếu domain không thuộc category đó. Đây là báo cáo, không phải tiêu chí pass/fail.

| List | ACL | Số entry | Domain Tranco bị khớp | Tỉ lệ |
|---|---|---:|---:|---:|
| `feeds/phishing.txt` (OpenPhish) | `threat_phishing` | 252 | 0 | 0.00% |
| `feeds/ut1_phishing.txt` | `threat_phishing` | 241766 | 15 | 0.15% |
| `feeds/malware.txt` (URLhaus) | `threat_malware` | 1090 | 5 | 0.05% |
| `local/doh.txt` | `doh_providers` | 6 | 2 | 0.02% |
| `feeds/ut1_gambling.txt` | `cat_gambling` | 95180 | 86 | 0.86% |
| `local/social.txt` | `cat_social` | 5 | 4 | 0.04% |
| `feeds/ut1_social_networks.txt` | `cat_social` | 713 | 72 | 0.72% |
| `local/games.txt` | `cat_games` | 3 | 2 | 0.02% |
| `feeds/ut1_games.txt` | `cat_games` | 33710 | 282 | 2.82% |
| `local/streaming.txt` | `cat_streaming` | 4 | 3 | 0.03% |

(Các list `local/phishing.txt`, `local/malware.txt`, `feeds/ut1_malware.txt`, `local/gambling.txt` khớp 0. Xem bảng đầy đủ trong `eval_fp.md`. Các số của list OpenPhish/UT1/local không đổi so với bản `eval_fp.md` 23:16:41 của lần chốt trước, vì các file này không đổi.)

**Nhận xét.**
- **Threat, URLhaus (mới):** `feeds/malware.txt` khớp 5 domain: `discord.com` (#184), `gitlab.com` (#419), `mega.nz` (#2010), `codeberg.org` (#3244), `gofile.io` (#5022). Entry khớp là host đúng (không có dấu `.` đầu), tức chỉ chặn đúng host đó, không chặn subdomain. Đây là các dịch vụ chia sẻ file/mã nguồn hay bị lạm dụng để phát tán malware (nhận định chung, chưa có nguồn trong repo), nhưng chặn cả host sẽ chặn **mọi đối tượng, kể cả admin**, với reason `malware`. Đây là ứng viên FP rõ nhất của lần chốt này; có đưa vào `never_block.txt` hay không là quyết định policy, cần nhóm duyệt.
- **Threat:** OpenPhish không khớp domain nào trong top 10k. `ut1_phishing` khớp 15 domain, trong đó có `bet365.com` (#1107), `football.com` (#2063), `telegra.ph` (#2419). Đây là các ứng viên FP rõ nhất, vì những domain này sẽ bị chặn với reason `phishing` cho **mọi đối tượng, kể cả admin**. `telegra.ph` là nền tảng đăng bài hay bị lạm dụng để host trang phishing (nhận định chung, chưa có nguồn trong repo): chặn cả domain là đánh đổi có chủ ý hay FP thì cần nhóm quyết định.
- **Category:** `ut1_games` khớp nhiều nhất: 282 domain (2.82% top 10k). Ngoài các site game đúng nghĩa (`roblox.com`, `epicgames.com`, `steampowered.com`), có các domain hạ tầng hoặc dịch vụ chung như `gravatar.com` (#176), `unity3d.com` (#211), `applovin.com` (#249). Chặn các domain này trong giờ làm có thể làm hỏng site khác. Đây là ứng viên FP theo nghĩa category. `ut1_gambling` khớp các site thể thao/tỉ số như `sofascore.com` (#985), `flashscore.fr` (#1635), `mundodeportivo.com` (#1322), cũng cần xem lại.
- `local/doh.txt` khớp `cloudflare-dns.com` và `dns.google`. Đây là chặn đúng chủ đích.
- `never_block.txt` loại 4955 entry của URLhaus khi chuẩn hóa (ví dụ `github.com`; `eval_fp.md` và `feeds_stats.json` hiện tại). Với UT1, lần `make feeds` 22:23:40 loại 13 entry (games 5, social_networks 2, phishing 6), ví dụ `.play.google.com`, `.events.teams.microsoft.com`; số này lấy từ bản `eval_fp.md` 23:16:41, nay đã bị ghi đè.

## 7. Capture gói tin

Sinh bằng `scripts/capture.py` ngày 16/12 (`captures/*.md`), sniffer chung network namespace với Squid. Hướng dẫn mở và giải mã: [wireshark.md](wireshark.md). Tóm tắt tshark đã chạy thật nằm trong `captures/<name>.tshark.txt`.

| Capture | Tạo lúc / thời lượng | Request | Display filter gợi ý | Chứng minh |
|---|---|---|---|---|
| `http-demo` | 23:28:01, 5 s | alice `GET http://allowed.lab.test/capture/http-demo/` | `http`, `icap` | HTTP đọc được toàn bộ URL và nội dung qua 3 chặng (client↔squid:3128, squid↔testweb:80, squid↔icap:1344). Response 200 được gửi RESPMOD và c-icap trả `204 Unmodified` (frame 35) |
| `splice-demo` | 23:28:47, 5 s | alice `https://allowed.lab.test/capture/splice-demo/`, `TLS_MODE=splice` | `http.request.method == "CONNECT"`, `tls.handshake.extensions_server_name` | Proxy chỉ thấy `CONNECT allowed.lab.test:443` và SNI. Cert ở cả hai chặng do `NT140 Lab Public Root CA` ký (frame 14, 16). Không có lưu lượng ICAP. GET chỉ đọc được khi nạp key **client** |
| `bump-demo` | 23:29:32, 5 s | alice cùng URL, `TLS_MODE=bump` | `tls.handshake.type == 11`, `ip.addr == 172.30.0.50 && tcp.port == 443`, `icap` | Hai phiên TLS tách biệt. Cert phía client do `NT140 SWG Proxy CA` ký (frame 20). Nội dung sau giải mã được gửi RESPMOD (frame 35) và ICAP trả `204 Unmodified` (frame 38). Key Squid không giải mã được chặng upstream TLS 1.3 |
| `icap-demo` | 23:30:11, 5 s | alice `GET http://downloads.lab.test/files/clean.pdf` | `icap` | **Chỉ bắt được lượt revalidation:** testweb trả `304 Not Modified` (frame 15), Squid gửi RESPMOD bọc 304 (frame 24), ICAP `204 Unmodified` (frame 25), client nhận 200 từ cache. Capture này **không** chứng minh quét nội dung |
| `icap-eicar` | 23:31:17, 25 s (capture thủ công) | alice `GET http://downloads.lab.test/files/eicar.com` | `icap`, `http.response.code == 403` | **Bằng chứng quét thật:** RESPMOD có `X-Authenticated-User: alice`, `X-Client-IP: 10.10.0.101`; ICAP trả `X-Infection-Found: ... Threat=Eicar-Test-Signature;` (frame 21) và trang `403 Forbidden` (frame 22); client nhận 403 với `Via: ICAP/1.0 ... (C-ICAP/0.5.10 Antivirus service )` (frame 30) |

- Mọi capture đều ghi `original mode restored: selective; temporary upstream TLS 1.2: False`. Tức là capture không đổi TLS mặc định. Vì vậy chặng upstream của `bump-demo` là TLS 1.3 và key Squid không giải mã được (verify-log 07/11).
- File key (`*.keys`) và pcap chứa bí mật phiên và credential lab. Không commit (CLAUDE.md §7).
- **Ảnh Wireshark: TODO (người chụp).** DoD TLS-6 cần ảnh thật chụp từ pcap ([wireshark.md](wireshark.md), bước 4). Tóm tắt tcpdump/tshark không thay thế ảnh.

## 8. Việc còn lại

| Việc | Người | Ghi chú |
|---|---|---|
| Chạy `make test`, `make bench`, `make summary`, `make eval-fp` trên amd64 và điền các ô `TODO amd64` | TV2/TV3 | Plan §5.9: 17/12 |
| Nhóm quyết định 5 host URLhaus khớp Tranco top 10k (`discord.com`, `gitlab.com`, `mega.nz`, `codeberg.org`, `gofile.io`, mục 6.2) có thêm vào `never_block.txt` hay không | Cả nhóm | Quyết định policy, không tự sửa |
| Chụp ảnh Wireshark và ảnh trang chặn vào các chỗ "Ảnh: TODO" | TV1 chụp ảnh Wireshark (`progress.md`, track INF/POL, việc 3; TLS-6 thuộc track TV2), người phụ trách scenario chụp trang chặn | |
| Nghiệm thu dashboard 7890/7891, lưu bằng chứng | TV3 | Chưa có trong `results/` |
| Quyết định về open-questions #1 (fail-open làm bẩn cache) | Cả nhóm | Vẫn Mở |
| THR-9 (`AlertEncrypted yes`, đo lại T5.4) | TV3 | Stretch, chưa làm |
| Nếu cần nguồn cho số liệu OpenPhish/UT1 ở mục 6.1 (bản `feeds_stats.json` 22:23:40 đã bị ghi đè): chạy lại `make feeds`, cập nhật bảng, chép `feeds_stats.json` và `eval_fp.md` vào thư mục kết quả chốt. Lưu ý: `make feeds` có thể đổi feed, khi đó phải chạy lại test chốt | TV1/TV3 | Mục 6.1. Riêng URLhaus đã có nguồn trong `results/20261216-235441/feeds_stats.json` |
| Chép `results/eval_fp.md` (23:55:54) vào `results/20261216-235441/` để không bị ghi đè ở lần `make test`/`make eval-fp` kế tiếp | TV1 | Mục 6.2 |
| Rà soát file này trước khi commit | 1 thành viên | Plan §5.9 |
