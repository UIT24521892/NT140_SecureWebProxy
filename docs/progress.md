# Progress: trạng thái hiện tại

> File này được import vào `CLAUDE.md`, nên được nạp ở mọi phiên Claude Code.
> - Giữ toàn file **≤ 100 dòng**.
> - **Ghi đè** trạng thái hiện tại, không viết nhật ký. Lịch sử xem bằng `git log`.
> - Mỗi track chỉ sửa section của mình. Section “Chung” do TV1 cập nhật.

**Milestone hiện tại:** M1 đạt trên arm64; đang chạy nước rút M6 (nộp 20/12, lịch ở plan §5.9 "Điều chỉnh ngày 16/12"). `make test` đầy đủ arm64 16/12: 89 case, 0 FAIL, 0 SKIP. Còn toàn bộ amd64.
**Cập nhật lần cuối:** 2026-12-16 (khuya), Claude/TV1 trên `feat/thr-7`: xong test đầy đủ, bench, capture, summary trên arm64; DOC-1/DOC-3 đã soạn và Fable duyệt, chưa commit.

## Chung
- Môi trường: TV1 dùng Docker Desktop trên Mac M2 (arm64). Hướng dẫn chạy ở `README.md`; phần Windows/Linux chưa ai xác nhận.
- `main` có INF-1..3, POL-1..6, TLS-1..7/9, THR-2..4, DOC-2 (PR #1–#9 đã merge).
- Bản ghép THR-5/6/7 + sửa feed FATAL đã commit `e27a1ee` và push lên `feat/thr-7` (PR #10). Đã thêm 2 bản sửa review (`3b9c487`, `9dff89c`). Chờ TV3 review, nghiệm thu amd64 (17/12) và nhóm duyệt spec.
- Câu hỏi mở #1: fail-open làm bẩn cache (đề xuất: ghi là giới hạn, không sửa). #2: phương án A, T1.5/T4.3 đạt `PASS (limitation)` trên arm64. #3: có bằng chứng virus trong `results/20261216-235441/log_summary.md` (49), có thể đóng.
- `squid -k parse`: 0 ERROR/FATAL/WARNING sau khi URLhaus chạy được (Auth-Key trong `.env`, tài khoản abuse.ch đã xác nhận email): malware 1090, threat_ips 6352.
- `results/feeds_stats.json` của `make feeds` 22:23 bị ghi đè khi chạy `--only urlhaus` (script ghi lại toàn bộ file; báo TV3). Chạy lại `make feeds` đầy đủ khi cần số liệu từng nguồn.

## Track INF/POL (TV1, arm64)
- Xong trên `main`: INF-1..3, POL-1..6 (PR #1, #4, #7, #8). T1.5/T4.3 đạt theo phương án A (P0 16/12).
- Thứ tự việc còn lại (chốt 16/12): **làm hết task chặn việc nộp trước**, sau đó mới tới cải tiến.
  1. Xong 16/12 (arm64): `make test` đầy đủ, `make bench` (`results/bench/20261216-232159-1ca32a`), 5 capture trong `captures/`, dashboard 7890/7891, `make summary`, URLhaus. Đã soạn `docs/architecture.md`, `policy-matrix.md`, `demo-runbook.md`, `scenarios.md`, `report/outline.md` (Fable duyệt: đạt sau sửa); chờ commit. Runbook chưa tập.
  2. 17/12: PR #10 trên amd64 (TV2/TV3), slide. Chờ TV3 review (`scenarios.md`, `outline.md` thuộc track THR), nhóm duyệt spec §12.2. Báo TV2: `s08_selective.py:20` `SUPPORT_CASES` T1.5 còn mong `BLOCK`.
  3. Ảnh Wireshark (TV1 tự chụp), báo cáo cuối, video, gói bằng chứng. `slide/` không commit.
  4. 18/12 tối: đóng băng code.
  5. Cải tiến demo, chỉ khi 1–4 xong: INF-7 (Firefox host, site thật; domain cờ bạc thật ghi đè DNS bằng `extra_hosts` về testweb, capture chứng minh 0 DNS/kết nối ra ngoài), INF-8 (`guest-browser` trong `lan_guest`). Xem plan §6.1.
- Blocker: amd64 và review PR #10.

## Track TLS (TV2, amd64)
- Đã merge PR #3: TLS-1/2/3/4/5/6/7/9, DOC-2. TLS-8 (stretch) chưa làm.
- Gác cổng arm64 (Claude, 11/11): unit test `tests/tls` 9 OK; 3 mode đổi được; `scripts/test_tls.py` 18/25 giống amd64. Sau khi ghép POL: S7 8/8, S8 9/9, S9 8/8 qua runner chung.
- 17/12, nghiệm thu amd64 (Claude trên máy TV2, Windows 11 x86_64, Docker Desktop + WSL2), clone sạch:
  - PR #10 `c3a9858`: `run_all.py` **89 case: 75 PASS, 13 [L], 0 FAIL, 1 SKIP (T4.6, thiếu Auth-Key)** (`results/20261217-134034`). S7 6+2[L], S8 8+1[L], S9 8/8.
  - PR #11 `ea81d0b`: `run_all.py --priority P0` **63 case: 52 PASS, 11 [L], 0 FAIL, 0 SKIP** (`results/20261217-145014`). `check_inf7.py` chưa chạy (cần tshark trên host).
  - TLS-7: `bench.py` B1–B8 16/16 PASS (`results/bench/20261217-150645-527a42`). Số đo amd64 chậm hơn arm64 khoảng 2,3–3× ở mọi ô, kể cả B1/B5 không qua Squid: do máy, không phải do lab. Tỉ lệ overhead giống arm64; đã điền cột amd64 ở `scenarios.md` §4.
  - TLS-4 (nhánh `tls/TLS-4-t15-support-case`): T1.5 trong `s08_selective.py` `SUPPORT_CASES` theo phương án A; `test_tls.py` kiểm `fields` và chờ Squid sau `worktime()`.
- Windows cần làm khác (verify-log 17/12): ép LF, sinh cert và tải UT1 trong WSL, chạy runner trong WSL sau khi `chmod 644` log trong container. Healthcheck squid quá 5s khi đã nạp UT1 (báo TV1).
- Còn lại: nguyên nhân Roblox timeout (nếu còn thời gian). TLS-8 không ưu tiên.
- Blocker: —

## Track THR (TV3, amd64)
- THR-5/8: cập nhật feed theo từng nguồn, giữ bản tốt khi nguồn lỗi, dùng dryrun cho S3 và đánh giá Tranco offline. Thiếu Auth-Key thì URLhaus giữ bản cũ, T4.6 có thể SKIP.
- THR-6: ghép S4 và S11. T1.5/T4.3 kiểm TLS_ERROR [L] và log chặn đúng policy. S11 kiểm từng seed và che credential khi báo lỗi.
- THR-7: dashboard 7890/7891. Summary đọc verdict ICAP ở trường 17, hỗ trợ log 16 trường, tách forced bump và tính revalidation trong mẫu số cache.
- Sửa 05/12 (TV1/Claude, file của THR-5, cần TV3 review): bản ghép bỏ khử trùng chéo file nên `make feeds` làm Squid FATAL (OpenPhish `x` + UT1 `.x` cùng ACL). Đã khôi phục theo `ACL_FILES`/`COVERERS`, dựng lại từ `feeds/raw.d/`, chặn trước khi ghi nếu xung đột ở `local/`, rollback khi parse lỗi; test `tests/lib/test_update_feeds.py`. Xem verify-log 05/12. Spec §12.2 còn ghi "trong cùng file": cần nhóm duyệt sửa.
- Sửa 16/12 (trên `feat/thr-7`, PR #10, cần TV3 review): xung đột feed-vs-feed trong `update_feeds.py` chỉ giữ lại file liên quan, không chặn mọi nguồn; `probe_sample` bỏ host đã khớp ACL đứng trước (`tests/lib/sample_filter.py`). Mô tả PR #10 đã sửa theo plan §4.1.
- Còn nghiệm thu: dashboard real-time, benchmark B1–B8, mọi thứ trên amd64. DOC-3 ngoài phạm vi.

## Kết quả test gần nhất
| Ngày | Arch | Lệnh | Kết quả |
|---|---|---|---|
| 2026-12-17 | amd64 | clone sạch PR #10; `update_feeds.py` (WSL); `run_all.py`; PR #11 `run_all.py --priority P0`; `bench.py` | PR #10: **89 case: 75 PASS, 13 [L], 0 FAIL, 1 SKIP (T4.6)**. PR #11 P0: 63 case, 0 FAIL. Bench B1–B8 16/16 PASS. Feed: openphish ok, UT1 4/5 ok (`ut1:malware` lỗi như arm64), urlhaus SKIP |
| 2026-12-16 | arm64 | `update_feeds.py --only urlhaus`; `make test`; `make summary` | urlhaus ok 1090 domain + 6352 IP, parse 0 WARNING. **89 case: 76 PASS, 13 [L], 0 FAIL, 0 SKIP** (`results/20261216-235441`, chốt arm64). Summary 2090 request, virus 49 |
| 2026-12-16 | arm64 | `make test` (chưa có URLhaus); `make bench`; 5 capture | 89: 75 PASS, 13 [L], 1 SKIP (T4.6) (`20261216-231531`). Bench B1–B8 16/16 PASS |
| 2026-12-16 | arm64 | `make up`; `make feeds`; `make test S=S3/S4`; `make test P=P0`; `make lint`; `unittest discover -s tests/lib` | Feed: ut1:malware error (archive không có member `malware/domains`), urlhaus SKIP, parse 0 ERROR/FATAL. S3 4/4; S4 5 + 2 [L] + 1 SKIP (T4.6). P0 63: 52 PASS, 11 [L], 0 FAIL. Lint đạt; `tests/lib` 44 OK |
| 2026-12-05 | arm64 | `make up`; `make feeds`; restart squid; `make test S=S3/S4/S5/S11`; `make test P=P0`; `make lint`; `unittest discover -s tests/lib` | S3 4/4, S4 5 PASS + 2 [L] + 1 SKIP (T4.6, thiếu Auth-Key), S5 8 + 5 [L], S11 3/3. P0 63 case: 52 PASS, 11 PASS (limitation), 0 FAIL, 0 SKIP. Lint đạt; `tests/lib` 32 OK |
| 2026-12-04 | offline | `python3 -m unittest discover -s tests/lib`; `python3 tests/tls/test_probe.py`; `python3 tests/tls/test_pki.py`; `python3 tests/run_all.py --list --priority P0` | 32 test offline PASS. Runner liệt kê 63 case P0. Log 600 dòng đọc được 444 request và 30 forced bump. `test_testweb` cần CA và mạng Docker của lab |
| 2026-11-11 | arm64 | `make init`; `make up`; `make test`; `make test P=P0`; `squid -k parse`; `make lint` | 74 case: 63 PASS, 10 PASS (limitation), 1 FAIL (T1.5), 0 SKIP. Lint đạt (16 `.sh`, 24 `.py`) |
| 2026-11-09 | amd64 | PR #3 trên clone sạch (TV2/Codex) | `scripts/test_tls.py` 18/25 trước khi có POL |
| 2026-11-09 | arm64 | POL-1: auth HTTP/HTTPS, log THR-3, cô lập mạng | 31/31 kiểm tra độc lập đạt |
