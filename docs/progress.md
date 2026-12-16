# Progress: trạng thái hiện tại

> File này được import vào `CLAUDE.md`, nên được nạp ở mọi phiên Claude Code.
> - Giữ toàn file **≤ 100 dòng**.
> - **Ghi đè** trạng thái hiện tại, không viết nhật ký. Lịch sử xem bằng `git log`.
> - Mỗi track chỉ sửa section của mình. Section “Chung” do TV1 cập nhật.

**Milestone hiện tại:** M1 đã đạt trên arm64. Checkout ghép `feat/thr-7` đã nghiệm thu S3/S4/S5/S11 và P0 trên arm64; còn dashboard, benchmark và toàn bộ amd64.
**Cập nhật lần cuối:** 2026-12-16, Claude/TV1 trên `feat/thr-7`: sửa 2 lỗi do review PR #10 tìm ra, đã push lên PR #10.

## Chung
- Môi trường: TV1 dùng Docker Desktop trên Mac M2 (arm64). Hướng dẫn chạy ở `README.md`; phần Windows/Linux chưa ai xác nhận.
- `main` có INF-1..3, POL-1..6, TLS-1..7/9, THR-2..4, DOC-2 (PR #1–#9 đã merge).
- Bản ghép THR-5/6/7 + sửa feed FATAL đã commit `e27a1ee` và push lên `feat/thr-7` (PR #10). Chờ TV3 review và nghiệm thu amd64. Lab đang chạy từ checkout chính.
- Câu hỏi mở #1: fail-open làm bẩn cache. #2 đã chọn A và chờ nghiệm thu.
- `squid -k parse`: không ERROR/FATAL sau `make feeds` đầy đủ; 1 WARNING `empty ACL threat_ips` (OpenPhish hôm nay 0 IP, URLhaus thiếu Auth-Key).

## Track INF/POL (TV1, arm64)
- Xong trên `main`: INF-1, INF-2, INF-3.
- Xong trên nhánh làm việc, chưa commit, đã kiểm arm64:
  - POL-1: auth + nhóm (T1.8, T2.1, T2.2 PASS).
  - POL-2: `policy/lists/local/*.txt`, `conf.d/11-acl-lists.conf`, `13-acl-misc.conf` (đúng tên ACL spec §5.2).
  - POL-3: `40-access.conf` đúng thứ tự §5.4 (có `!dryrun` trước 2 rule `dst`), `41-reply-access.conf`, `70-errors.conf`, trang chặn sinh từ `errors/ERR_LAB.tmpl` + `reasons.tsv`.
  - POL-4: `scripts/set-worktime.sh`, `make worktime` (T2.4–T2.8 PASS).
  - POL-5: `50-cache.conf`, `templates/delay.conf.tmpl` (S10 4/4 PASS).
  - POL-6: `s01`, `s02`, `s06`, `s10`. S2 10/10, S6 8/8, S10 4/4, S1 7/8.
- Sửa dryrun: request `X-Lab-Dryrun` không còn gây tra DNS (verify-log 11/11); `conf.d/14-dryrun.conf` thuộc THR-5, tạo sớm.
- Bước tiếp: chạy lại T1.5/T4.3 theo A; DOC-1; nghiệm thu amd64; review/merge.
- Blocker: cần người chạy amd64 và review theo plan §4.

## Track TLS (TV2, amd64)
- Đã merge PR #3: TLS-1/2/3/4/5/6/7/9, DOC-2. TLS-8 (stretch) chưa làm.
- Gác cổng arm64 (Claude, 11/11): unit test `tests/tls` 9 OK; 3 mode đổi được; `scripts/test_tls.py` 18/25 giống amd64. Sau khi ghép POL: S7 8/8, S8 9/9, S9 8/8 qua runner chung.
- TLS-7: B7/B8 dùng TLS_MODE=bump và kiểm bằng chứng TLS/ICAP. Các mẫu cũ lưu ở worktree dùng để đối chiếu. Cần chạy lại benchmark đủ B1–B8 với cache và ICAP.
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
| 2026-12-16 | arm64 | `make up`; `make feeds`; `make test S=S3/S4`; `make test P=P0`; `make lint`; `unittest discover -s tests/lib` | Feed: ut1:malware error (archive không có member `malware/domains`), urlhaus SKIP, parse 0 ERROR/FATAL. S3 4/4; S4 5 + 2 [L] + 1 SKIP (T4.6). P0 63: 52 PASS, 11 [L], 0 FAIL. Lint đạt; `tests/lib` 44 OK |
| 2026-12-05 | arm64 | `make up`; `make feeds`; restart squid; `make test S=S3/S4/S5/S11`; `make test P=P0`; `make lint`; `unittest discover -s tests/lib` | S3 4/4, S4 5 PASS + 2 [L] + 1 SKIP (T4.6, thiếu Auth-Key), S5 8 + 5 [L], S11 3/3. P0 63 case: 52 PASS, 11 PASS (limitation), 0 FAIL, 0 SKIP. Lint đạt; `tests/lib` 32 OK |
| 2026-12-04 | offline | `python3 -m unittest discover -s tests/lib`; `python3 tests/tls/test_probe.py`; `python3 tests/tls/test_pki.py`; `python3 tests/run_all.py --list --priority P0` | 32 test offline PASS. Runner liệt kê 63 case P0. Log 600 dòng đọc được 444 request và 30 forced bump. `test_testweb` cần CA và mạng Docker của lab |
| 2026-11-11 | arm64 | `make init`; `make up`; `make test`; `make test P=P0`; `squid -k parse`; `make lint` | 74 case: 63 PASS, 10 PASS (limitation), 1 FAIL (T1.5), 0 SKIP. Lint đạt (16 `.sh`, 24 `.py`) |
| 2026-11-09 | amd64 | PR #3 trên clone sạch (TV2/Codex) | `scripts/test_tls.py` 18/25 trước khi có POL |
| 2026-11-09 | arm64 | POL-1: auth HTTP/HTTPS, log THR-3, cô lập mạng | 31/31 kiểm tra độc lập đạt |
