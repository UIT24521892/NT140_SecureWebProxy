# Open questions

Ghi các câu hỏi về ngữ nghĩa policy hoặc phạm vi mà spec chưa trả lời, và các blocker liên quan tới track khác.
- Chỉ thêm dòng mới. Khi đã có trả lời thì cập nhật cột “Trạng thái”.

| # | Ngày | Người hỏi | Câu hỏi | Giả định tạm thời | Trạng thái / trả lời |
|---|---|---|---|---|---|
| 1 | 2026-11-11 | Claude (THR-4) | Fail-open (`ICAP_BYPASS=on`, icap dừng) cho EICAR đi qua và Squid **cache** luôn object đó; request sau tới cùng URL nhận `TCP_MEM_HIT/200` mà không qua ICAP, dù đã đặt lại `bypass=0` (quan sát trên arm64; lúc đó icap đang dừng, nếu có gọi ICAP thì phải ra 500). Có cần cấm cache khi bypass, hoặc xóa cache sau T5.13 không? | T5.13 dùng URL có query `?failopen=<runid>` để không làm bẩn cache cho T5.1 ở lần chạy sau. Hành vi này nên được nêu trong báo cáo như một rủi ro của fail-open | Mở |
| 2 | 2026-11-11 | Claude (POL-3/POL-6) | T1.5/T4.3 ở guest có log `TCP_DENIED/200` gắn `social`/`phishing`. Squid bump để gửi trang chặn và guest thấy lỗi xác minh chứng chỉ. Xem [điều tra T1.5/T4.3](t15-findings.md) | A: giữ cấu hình, yêu cầu `TLS_ERROR` [L] và kiểm đúng CONNECT bị deny theo test ID | Đã cập nhật spec và runner. Chờ nghiệm thu lab |
| 3 | 2026-11-12 | Claude/TV3 (THR-3, THR-7) | §10.2 cần số lần ICAP phát hiện virus. Trường 14 ghi thời gian adaptation | Thêm trường 17 `X-Infection-Found` từ ICAP. Log cũ hiển thị n/a | Đã triển khai. Chờ parse trên Squid và xác nhận bằng S5 |
