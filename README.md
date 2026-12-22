# BÁO CÁO PHÂN TÍCH

- **Bản web tương tác (khuyên đọc):** [Báo cáo Khai thác — Guessing Game 2](https://datoxic.github.io/software_labs/) *(có sơ đồ minh họa, từ điển thuật ngữ và thu gọn theo từng pha)*
- **Bản Markdown gốc:** [`report.md`](./report.md)

# NGUỒN

Bài tập Guesing Game 2 lấy từ trang web picoCTF nay là **CyLab Security Academy -** Đây là nền tảng đào tạo an toàn thông tin uy tín do **Đại học Carnegie Mellon (CMU)** phát triển

Link: [CyLab Security Academy - Challenge Library](https://learn.cylabacademy.org/library?page=1&search=Guessing+Game+2)

# LÝ DO LỰA CHỌN

1. Bài lab này có thể biên dịch ra kiến trúc 32-bit quen thuộc
2. Là một bài lab đủ cả 3 lỗi phối hợp (Format String + Buffer Overflow + Return-to-libc)
3. Được bật các cờ bảo vệ chặt chẽ sát với thực tế, tăng độ khó

# CẤU TRÚC

1. `guessing-game-2-vuln.c` - Mã nguồn
2. `guessing-game-2-Makefile.share` - Cấu hình biên dịch gốc của đề bài
3. `guessing-game-2-vuln` - File nhị phân 32-bit dùng để phân tích
4. `guessing-game-2-libc.so.6` | `guessing-game-2-ld-linux.so.2` - Bộ thư viện chuẩn C đi kèm đề bài
5. `libc.so.6` - Symlink trỏ tới `guessing-game-2-libc.so.6`
6. `exploit.py` - Script khai thác hoàn chỉnh
7. `Makefile` - Tự động thiết lập môi trường ảo (`.venv`) và chạy script
8. `report.md` - Báo cáo phân tích chi tiết
9. `docs/` - Phiên bản web tĩnh của báo cáo (host trên GitHub Pages)

# CÁCH CHẠY

> Yêu cầu: **Linux hoặc WSL** có cài sẵn `python3`, `python3-venv` và `make`.

1. **Cài đặt môi trường** (cấp quyền chạy, tạo symlink `libc.so.6`, tạo `.venv` và cài `pwntools`):

   ```bash
   make setup
   ```

2. **Chạy khai thác:**

   ```bash
   make run
   ```

3. **Dọn môi trường ảo** (khi không cần nữa):

   ```bash
   make clean
   ```