# NGUỒN

Bài tập Guesing Game 2 lấy từ trang web picoCTF nay là **CyLab Security Academy -** Đây là nền tảng đào tạo an toàn thông tin uy tín do **Đại học Carnegie Mellon (CMU)** phát triển

Link: [CyLab Security Academy - Challenge Library](https://learn.cylabacademy.org/library?page=1&search=Guessing+Game+2)

# LÝ DO LỰA CHỌN

1. Bài lab này có thể biên dịch ra kiến trúc 32-bit quen thuộc 
2. Là một bài lab đủ cả 3 lỗi phối hợp (Format String + Buffer Overflow + Return-to-libc)
3. Được bật các cờ bảo vệ chặt chẽ sát với thực tế, tăng độ khó

# CẤU TRÚC:

1. `guessing-game-2-vuln.c` - Mã nguồn
2. `guessing-game-2-Makefile.share` - Cấu hình biên dịch
3. `guessing-game-2-vuln`  - File nhị phân dùng để đọc mã máy → Mọi người cùng chung một chuẩn để dễ theo dõi
4. `guessing-game-2-libc.so.6`|`guessing-game-2-ld-linux.so.2`- Thư viện chuẩn C