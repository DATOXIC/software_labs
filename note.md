# CHAIN-OF-THOUGHT

## KIỂM TRA FILE

- Trong thực tế ta không được cung cấp Makefile để có thể biết file mã nguồn có các cờ bảo vệ nào. Nhưng nếu có Makefile ta cũng không được tin tuyệt đối vào nó và dễ bị đánh lừa

- Chuẩn nghiệp vụ:

  - Kiểm tra file nhị phân

    1. Xác định kiến trúc & thông tin tổng quan:

       - Lệnh `file guessing-game-2-vuln` : Là công cụ chuẩn Linux để xác định dạng và bản chất thực của một tập tin
       - Kết quả:

       ```bash
       tophuongdat@DESKTOP-AJJM6D1:~/software_labs$ file guessing-game-2-vuln
       guessing-game-2-vuln: ELF 32-bit LSB executable, Intel i386, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux.so.2, BuildID[sha1]=e6f790c46aab97c346bc8edb1d04a303ba2eeba0, for GNU/Linux 3.2.0, not stripped
       
       ```

       - Giải thích:
         - `ELF 32-bit` **/** `Intel i386`: Chương trình chạy trên Linux 32-bit
         - `LSB`: Lưu dữ liệu kiểu Little-Endian
         - `executable`: Vùng .text trong RAM được cố định
         - `version 1 (SYSV)`: Dùng chuẩn đóng gói ELF mặc định của Unix/Linux.
         - `dynamically linked`: Không nhúng sẵn thư viện C vào trong file, mà khi chạy mới gọi thư viện bên ngoài.
         - `interpreter /lib/ld-linux.so.2`: Chạy file này trước hàm main()
         - `BuildID[sha1]=...`: Finger Print của file.
         - `for GNU/Linux 3.2.0`: Yêu cầu nhân Linux từ bản 3.2.0 trở lên mới chạy được.
         - `not stripped`: Vẫn giữ nguyên tên nguyên bản do Dev đặt trong file nhị phân

    2. Kiểm tra NX:

       - Lệnh: `readelf -lW guessing-game-2-vuln | grep GNU_STACK` :

    3. Kiểm tra RELRO

    4. Kiểm tra Stack Canary

  - Kiểm tra cấu hình OS

    1. Kiểm tra ASLR
    2. Kiểm tra thư viện phụ thuộc (ldd):