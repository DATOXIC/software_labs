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

    2. Kiểm tra NX + RELRO:

       - Lệnh: `readelf -l guessing-game-2-vuln | grep GNU_STACK` :
         - readelf là công cụ để đọc các thông tin mô tả file dạng ELF () của linux
         - Lệnh này để đọc phần Program Headers - là nơi chỉ dẫn cho OS phải đối xử với các đoạn trong file thực thi như thế nào
         - \-l (`--program-headers`): Hiển thị **Program Headers**
       - Kết quả:

       ```bash
       tophuongdat@DESKTOP-AJJM6D1:~/software_labs$ readelf -l guessing-game-2-vuln
       
       Elf file type is EXEC (Executable file)
       Entry point 0x80490d0
       There are 11 program headers, starting at offset 52
       
       Program Headers:
         Type           Offset   VirtAddr   PhysAddr   FileSiz MemSiz  Flg Align
         PHDR           0x000034 0x08048034 0x08048034 0x00160 0x00160 R   0x4
         INTERP         0x000194 0x08048194 0x08048194 0x00013 0x00013 R   0x1
             [Requesting program interpreter: /lib/ld-linux.so.2]
         LOAD           0x000000 0x08048000 0x08048000 0x0048c 0x0048c R   0x1000
         LOAD           0x001000 0x08049000 0x08049000 0x00478 0x00478 R E 0x1000
         LOAD           0x002000 0x0804a000 0x0804a000 0x00290 0x00290 R   0x1000
         LOAD           0x002ebc 0x0804bebc 0x0804bebc 0x0014c 0x00150 RW  0x1000
         DYNAMIC        0x002ec4 0x0804bec4 0x0804bec4 0x000f8 0x000f8 RW  0x4
         NOTE           0x0001a8 0x080481a8 0x080481a8 0x00044 0x00044 R   0x4
         GNU_EH_FRAME   0x0020d4 0x0804a0d4 0x0804a0d4 0x0005c 0x0005c R   0x4
         GNU_STACK      0x000000 0x00000000 0x00000000 0x00000 0x00000 RW  0x10
         GNU_RELRO      0x002ebc 0x0804bebc 0x0804bebc 0x00144 0x00144 R   0x1 
       
       ```

       - Giải thích:

         | Offset | VirtAddr | PhysAddr | FileSiz | MemSiz | Flg | Align |
         | --- | --- | --- | --- | --- | --- | --- |
         | Vị trí bắt đầu trong file (ổ cứng) | Địa chỉ ảo khi nạp vào RAM | Địa chỉ vật lý | Kích thước trên file | Kích thước trên RAM | Quyền trong RAM: | Độ căn lề bộ nhớ |

         - `LOAD`: Các đoạn được OS bê từ file lên RAM (tách riêng đoạn `R E` chứa mã lệnh và đoạn `RW` chứa dữ liệu → không có vùng nào vừa `W` vừa `E`,
         - `INTERP` **+** `DYNAMIC`: `INTERP` chỉ định trình nạp động (`/lib/ld-linux.so.2`), còn `DYNAMIC` chứa danh sách thư viện cần nạp và các cờ liên kết.
         - `GNU_STACK`: Báo cho OS cấp quyền cho vùng **Stack**. Ở đây là `RW` (không có `E`) → **NX đang BẬT** (cấm chạy mã lệnh trên Stack).
         - `GNU_RELRO`: Khoanh vùng các bảng liên kết/con trỏ nhạy cảm (`.init_array`, `.fini_array`, `.dynamic`, `.got`) để khóa thành **Chỉ đọc** sau khi nạp xong thư viện → **RELRO đang BẬT**
         - `GNU_EH_FRAME`: Chứa thông tin phục vụ xử lý ngoại lệ (Exception Handling) và truy vết ngăn xếp.
         - `NOTE`: Lưu thông tin ghi chú như phiên bản Kernel
         - `PHDR`: Là chính nó (Program Header) là cái đang được in ra

    3. Kiểm tra Stack Canary:

       - Lệnh: `readelf -sW guessing-game-2-vuln | grep stack_chk_fail`
         - \-s (—symbols): Xem tất cả tên và địa chỉ của các hàm, biến toàn cục.
         - \-W (—wide): In thêm thông tin để không bị viết tắt
         - Ta chỉ quan tâm tới việc có hàm`__stack_chk_fail` hay không để kết luận có Stack Cannary:
       - Kết quả:

       ```bash
       tophuongdat@DESKTOP-AJJM6D1:~/software_labs$ readelf -sW guessing-game-2-vuln | grep stack_chk_fail
            5: 00000000     0 FUNC    GLOBAL DEFAULT  UND __stack_chk_fail@GLIBC_2.4 (4)
           28: 00000000     0 FUNC    GLOBAL DEFAULT  UND __stack_chk_fail@GLIBC_2.4
           48: 08049450    20 FUNC    GLOBAL HIDDEN    13 __stack_chk_fail_local
       
       ```

       - Giải thích:
         - **Dòng 5 và dòng 28 —** `UND __stack_chk_fail@GLIBC_2.4`**:**
           - Trỏ tới hàm xử lý lỗi Stack Canary nằm trong thư viện ngoài `libc.so.6`. Nhãn `UND` cho biết hàm chưa có địa chỉ trong binary và sẽ được trình nạp động điền lúc chạy.
           - Xuất hiện 2 lần vì `readelf -sW` in cả bảng symbol động `.dynsym` ở dòng 5 và bảng symbol đầy đủ `.symtab` ở dòng 28.
         - **Dòng 48 —** `08049450 ... __stack_chk_fail_local`**:**
           - Là hàm bọc nội bộ dài 20 byte nằm tại địa chỉ `0x08049450` trong section `.text`, chỉ dùng nội bộ bên trong binary.
           - Trên kiến trúc 32-bit, các hàm gọi qua hàm bọc này để thiết lập thanh ghi `EBX` trỏ về bảng GOT, sau đó mới chuyển tiếp sang `__stack_chk_fail` của `libc`.

  - Kiểm tra ASLR:

    - Lệnh:
      - `cat /proc/sys/kernel/randomize_va_space` :
      - `readelf -h guessing-game-2-vuln | grep Type` :

  | Cơ chế | Trạng thái | Ý nghĩa chính |
  | --- | --- | --- |
  | Kiến trúc | `ELF 32-bit i386` | Con trỏ 4 byte, truyền tham số qua Stack |
  | PIE / ASLR | `No PIE` + `ASLR = 2` | Binary chính cố định; Stack, Heap, `libc` ngẫu nhiên |
  | NX | Bật (`RW`) | Không thực thi được mã trực tiếp trên Stack |
  | RELRO | Full RELRO | Bảng GOT chỉ đọc, không ghi đè được |
  | Stack Canary | Bật (`__stack_chk_fail`) | Phát hiện tràn bộ đệm tuyến tính trước khi thoát hàm |

# ĐỌC VÀ PHÂN TÍCH MÃ NGUỒN

## ĐỌC VÀ HIỂU FILE

- Đoạn code trung tâm:

```python
#define BUFSIZE 512

int do_stuff() {
	long ans = (get_random() % 4096) + 1;
	int res = 0;
	
	printf("What number would you like to guess?\n");
	char guess[BUFSIZE];
	fgets(guess, BUFSIZE, stdin);
	
	long g = atol(guess);
	if (!g) {
		printf("That's not a valid number!\n");
	} else {
		if (g == ans) {
			printf("Congrats! You win! Your prize is this print statement!\n\n");
			res = 1;
		} else {
			printf("Nope!\n\n");
		}
	}
	return res;
}

void win() {
	char winner[BUFSIZE];
	printf("New winner!\nName? ");
	gets(winner);
	printf("Congrats: ");
	printf(winner);
	printf("\n\n");
}
```

⇒ Ý đồ đoạn code:

1. Sinh ra một số ngẫu nhiên từ 1 - 4096 qua `(get_random() % 4096) + 1`
2. Đọc chuỗi ký tự người dùng nhập qua `fgets()`
3. Chuyển vừa nhập từ ASCII sang kiểu Long (32-bit)
4. So sánh với số ngẫu nhiên → Nếu đúng trả về res = 1

# TÌM LỖ HỖNG LOGIC

## 1. Hàm get_random()

```python
long get_random() 
{
	return rand;
}
```

```python
long ans = (get_random() % 4096) + 1
```

- **Nghi ngờ**: Trong hàm này đáng lẽ lập trình viên phải viết `return rand()` nhưng trong mã nguồn lại là `return rand` ⇒ Tức là thứ trả về là Address của hàm chứ không phải là kết quả số random ngay.

- **Suy luận**:

  - Ta biết chương trình có thực hiện Dynamic Linked Library nên thông thường OS sẽ tạo ra một bảng GOT (Global Offset Table) để lưu lại các địa chỉ chứa lệnh thực thi của các thư viện.

  - Ta biết chương trình này có kiến trúc No PIE và ASLR , tức là bản thân file thực thi (`*.text`**,** `.plt`**,** `.rodata`**, vị trí bảng** `.got`\*) đứng yên *còn **Stack, Heap và thư viện*** `libc.so.6` ***/*** `ld-linux.so.2` ***bị xáo trộn địa chỉ*** *ở mỗi lần chạy.*

  - Random ở đây không phải là random số mà là cái hàm get_random luôn trả về địa chỉ, mà cơ chế ASLR làm cho địa chỉ đại diện cho hàm rand() bị thay đổi nên giá trị trong ô GOT cũng thay đổi luôn nên thành ra hàm get_random luôn ra cho số khác mỗi lần chạy.

  - Kích thước 1 trang nhớ (memory page) trên x86 Linux là 212=4096 byte (`0x1000`).

    212=40962^{12} = 4096

  - ASLR luôn xáo trộn địa chỉ nền theo bội số của 4096, nên **12 bit cuối không bao giờ đổi**.

    40964096

  - Tác giả cố tình chọn đúng con số `% 4096` khớp khít với kích thước trang nhớ để phép toán `(get_random() % 4096) + 1` **triệt tiêu hoàn toàn phần ngẫu nhiên của ASLR** và luôn cho ra một hằng số cố định qua mọi lần chạy.

  ⇒ **Kết luận: Vị trí của ô GOT dành cho** `rand` **là cố định**, nhưng **giá trị nằm bên trong ô GOT đó (địa chỉ thực của** `rand()` **trong** `libc.so.6`**) lại thay đổi theo từng lần chạy** do ASLR.

## 2. Hàm win()

```python
void win() {
	char winner[BUFSIZE];
	printf("New winner!\nName? ");
	gets(winner);
	printf("Congrats: ");
	printf(winner);
	printf("\n\n");
}
```

- **Nghi ngờ:**

  - Trong hàm này mảng `winner`chỉ được cấp 512 bytes nhưng hàm `gets()` lại không giới hạn độ dài từ `stdin()`
  - Hàm printf() hiện tại truyền thẳng biến winner làm tham số đầu tiên thay vì viết `printf("%s", winner)`

- Suy luận:

  - Ta có thể lợi dụng `gets()` để thực hiện Buffer-Overflow để chạm tới Return Address nhưng ta đã biết kiến trúc của chương trình này có **Stack Canary**, **NX** chặn đứng.
  - Ta cũng có thể lợi dụng `printf()` để thực hiện Format-string Vuln để đọc và làm lỗ đại chỉ nhạy cảm nhưng ASLR luôn thực hiện xáo trộn địa chỉ.
  - Nhưng ta thấy rằng trong hàm `main()` có một vòng lặp vô hạn `while(1)`.

  ```python
  while (1) 
  {
  		res = do_stuff();
  		if (res) 
  		{
  			win();
  		}
  		
  	}
  
  ```

⇒ Kết luận: Ta có thể kết hợp cả 3 `while(1)` **+** `printf(winner)` **+** `gets(winner)` để có thể bypass được kiến trúc phòng thủ của chương trình.

# KỊCH BẢN TẤN CÔNG

- **Giai đoạn 1 (**`get_random()` **+** `% 4096`**) — Mở cửa vào** `win()`**:**
  - Trong `main()`, nếu không vượt qua được phép so sánh `g == ans` ở `do_stuff()` thì hàm `win()` **không bao giờ được gọi**.
  - Vì vậy Giai đoạn 1 là điều kiện cần để chạm tới `win()`.
- **Giai đoạn 2 (**`while(1)` **+** `printf(winner)` **+** `gets(winner)`**) — Vô hiệu hóa các lớp bảo vệ trong** `win()`**:**
  - Chỉ khi đã vào được `win()`, hai lỗi `printf(winner)` và `gets(winner)` mới xuất hiện để tác động lên Stack Frame và các lớp bảo vệ (Canary, ASLR, NX).