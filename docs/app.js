const GLOSSARY = {
  stack: {
    term: "Stack (Ngăn xếp)",
    category: "Bộ nhớ",
    short: "Vùng nhớ tạm lưu biến cục bộ và địa chỉ quay về của mỗi hàm.",
    detail: "Stack hoạt động theo kiểu LIFO (vào sau ra trước). Mỗi lần một hàm được gọi, chương trình tạo một khung (stack frame) chứa biến cục bộ của hàm đó cùng các thanh ghi đã lưu và địa chỉ cần quay lại (return address) khi hàm chạy xong.",
    inLab: "Trong hàm win(), biến winner[512], Stack Canary, saved ebx, saved ebp và return address đều nằm liền kề nhau trên Stack.",
    refs: [{ label: "Pha 5", href: "#pha-5" }, { label: "Pha 8", href: "#pha-8" }]
  },
  retaddr: {
    term: "Return Address",
    category: "Luồng thực thi",
    short: "Địa chỉ lệnh kế tiếp mà CPU sẽ nhảy về sau khi hàm kết thúc.",
    detail: "Khi lệnh call gọi hàm con, CPU lưu lại địa chỉ câu lệnh ngay sau lệnh call ở ô [ebp + 4]. Khi hàm chạy tới lệnh ret, CPU lấy đúng giá trị đó làm địa chỉ nhảy tiếp theo. Nếu ghi đè được ô này, ta điều khiển được luồng chạy của chương trình.",
    inLab: "Mục tiêu cuối cùng là ghi đè return address của win() (ở byte 528) bằng địa chỉ của hàm system() trong libc.",
    refs: [{ label: "Pha 8", href: "#pha-8" }, { label: "Pha 9", href: "#pha-9" }]
  },
  bof: {
    term: "Buffer Overflow (Tràn bộ đệm)",
    category: "Lỗ hổng",
    short: "Ghi nhiều dữ liệu hơn kích thước vùng nhớ dự kiến, làm đè sang dữ liệu kế bên.",
    detail: "Nếu một mảng chỉ chứa tối đa 512 byte nhưng hàm nhập không kiểm tra độ dài, phần dư sẽ tràn sang các ô nhớ nằm sau mảng trên Stack — có thể làm hỏng Stack Canary, saved EBP và ghi đè cả return address.",
    inLab: "Hàm win() dùng gets(winner) không giới hạn độ dài, cho phép tràn 528 + 12 byte để dựng payload ret2libc.",
    refs: [{ label: "Pha 3", href: "#pha-3" }, { label: "Pha 8", href: "#pha-8" }]
  },
  canary: {
    term: "Stack Canary",
    category: "Cơ chế bảo vệ",
    short: "Con số bí mật đặt ngay trước return address để phát hiện tràn bộ đệm.",
    detail: "Ở đầu hàm, chương trình chép một giá trị ngẫu nhiên từ gs:0x14 đặt ngay giữa biến cục bộ và return address. Cuối hàm, nó so lại giá trị này; nếu bị thay đổi do tràn bộ đệm, chương trình gọi __stack_chk_fail và dừng ngay.",
    inLab: "Canary trên x86 luôn kết thúc bằng byte 0x00. Nhờ lỗi Format String (%135$x), ta đọc trộm được đúng giá trị Canary của tiến trình rồi điền lại khớp khi tràn bộ đệm.",
    refs: [{ label: "Pha 0", href: "#pha-0" }, { label: "Pha 5", href: "#pha-5" }]
  },
  nx: {
    term: "NX (No-eXecute)",
    category: "Cơ chế bảo vệ",
    short: "Đánh dấu Stack chỉ chứa dữ liệu, cấm CPU thực thi mã lệnh tại đó.",
    detail: "Trên file ELF, cờ GNU_STACK = RW (thiếu quyền E) yêu cầu kernel không cho chạy code nằm trên Stack. Cơ chế này chặn hoàn toàn kỹ thuật cũ là chèn trực tiếp shellcode vào buffer rồi nhảy tới đó.",
    inLab: "Vì NX đang bật, ta phải đổi sang kỹ thuật ret2libc: nhảy vào hàm system() hợp lệ có sẵn trong thư viện libc.",
    refs: [{ label: "Pha 0", href: "#pha-0" }, { label: "Pha 9", href: "#pha-9" }]
  },
  aslr: {
    term: "ASLR",
    category: "Cơ chế bảo vệ",
    short: "Xáo trộn ngẫu nhiên địa chỉ nạp Stack, Heap và thư viện mỗi lần chạy.",
    detail: "ASLR (Address Space Layout Randomization) khiến kẻ tấn công không thể ghi cứng địa chỉ RAM của hàm như system() vào payload. Tuy nhiên trên Linux, các thư viện luôn được nạp ở bội số kích thước trang nhớ (0x1000 = 4096 byte), nên 12 bit thấp của địa chỉ luôn giữ nguyên.",
    inLab: "ASLR = 2 làm libc_base thay đổi mỗi lần chạy, nhưng lại là nguyên nhân khiến get_random() % 4096 luôn ra số cố định -2623, đồng thời ta leak lại libc_base qua GOT.",
    refs: [{ label: "Pha 0", href: "#pha-0" }, { label: "Pha 2", href: "#pha-2" }, { label: "Pha 6", href: "#pha-6" }]
  },
  pie: {
    term: "PIE / No PIE",
    category: "Cơ chế bảo vệ",
    short: "Quyết định bản thân file chương trình có bị ASLR xáo trộn địa chỉ hay không.",
    detail: "Nếu PIE bật (file ELF có Type: DYN), địa chỉ code và bảng GOT của binary cũng bị đổi ngẫu nhiên. Với No PIE (Type: EXEC), toàn bộ các segment của file thực thi luôn nằm cố định tại 0x08048000 trở đi.",
    inLab: "Vì bài này tắt PIE, địa chỉ ô GOT của hàm rand luôn cố định ở 0x0804bff8 — giúp ta đặt thẳng vào payload để leak địa chỉ thật trong libc.",
    refs: [{ label: "Pha 0", href: "#pha-0" }, { label: "Pha 6", href: "#pha-6" }]
  },
  got: {
    term: "GOT (Global Offset Table)",
    category: "ELF / Liên kết động",
    short: "Bảng tra cứu lưu địa chỉ RAM thật của các hàm/biến nằm trong thư viện ngoài.",
    detail: "Vì chương trình liên kết động (dynamically linked) và địa chỉ libc bị ASLR xáo trộn, file binary chứa một bảng GOT để trình nạp động điền địa chỉ thật lúc chạy. Khi No PIE, vị trí từng ô GOT là cố định — chỉ nội dung bên trong đổi theo ASLR.",
    inLab: "Ô GOT của rand nằm cố định tại 0x0804bff8. Ta dùng %7$s đọc giá trị thật tại ô đó để suy ngược ra libc_base.",
    refs: [{ label: "Pha 0", href: "#pha-0" }, { label: "Pha 6", href: "#pha-6" }]
  },
  relro: {
    term: "RELRO / Full RELRO",
    category: "Cơ chế bảo vệ",
    short: "Khóa bảng GOT thành chỉ đọc sau khi nạp xong địa chỉ thư viện.",
    detail: "Header GNU_RELRO kết hợp với cờ BIND_NOW (Full RELRO) buộc linker điền toàn bộ địa chỉ hàm ngay khi khởi động rồi chuyển GOT sang quyền chỉ đọc (R). Điều này chặn việc ghi đè GOT nhưng KHÔNG chặn việc đọc nội dung GOT.",
    inLab: "Full RELRO ngăn ta sửa GOT để đổi hướng hàm, nhưng ta vẫn đọc được ô GOT của rand để leak libc_base.",
    refs: [{ label: "Pha 0", href: "#pha-0" }, { label: "Pha 6", href: "#pha-6" }]
  },
  bindnow: {
    term: "BIND_NOW",
    category: "ELF / Liên kết động",
    short: "Cờ buộc linker điền toàn bộ địa chỉ thư viện ngay lúc khởi động.",
    detail: "Mặc định Linux có thể dùng lazy binding (chỉ điền địa chỉ hàm ở lần gọi đầu tiên). Khi có cờ BIND_NOW trong .dynamic, mọi hàm đều được giải quyết trước khi vào main() để có thể khóa cứng toàn bộ GOT (Full RELRO).",
    inLab: "Cùng với GNU_RELRO, cờ BIND_NOW xác nhận bài này bật Full RELRO.",
    refs: [{ label: "Pha 0", href: "#pha-0" }, { label: "Pha 6", href: "#pha-6" }]
  },
  fmtstr: {
    term: "Format String",
    category: "Lỗ hổng",
    short: "Truyền thẳng chuỗi người dùng nhập làm chuỗi định dạng cho printf().",
    detail: "Khi lập trình viên viết printf(winner) thay vì printf(\"%s\", winner), các ký hiệu như %x, %s, %135$x trong dữ liệu nhập sẽ bị printf hiểu là chỉ dẫn đọc dữ liệu từ Stack hoặc theo con trỏ trên bộ nhớ.",
    inLab: "Dùng %135$x để leak Canary (Pha 5) và p32(0x0804bff8) + %7$s để đọc địa chỉ thật của rand trong bảng GOT (Pha 6).",
    refs: [{ label: "Pha 3", href: "#pha-3" }, { label: "Pha 5", href: "#pha-5" }, { label: "Pha 6", href: "#pha-6" }]
  },
  ret2libc: {
    term: "ret2libc (Return-to-libc)",
    category: "Kỹ thuật khai thác",
    short: "Nhảy vào hàm hợp lệ có sẵn trong libc (như system) thay vì tự chèn shellcode.",
    detail: "Do NX chặn chạy mã trên Stack, kẻ tấn công ghi đè return address trỏ thẳng vào hàm system() của thư viện hệ thống, đồng thời xếp sẵn return address giả (exit()) và tham số (\"/bin/sh\") ngay sau đó trên Stack.",
    inLab: "Payload cuối đặt func_system ở byte 528, func_exit ở byte 532 và địa chỉ chuỗi \"/bin/sh\" ở byte 536.",
    refs: [{ label: "Pha 4", href: "#pha-4" }, { label: "Pha 9", href: "#pha-9" }]
  },
  offset: {
    term: "Offset (Độ lệch)",
    category: "Địa chỉ & Bộ nhớ",
    short: "Khoảng cách cố định từ địa chỉ gốc (libc_base) tới một hàm hoặc chuỗi.",
    detail: "Khi ASLR dời toàn bộ thư viện libc đi nơi khác trong RAM, mọi hàm bên trong bị dời cùng một lượng — nên khoảng cách từ đầu thư viện tới hàm đó luôn không đổi (chỉ phụ thuộc phiên bản file libc.so.6).",
    inLab: "Biết rand_offset = 0x405c0, sau khi leak được rand_runtime ta tính ngay libc_base = rand_runtime - 0x405c0.",
    refs: [{ label: "Pha 2", href: "#pha-2" }, { label: "Pha 7", href: "#pha-7" }]
  },
  littleendian: {
    term: "Little-Endian (LSB)",
    category: "Kiến trúc x86",
    short: "Thứ tự lưu byte ngược: byte nhỏ nhất nằm ở địa chỉ thấp nhất.",
    detail: "Trên CPU Intel i386 (32-bit), giá trị 0x0804bff8 được lưu trong RAM thành 4 byte theo thứ tự: f8 bf 04 08. Vì vậy khi gửi địa chỉ thô vào payload, ta phải đảo thứ tự byte cho đúng.",
    inLab: "Hàm p32(0x0804bff8) trong pwntools tự chuyển số đó thành chuỗi byte b\"\\xf8\\xbf\\x04\\x08\".",
    refs: [{ label: "Pha 0", href: "#pha-0" }, { label: "Pha 6", href: "#pha-6" }]
  },
  globdat: {
    term: "R_386_GLOB_DAT",
    category: "ELF / Liên kết động",
    short: "Kiểu relocation được điền địa chỉ thật ngay lúc nạp chương trình.",
    detail: "Khác với R_386_JUMP_SLOT (dùng cho hàm gọi qua PLT, thường resolve lười ở lần gọi đầu), R_386_GLOB_DAT dùng cho biến/hàm bị lấy địa chỉ trực tiếp nên luôn được điền sẵn trước cả main().",
    inLab: "Vì get_random() lấy địa chỉ của rand, ô GOT của rand thuộc loại R_386_GLOB_DAT — luôn chứa sẵn địa chỉ thật khi ta đọc.",
    refs: [{ label: "Pha 6", href: "#pha-6" }]
  },
  pwntools: {
    term: "pwntools (p32 / u32)",
    category: "Công cụ",
    short: "Thư viện Python hỗ trợ gửi/nhận byte thô khi tương tác với binary.",
    detail: "Vì nhiều địa chỉ bộ nhớ chứa byte không thể gõ từ bàn phím, pwntools giúp tự động hóa giao tiếp với tiến trình: p32(x) đóng gói số nguyên 32-bit thành 4 byte little-endian, u32(b) giải ngược lại thành số.",
    inLab: "Được dùng ở Pha 6 (gửi GOT_RAND) và trong file exploit.py hoàn chỉnh ở Pha 9.",
    refs: [{ label: "Pha 6", href: "#pha-6" }, { label: "Pha 9", href: "#pha-9" }]
  },
  procmaps: {
    term: "/proc/<pid>/maps",
    category: "Linux / Kiểm chứng",
    short: "File ảo liệt kê bản đồ địa chỉ bộ nhớ thực tế của tiến trình đang chạy.",
    detail: "Với mỗi chương trình đang chạy (mã tiến trình <pid>), Linux cung cấp /proc/<pid>/maps cho biết từng vùng nhớ và thư viện như libc.so.6 đang nằm chính xác từ địa chỉ nào đến địa chỉ nào trong RAM.",
    inLab: "Chỉ dùng trên máy local để làm đáp án chuẩn đối chiếu xem libc_base ta leak được ở Pha 6 có khớp 100% không.",
    refs: [{ label: "Pha 6", href: "#pha-6" }]
  },
  gs14: {
    term: "gs:0x14",
    category: "Kiến trúc x86",
    short: "Vùng nhớ đặc biệt lưu bản gốc Stack Canary của luồng hiện tại.",
    detail: "Trên Linux 32-bit, giá trị Stack Canary được lưu ở offset 0x14 trong thanh ghi phân đoạn gs. Hàm có bảo vệ sẽ chép nó xuống Stack ở đầu hàm và so lại ở cuối hàm trước khi ret.",
    inLab: "Trong disassembly của win(), giá trị gs:0x14 được chép vào [ebp-0xc] để canh gác buffer winner.",
    refs: [{ label: "Pha 5", href: "#pha-5" }, { label: "Pha 8", href: "#pha-8" }]
  }
};

// ===== Theme Toggle =====
const htmlEl = document.documentElement;
const themeBtn = document.getElementById("theme-toggle");
const savedTheme = localStorage.getItem("report-theme");
if (savedTheme === "dark") htmlEl.setAttribute("data-theme", "dark");

const ICON_SUN = '<svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>';
const ICON_MOON = '<svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

function updateThemeIcon() {
  const dark = htmlEl.getAttribute("data-theme") === "dark";
  themeBtn.innerHTML = dark ? ICON_SUN : ICON_MOON;
  themeBtn.title = dark ? "Chuyển sang chế độ sáng" : "Chuyển sang chế độ tối";
}
updateThemeIcon();

themeBtn.addEventListener("click", () => {
  const next = htmlEl.getAttribute("data-theme") === "dark" ? "light" : "dark";
  htmlEl.setAttribute("data-theme", next);
  localStorage.setItem("report-theme", next);
  updateThemeIcon();
});

// ===== Mobile Sidebar =====
const sidebar = document.getElementById("sidebar");
const menuBtn = document.getElementById("menu-toggle");
menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
sidebar.querySelectorAll("a").forEach((a) => {
  a.addEventListener("click", () => sidebar.classList.remove("open"));
});

// ===== Progressive Disclosure =====
const phases = Array.from(document.querySelectorAll(".phase[data-collapsible]"));
const toggleAllBtn = document.getElementById("toggle-all-btn");

function setPhaseExpanded(phase, expanded) {
  phase.classList.toggle("expanded", expanded);
  const btn = phase.querySelector(".detail-toggle");
  if (btn) {
    btn.setAttribute("aria-expanded", String(expanded));
    const lbl = btn.querySelector(".toggle-label");
    if (lbl) lbl.textContent = expanded ? "Thu gọn phân tích chi tiết" : "Xem phân tích chi tiết";
  }
}

function syncToggleAllLabel() {
  const allOpen = phases.length > 0 && phases.every((p) => p.classList.contains("expanded"));
  toggleAllBtn.dataset.state = allOpen ? "open" : "closed";
  toggleAllBtn.innerHTML = allOpen
    ? '<span class="btn-text-hide-sm">Thu gọn tất cả</span>'
    : '<span class="btn-text-hide-sm">Mở tất cả chi tiết</span>';
}

phases.forEach((phase) => {
  const btn = phase.querySelector(".detail-toggle");
  if (btn) {
    btn.addEventListener("click", () => {
      setPhaseExpanded(phase, !phase.classList.contains("expanded"));
      syncToggleAllLabel();
    });
  }
});

toggleAllBtn.addEventListener("click", () => {
  const expand = toggleAllBtn.dataset.state !== "open";
  phases.forEach((p) => setPhaseExpanded(p, expand));
  syncToggleAllLabel();
});

// ===== Scroll Spy & Reading Progress =====
const progressBar = document.getElementById("progress-bar");
const tocLinks = Array.from(document.querySelectorAll(".toc-link"));
const sections = tocLinks
  .map((link) => document.querySelector(link.getAttribute("href")))
  .filter(Boolean);

function onScroll() {
  const scrollTop = window.scrollY;
  const docHeight = document.documentElement.scrollHeight - window.innerHeight;
  const pct = docHeight > 0 ? Math.min(100, Math.max(0, (scrollTop / docHeight) * 100)) : 0;
  progressBar.style.width = `${pct}%`;

  let currentId = sections[0]?.id;
  for (const sec of sections) {
    if (sec.getBoundingClientRect().top <= 130) currentId = sec.id;
  }
  tocLinks.forEach((link) => {
    link.classList.toggle("active", link.getAttribute("href") === `#${currentId}`);
  });
}
window.addEventListener("scroll", onScroll, { passive: true });
onScroll();

// ===== Glossary Side Drawer =====
const drawer = document.getElementById("glossary-drawer");
const backdrop = document.getElementById("drawer-backdrop");
const drawerBody = document.getElementById("drawer-body");
const drawerTitle = document.getElementById("drawer-title");
const openGlossaryBtn = document.getElementById("open-glossary-btn");
const closeDrawerBtn = document.getElementById("drawer-close");

let activeTermKey = null;

function renderDrawer(selectedKey = null, query = "") {
  activeTermKey = selectedKey;
  drawerTitle.textContent = selectedKey && GLOSSARY[selectedKey]
    ? "Giải thích thuật ngữ"
    : "Từ điển thuật ngữ";

  let html = "";
  if (selectedKey && GLOSSARY[selectedKey]) {
    const t = GLOSSARY[selectedKey];
    const links = t.refs
      .map((r) => `<a class="btn" style="height:28px;font-size:12px" href="${r.href}" data-drawer-jump>${r.label} →</a>`)
      .join("");
    html += `
      <div class="drawer-term-card">
        <div class="term-cat">${t.category}</div>
        <h4>${t.term}</h4>
        <p>${t.detail}</p>
        <div class="drawer-sub">
          <strong>Trong bài lab này</strong>
          ${t.inLab}
        </div>
        <div class="drawer-links">${links}</div>
      </div>
      <div style="font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--text-soft);margin:16px 0 8px;">Tra cứu thuật ngữ khác</div>
    `;
  }

  html += `<input type="search" class="drawer-search" id="glossary-search" placeholder="Tìm thuật ngữ (vd: Canary, GOT, ASLR...)" value="${query.replace(/"/g, "&quot;")}" />`;
  html += `<div id="glossary-list"></div>`;
  drawerBody.innerHTML = html;

  const listEl = document.getElementById("glossary-list");
  const searchEl = document.getElementById("glossary-search");

  function renderList(filterText) {
    const q = filterText.trim().toLowerCase();
    const entries = Object.entries(GLOSSARY).filter(([, item]) => {
      if (!q) return true;
      return (
        item.term.toLowerCase().includes(q) ||
        item.short.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    });
    if (entries.length === 0) {
      listEl.innerHTML = `<p style="color:var(--text-soft);font-size:13px;">Không tìm thấy thuật ngữ phù hợp.</p>`;
      return;
    }
    listEl.innerHTML = entries
      .map(
        ([k, item]) => `
        <button class="glossary-item ${k === activeTermKey ? "active" : ""}" data-glossary-key="${k}">
          <strong>${item.term}</strong>
          <span>${item.short}</span>
        </button>`
      )
      .join("");
    listEl.querySelectorAll("[data-glossary-key]").forEach((btn) => {
      btn.addEventListener("click", () => {
        renderDrawer(btn.dataset.glossaryKey, "");
        drawerBody.scrollTop = 0;
      });
    });
  }

  renderList(query);
  searchEl.addEventListener("input", (e) => renderList(e.target.value));

  drawerBody.querySelectorAll("[data-drawer-jump]").forEach((a) => {
    a.addEventListener("click", () => {
      const target = document.querySelector(a.getAttribute("href"));
      if (target && target.classList.contains("phase")) {
        setPhaseExpanded(target, true);
        syncToggleAllLabel();
      }
      closeDrawer();
    });
  });
}

function openDrawer(termKey = null) {
  renderDrawer(termKey);
  drawer.classList.add("open");
  backdrop.classList.add("open");
  drawerBody.scrollTop = 0;
}

function closeDrawer() {
  drawer.classList.remove("open");
  backdrop.classList.remove("open");
}

openGlossaryBtn.addEventListener("click", () => openDrawer(null));
closeDrawerBtn.addEventListener("click", closeDrawer);
backdrop.addEventListener("click", closeDrawer);

document.addEventListener("click", (e) => {
  const trigger = e.target.closest("[data-term]");
  if (trigger) {
    e.preventDefault();
    openDrawer(trigger.dataset.term);
  }
});

// ===== Lightbox =====
const lightbox = document.getElementById("lightbox");
const lightboxImg = document.getElementById("lightbox-img");
const lightboxClose = document.getElementById("lightbox-close");

document.querySelectorAll("figure.shot img").forEach((img) => {
  img.addEventListener("click", () => {
    lightboxImg.src = img.src;
    lightboxImg.alt = img.alt;
    lightbox.classList.add("open");
  });
});

function closeLightbox() { lightbox.classList.remove("open"); }
lightbox.addEventListener("click", (e) => { if (e.target === lightbox) closeLightbox(); });
lightboxClose.addEventListener("click", closeLightbox);

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    closeDrawer();
    closeLightbox();
  }
});

// ===== Copy Buttons on Code Blocks =====
document.querySelectorAll(".copy-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const code = btn.closest(".code-wrap")?.querySelector("pre")?.innerText || "";
    try {
      await navigator.clipboard.writeText(code);
      const old = btn.textContent;
      btn.textContent = "Đã chép ✓";
      setTimeout(() => (btn.textContent = old), 1400);
    } catch {
      btn.textContent = "Lỗi chép";
    }
  });
});

// ===== Phase 8 Interactive Stack Offset Toggle (520 vs 528) =====
const stackViewEl = document.getElementById("phase8-stack-visual");
const stackBtns = document.querySelectorAll("[data-stack-mode]");

function renderPhase8Stack(mode) {
  if (!stackViewEl) return;
  if (mode === "wrong") {
    stackViewEl.innerHTML = `
      <div class="stack-row"><div class="stack-addr">0 .. 511</div><div class="stack-name">buffer <code>winner</code> (512B)</div><div class="stack-note">b'A' * 512</div></div>
      <div class="stack-row hl-ok"><div class="stack-addr">512 .. 515</div><div class="stack-name">Stack Canary (4B)</div><div class="stack-note">Khớp ✓</div></div>
      <div class="stack-row hl-bad"><div class="stack-addr">516 .. 519</div><div class="stack-name">padding (4B)</div><div class="stack-note">Đoán thiếu → ghi b'E'*4</div></div>
      <div class="stack-row hl-bad"><div class="stack-addr">520 .. 523</div><div class="stack-name">saved <code>ebx</code> (4B)</div><div class="stack-note">Bị đè nhầm = <code>system()</code></div></div>
      <div class="stack-row hl-bad"><div class="stack-addr">524 .. 527</div><div class="stack-name">saved <code>ebp</code> (4B)</div><div class="stack-note">Bị đè nhầm = <code>exit()</code></div></div>
      <div class="stack-row hl-bad"><div class="stack-addr">528 .. 531</div><div class="stack-name">return address (4B)</div><div class="stack-note">Bị đè nhầm = <code>"/bin/sh"</code> → SIGSEGV!</div></div>
    `;
  } else {
    stackViewEl.innerHTML = `
      <div class="stack-row"><div class="stack-addr">ebp-0x20c (0..511)</div><div class="stack-name">buffer <code>winner</code> (512B)</div><div class="stack-note">b'A' * 512</div></div>
      <div class="stack-row hl-warn"><div class="stack-addr">ebp-0x0c (512..515)</div><div class="stack-name">Stack Canary (4B)</div><div class="stack-note">Điền đúng canary leak ✓</div></div>
      <div class="stack-row"><div class="stack-addr">ebp-0x08 (516..519)</div><div class="stack-name">padding trình biên dịch (4B)</div><div class="stack-note">b'C' * 4</div></div>
      <div class="stack-row"><div class="stack-addr">ebp-0x04 (520..523)</div><div class="stack-name">saved <code>ebx</code> (4B)</div><div class="stack-note">b'D' * 4</div></div>
      <div class="stack-row"><div class="stack-addr">ebp+0x00 (524..527)</div><div class="stack-name">saved <code>ebp</code> (4B)</div><div class="stack-note">b'E' * 4</div></div>
      <div class="stack-row hl-purple"><div class="stack-addr">ebp+0x04 (528..531)</div><div class="stack-name">return address (4B)</div><div class="stack-note">Trúng đích: <code>system()</code> ✓</div></div>
    `;
  }
}

stackBtns.forEach((btn) => {
  btn.addEventListener("click", () => {
    stackBtns.forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    renderPhase8Stack(btn.dataset.stackMode);
  });
});
renderPhase8Stack("correct");

// ===== Defense-in-Depth Simulator =====
const simState = { bug1: false, bug2: false, bug3: false };
const simBtns = document.querySelectorAll("[data-sim-bug]");
const simResult = document.getElementById("sim-result");

function updateSimulator() {
  simBtns.forEach((btn) => {
    const k = btn.dataset.simBug;
    btn.classList.toggle("patched", simState[k]);
    const st = btn.querySelector(".sim-st");
    if (st) st.textContent = simState[k] ? "Đã vá" : "Còn lỗi";
  });

  const nodes = {
    a: document.getElementById("sim-node-a"),
    b: document.getElementById("sim-node-b"),
    c: document.getElementById("sim-node-c"),
    d: document.getElementById("sim-node-d")
  };
  if (!nodes.a) return;

  nodes.a.classList.toggle("broken", simState.bug1);
  nodes.b.classList.toggle("broken", simState.bug1 || simState.bug2);
  nodes.c.classList.toggle("broken", simState.bug1 || simState.bug2 || simState.bug3);
  nodes.d.classList.toggle("broken", simState.bug1 || simState.bug2 || simState.bug3);

  if (simState.bug1 || simState.bug2 || simState.bug3) {
    simResult.className = "sim-result blocked";
    if (simState.bug1) {
      simResult.textContent = "Đã chặn tại Giai đoạn A: sửa return rand() (+ srand()) khiến người chơi không còn đoán cố định -2623 để vào win().";
    } else if (simState.bug2) {
      simResult.textContent = "Đã chặn tại Giai đoạn B: sửa printf(\"%s\", winner) khiến kẻ tấn công không thể leak Canary hay libc_base — dù còn Buffer Overflow vẫn bị Canary chặn.";
    } else {
      simResult.textContent = "Đã chặn tại Giai đoạn C: sửa fgets(winner, BUFSIZE, stdin) triệt tiêu hoàn toàn Buffer Overflow nên không thể ghi đè return address.";
    }
  } else {
    simResult.className = "sim-result open";
    simResult.textContent = "Cả 3 lỗi còn mở → chuỗi khai thác đi thông suốt từ vượt đoán số tới mở shell /bin/sh.";
  }
}

simBtns.forEach((btn) => {
  btn.addEventListener("click", () => {
    simState[btn.dataset.simBug] = !simState[btn.dataset.simBug];
    updateSimulator();
  });
});
updateSimulator();
