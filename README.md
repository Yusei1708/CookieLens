# CookieLens

Chrome extension (Manifest V3) giúp đọc, giải mã, sao chép, phân loại, chấm điểm cờ bảo mật, so sánh trước–sau (Cookie Diff) và dọn dẹp cookie **100% cục bộ** ngay trên tab hiện tại.

- **Không framework, không bundler** — HTML, CSS và Vanilla JavaScript (ES Modules) thuần, nạp trực tiếp qua **Load unpacked**.
- **Chỉ xử lý cục bộ** — không gửi bất kỳ dữ liệu nào ra máy chủ bên ngoài, CSP khóa cứng `connect-src 'none'`.

## Tính năng chính

1. **Đọc toàn tên miền & phân loại thông minh (Tab Tổng quan):**
   - Hỗ trợ cửa sổ thường, Ẩn danh (truyền đúng `storeId`) và cookie phân vùng **CHIPS (`partitionKey`)**.
   - Xin quyền wildcard theo đúng tên miền gốc của trang đang mở (ví dụ `https://*.facebook.com/*`, `https://*.instagram.com/*`) để không bỏ sót cookie domain cha (`.facebook.com`, `.instagram.com`), vẫn giữ nguyên nguyên tắc không xin sẵn `<all_urls>`.
   - Chuyển đổi phạm vi đọc (**Toàn tên miền `*.domain`** ↔ **Chỉ URL hiện tại**) và sắp xếp (**Theo nhóm**, **Tên A → Z**, **Bảo mật thấp → cao**, **Kích thước lớn → nhỏ**).
   - Tự gom 4 nhóm theo rule heuristic phân biệt **first-party / third-party** trong `src/categorizer.js`:
     - **Phiên đăng nhập** (nhận diện riêng các nền tảng phổ biến: Facebook/Meta `c_user`, `xs`, `datr`, `sb`; Instagram `sessionid`, `ds_user_id`, `mid`, `ig_did`, `rur`; Google/YouTube `SID`, `SAPISID`, `LOGIN_INFO`; TikTok; X; GitHub; LinkedIn; Reddit; Shopee; cùng các mẫu `session`, `token`, `auth`, `jwt`, `csrf`…) — luôn được ưu tiên kiểm tra trước để không xóa nhầm.
     - **Theo dõi/Quảng cáo** (`_ga`, `_gid`, `_gat`, `_fbp`, `_fbc`, `fr`, `_gcl_`, `utm`, `_tt_`, `_clck`, `_hjid`…; domain mạng xã hội chỉ coi là Tracking khi là bên thứ ba).
     - **Tùy chọn giao diện** (`lang`, `locale`, `theme`, `tz`, `currency`, `consent`, `wd`…).
     - **Chưa xác định**.
   - Tìm kiếm nhanh theo tên/giá trị (bao gồm giá trị đã giải mã) và lọc theo nhóm.
   - **Thêm & Sửa cookie trực tiếp** ngay trong popup (`+ Thêm` / nút `Sửa` trên từng cookie), hỗ trợ kiểm tra trước các quy tắc `__Host-`, `__Secure-` và `SameSite=None`.
2. **Chấm điểm cấu hình bảo mật (`src/security.js`):**
   - Kiểm tra đầy đủ `secure`, `httpOnly`, `sameSite`, `expirationDate`, `hostOnly`/`domain`, `path` và quy chuẩn tiền tố `__Secure-` / `__Host-`.
   - Gắn nhãn 3 mức kèm giải thích tiếng Việt: **Ổn**, **Lưu ý**, **Thiếu cờ quan trọng** và điểm `0–100`.
3. **Tự động giải mã giá trị (`src/decoder.js`):**
   - Chuyển đổi nhanh **Raw ↔ Decoded**, hỗ trợ chuỗi lồng nhau giới hạn độ sâu: URL-decode, Base64 / Base64URL (chuẩn UTF-8), tách header/payload JWT (không xác thực chữ ký), và định dạng đẹp JSON.
   - Nút sao chép nhanh tên, giá trị hoặc cặp `name=value` của từng cookie.
4. **Sao chép cookie & Dán mở trang (`src/utils.js`, `src/transfer.js`, `background.js`):**
   - **Chép phiên mở trang (Cookie + URL):** xuất chuỗi JSON gọn **1 dòng** kèm đúng địa chỉ trang hiện tại (nút **Phiên+URL** trong tab **Tổng quan** và đầu tab **Công cụ**), bảo toàn cả `partitionKey` (CHIPS) để dán vào ô 1 dòng hay ứng dụng chat không bị vỡ.
   - **Dán cookie & Mở trang web:** khi mở **CookieLens** trên **Tab mới (`chrome://newtab`)**, popup sẽ mở thẳng giao diện dán để dùng ngay trong 1 bước. Hỗ trợ bấm **Dán từ clipboard** (xin quyền tùy chọn `clipboardRead` khi nhấn), nhấn `Ctrl+V` trực tiếp trong giao diện dán, hoặc tự động chuyển dữ liệu cookie nếu lỡ dán nhầm vào ô URL.
   - Tự động nhận diện 5 định dạng (*Gói phiên CookieLens*, *Sao lưu JSON*, *Mảng JSON*, *Netscape cookies.txt* kể cả `#HttpOnly_`, và *HTTP Cookie Header*), cả dạng **URL + cookie trên 2 dòng** và chuỗi có dính khung ```` ```json ... ``` ````. Hỗ trợ gõ domain ngắn (ví dụ `facebook.com` → `https://facebook.com/`).
   - **Bàn giao an toàn qua `background.js`:** khi Chrome hiện hộp thoại xin quyền domain đích và tự đóng popup, service worker sẽ hoàn tất việc nạp cookie và mở thẳng trang đích từ `chrome.storage.session` (TTL 2 phút, tự xóa ngay trước khi chạy).
   - **Chép nhanh 1 chạm** `name=value` ngay trên đầu mỗi thẻ cookie trong tab **Tổng quan**, kèm 3 định dạng **Header string** (`a=1; b=2`), **JSON**, và **Netscape** (`cookies.txt`).
   - *Lưu ý: Chỉ dùng để kiểm thử cục bộ hoặc chuyển phiên đăng nhập của chính bạn.*
5. **Cookie Diff — So sánh trước/sau (`src/diff.js`):**
   - Chụp snapshot tạm thời vào `chrome.storage.session` (cô lập theo từng `storeId` và `origin`, tự xóa khi đóng trình duyệt).
   - Đối chiếu theo khóa `name + domain + path + partitionKey`, phân rõ **Mới tạo**, **Đã bị xóa**, **Đã thay đổi** (chỉ rõ từng cờ/giá trị thay đổi).
6. **Dọn nhanh & Sao lưu JSON cục bộ (`src/crypto.js`):**
   - Xóa lẻ từng cookie hoặc xóa hàng loạt theo nhóm (nổi bật nút **Xóa toàn bộ cookie Theo dõi** và giữ nguyên nhóm Phiên đăng nhập; luôn có hộp thoại xác nhận nội bộ trước khi xóa).
   - Xuất/Nhập JSON phục vụ kiểm thử website của chính bạn, có cảnh báo bảo mật rõ ràng.
   - Tùy chọn mã hóa mật khẩu bằng **Web Crypto API** (`PBKDF2-SHA256`, `310,000` vòng, `salt` 16 byte ngẫu nhiên + `AES-GCM-256`, `iv` 12 byte ngẫu nhiên).

## Cấu trúc thư mục

```text
CookieLens/
├── manifest.json              # Manifest V3, quyền tối thiểu, CSP nghiêm ngặt
├── background.js              # Service worker bàn giao nạp cookie & mở tab sau khi cấp quyền
├── popup.html                 # Khung popup 440×560px (3 tab + modal xác nhận + editor)
├── popup.css                  # Tự động dark/light theo prefers-color-scheme
├── popup.js                   # Điều phối quyền, tab, render DOM an toàn
├── src/
│   ├── utils.js               # Kiểm tra URL hạn chế, wildcard domain, chuẩn hóa URL & formatter
│   ├── transfer.js            # Đóng gói phiên 1 dòng & nhận diện 5 định dạng cookie khi dán
│   ├── categorizer.js         # Bộ rule phân loại cookie 4 nhóm (first-party / third-party)
│   ├── security.js            # Kiểm tra cờ bảo mật & chấm điểm 0–100
│   ├── decoder.js             # Giải mã URL, Base64/Base64URL UTF-8, JWT, JSON
│   ├── diff.js                # Snapshot tạm trong chrome.storage.session & so sánh
│   └── crypto.js              # Xuất/nhập JSON & mã hóa PBKDF2 + AES-GCM
├── icons/                     # 3 icon PNG sinh sẵn (16×16, 48×48, 128×128)
├── scripts/generate-icons.mjs # Script Node.js thuần sinh lại icon PNG khi cần
└── tests/                     # Unit tests & kiểm tra tĩnh bảo mật (node --test)
```

## Cài đặt (Load unpacked)

1. Tải hoặc clone kho mã nguồn về máy:
   ```bash
   git clone https://github.com/Yusei1708/CookieLens.git
   ```
2. Mở Chrome và truy cập `chrome://extensions`.
3. Bật **Chế độ dành cho nhà phát triển (Developer mode)** ở góc trên bên phải.
4. Nhấn **Tải tiện ích đã giải nén (Load unpacked)** và chọn thư mục `CookieLens`.
5. Ghim biểu tượng **CookieLens** lên thanh công cụ Chrome để dùng nhanh.

> **Ghi chú icon:** 3 file PNG (`icons/icon16.png`, `icons/icon48.png`, `icons/icon128.png`) đã được tạo sẵn để nạp trực tiếp không báo thiếu icon. Nếu muốn tạo lại, chạy `node scripts/generate-icons.mjs` (không cần cài thêm gói npm).

## Giới hạn quyền & Nguyên tắc bảo mật

- **Quyền tối thiểu trong `manifest.json`:**
  - `permissions`: `["cookies", "activeTab", "storage"]`
  - `optional_host_permissions`: `["http://*/*", "https://*/*"]` (không xin sẵn `<all_urls>`).
- **Cấp quyền theo từng trang:** Khi mở popup trên website chưa được cấp quyền, CookieLens hiển thị nút **Cho phép đọc cookie trang này** và chỉ gọi `chrome.permissions.request` từ thao tác click của người dùng. Với cookie domain cha (ví dụ `.example.com`) hoặc khác scheme (`http://` trên trang `https://`), extension chỉ xin thêm quyền khi bạn xác nhận xóa/khôi phục cookie đó.
- **Trang bị hạn chế:** Chrome không cho phép đọc cookie trên `chrome://`, `chrome-extension://`, `edge://`, `about:`, `file://`, Chrome Web Store và tab mới. Popup sẽ hiển thị thông báo thân thiện thay vì báo lỗi.
- **Chống XSS:** Toàn bộ tên, domain và giá trị cookie được render bằng `document.createElement` và `textContent`; không sử dụng `innerHTML`, `eval` hay script từ xa.
- **Không lưu cookie lâu dài:** Snapshot của Cookie Diff chỉ lưu trong `chrome.storage.session` và tự xóa khi đóng hẳn trình duyệt.

## Checklist 5 bước tự kiểm thử

1. **Xin quyền trên domain thường:**
   - Mở một trang `https://...` bình thường → bấm biểu tượng **CookieLens**.
   - Xác nhận hiện màn hình xin quyền với đúng origin `https://<domain>/*`.
   - Nhấn **Cho phép đọc cookie trang này** → xác nhận danh sách cookie tải ra bình thường và các domain khác vẫn chưa bị cấp quyền.
2. **Trang bị Chrome hạn chế:**
   - Mở `chrome://extensions`, `chrome://settings`, một tab mới, hoặc Chrome Web Store.
   - Mở **CookieLens** → xác nhận hiển thị thông báo rõ ràng *"Trang này không hỗ trợ đọc cookie"* và không phát sinh lỗi đỏ trong trang quản lý extension.
3. **Giải mã Base64 / Base64URL / URL-encoded / JSON:**
   - Mở DevTools Console trên trang thử nghiệm (ví dụ `http://localhost:...` hoặc trang test) và chạy:
     ```js
     document.cookie = "decode_test=" + encodeURIComponent(btoa('{"user":"CookieLens","role":"tester"}')) + "; path=/";
     ```
   - Mở **CookieLens** → bấm mở rộng cookie `decode_test` → xác nhận nút **Decoded** hiển thị JSON đã định dạng đẹp (`URL-decode → Base64 → JSON`), chuyển qua lại được với **Raw**, và nút **Sao chép tên / giá trị** hoạt động đúng.
4. **Cookie Diff sau thao tác web:**
   - Vào tab **So sánh** → nhấn **Chụp trạng thái hiện tại**.
   - Thay đổi trên web (ví dụ đặt thêm cookie mới, sửa giá trị cookie cũ, hoặc xóa một cookie trong DevTools).
   - Quay lại tab **So sánh** → nhấn **So sánh với hiện tại** → xác nhận hiển thị đúng 3 mục **Mới tạo**, **Đã bị xóa**, **Đã thay đổi** kèm chi tiết giá trị/cờ đổi.
   - Đóng hẳn trình duyệt Chrome rồi mở lại → xác nhận snapshot tạm đã tự động bị xóa.
5. **Chống XSS trong popup:**
   - Chạy lệnh sau trong DevTools Console trên trang thử nghiệm:
     ```js
     document.cookie = "xss_raw=<img src=x onerror=alert(1)>; path=/";
     document.cookie = "xss_enc=" + encodeURIComponent("<img src=x onerror=alert(1)>") + "; path=/";
     ```
   - Mở **CookieLens**, mở rộng cả `xss_raw` và `xss_enc`, chuyển đổi qua lại giữa **Raw** và **Decoded**.
   - Xác nhận chuỗi `<img src=x onerror=alert(1)>` hiển thị nguyên văn dưới dạng chữ thuần và **không có hộp thoại `alert(1)` nào xuất hiện**.

## Kiểm thử tự động

Chạy bộ unit test và kiểm tra tĩnh bảo mật (yêu cầu Node.js 22+):

```bash
node --check popup.js src/*.js scripts/*.mjs
node --test tests/*.test.js
```

> *Chỉ đọc và xử lý cục bộ trên trình duyệt — không gửi dữ liệu ra ngoài.*
