# Lab 10 — Secure Group Multicast & ABAC Policy Simulator

## 1. Thông tin chung

- **Thông tin trường**: Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh.
- **Thông tin môn học phần**: INT1405 Hệ thống Phân tán

## 2. Thông tin sinh viên

| Họ và tên | Mã sinh viên | Lớp | Email trường |
|---|---|---|---|
| Nguyễn Văn Quyến | N23DCCN049 | D23CQCNPM01 | n23dccn049@student.ptithcm.edu.vn |

## 3. Đề bài và mục tiêu

**Bài thực hành thuộc Chương 10 — Cơ chế, quản lý và thực hành bảo mật**  
*Security Mechanisms, Management, and Practice*

Quản lý tám vị trí thành viên bằng cây LKH. Đổi khóa khi thành viên vào hoặc rời nhóm, mã hóa multicast bằng AES-256-GCM và kiểm tra quyền ABAC theo vai trò, hành động và thời gian.

**Vị trí đề bài** — Trang 41–45 của tệp PDF bài giảng (slide 36–40).

Backend Python; frontend HTML/CSS và JavaScript thuần. AES-256-GCM dùng thư viện **cryptography**.

### Đối chiếu đề và rubric

| Yêu cầu | Cách thực hiện |
| --- | --- |
| LKH binary tree, Join/Leave - 35% | Cây đủ 8 vị trí, 15 node K0-K14, height h=3; thay khóa trên đường từ lá tới root |
| Key Server process, member IDs/leaf positions/KEKs | `key_server.py`, `lkh.py`, một tiến trình có state riêng |
| Client process, local leaf/path/root keys | 8 tiến trình chạy `client.py`, mỗi thành viên giữ 4 khóa đường đi |
| Socket Join/Leave/Multicast | Lệnh gửi từ đúng client qua kết nối TCP đã xác thực danh tính |
| Rekey encrypted arrays under child keys | Mỗi block có MSG_TYPE, REKEY_NODE_ID, child ID/version, payload mã hóa mảng Node_ID/New_KEK |
| AES-256-GCM multicast - 30% | Mã hóa một lần dưới K0 rồi fan-out cùng ciphertext đến các kết nối TCP |
| ABAC Subject/Action/Time - 25% | Role Publisher, Action multicast, giờ Key Server trong [08:00,18:00]; yêu cầu đang là thành viên |
| Console trace O(log N) rekey blocks | Join <= h=3; Leave <=2h=6; log block thực tế và khóa con dùng để bọc |
| Verify join/leave secrecy | Client mới thử mở ciphertext quá khứ; client rời giữ khóa cũ thử mở ciphertext tương lai; AES-GCM quyết định kết quả |
| Code structure/design report - 10% | README, `design_report.md`, trace thật `sample_trace.log`, kiểm thử và các module tách trách nhiệm |

## 4. Kiến trúc và nguyên lý hoạt động

### Trạng thái ban đầu

- Cây có **8 vị trí**, ban đầu **7 thành viên**. C3 đứng ngoài để có thể thực hiện bước Join như ví dụ slide.
- C1 và C3 có role **Publisher**; các client khác là **Subscriber**. C3 chỉ gửi được khi đã Join.
- Mỗi lá gắn cố định một client; K0 là group key. Ví dụ đường C3 là K9 -> K4 -> K1 -> K0.
- Giờ mặc định **09:00**, là giờ mô phỏng do trang quản trị đặt tại Key Server.
- Khóa bí mật không xuất hiện trong state/log. Giao diện chỉ hiển thị phiên bản và dấu vân tay SHA-256 rút gọn.

### Vì sao Leave có 5 block thay vì 6?

Slide dùng công thức giới hạn `d*h = 2*3 = 6`. Với một lá vừa rời khỏi cây đủ 8 vị trí, nhánh lá đó không còn người nhận nên không được bọc khóa mới cho nó. Số block thực tế là **1 + 2 + 2 = 5**, vẫn là O(log N) và không vượt 6.

Đối với Join C3, mảng khóa được gói theo các subtree anh em: C4 nhận K4/K1/K0 dưới K10; C1/C2 nhận K1/K0 dưới K3; C5-C8 nhận K0 dưới K2. Có 3 block AES-GCM, thêm một bootstrap riêng được bọc dưới individual key của C3. Mỗi block có thể chứa nhiều KEK mới; số byte payload không được đồng nhất với số block.

Đây là multicast ở tầng ứng dụng bằng TCP fan-out: một ciphertext/frame được gửi tới nhiều kết nối. O(log N) trong log là **số block khóa mã hóa**, không phải số bản sao TCP vật lý.

### API

- `GET /api/state`: cây, phiên bản/fingerprint, các client, bản tin và kiểm chứng.
- `GET /api/log`: tải tối đa 300 sự kiện gần nhất.
- `POST /api/action`, JSON:

```json
{"action":"join","member":"C3"}
{"action":"leave","member":"C7"}
{"action":"publish","sender":"C1","text":"Xin chào!","time":"09:00","policy_action":"multicast"}
{"action":"verify","member":"C7","message_id":3}
{"action":"demo"}
{"action":"reset"}
```

Tham khảo [AESGCM trong tài liệu cryptography](https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM).

## 5. Cấu trúc mã nguồn

<details>
<summary>Xem cây thư mục của repository</summary>

```text
.
├── screenshots/
│   ├── 01-join.png
│   ├── 02-leave.png
│   ├── 03-secrecy.png
│   ├── 04-abac.png
│   ├── terminal-1.png
│   ├── terminal-2.png
│   └── terminal-3.png
├── static/
│   ├── app.js
│   └── style.css
├── .gitignore
├── client.py
├── crypto_utils.py
├── design_report.md
├── index.html
├── key_server.py
├── lab.py
├── lkh.py
├── policy.py
├── README.md
├── requirements.txt
├── sample_trace.log
├── server.py
├── test_group.py
└── transport.py
```

</details>

### Các file

| File | Tác dụng |
| --- | --- |
| `lkh.py` | Cây khóa, vị trí lá, đường đi, Join/Leave và tạo block rekey |
| `crypto_utils.py` | AES-256-GCM, JSON/base64 và fingerprint |
| `policy.py` | Luật ABAC Subject/Action/Time |
| `key_server.py` | Key Server TCP, xác thực client, gửi rekey và multicast |
| `client.py` | Client process, TCP listener, cập nhật khóa cục bộ và thử giải mã |
| `transport.py` | TCP JSON-lines dùng chung |
| `lab.py` | Quản lý 9 process, điều khiển và quan sát demo |
| `server.py` | HTTP API và phục vụ giao diện |
| `test_group.py` | Kiểm thử LKH/crypto/ABAC, process/TCP và HTTP |
| `index.html`, `static/` | Giao diện và sơ đồ SVG cây nhị phân |
| `design_report.md` | Báo cáo thiết kế |
| `sample_trace.log` | Log chạy thật, có kiểm chứng |

## 6. Cài đặt và chạy chương trình

Dùng Python 3.10 trở lên và trình duyệt hiện đại. Sau khi clone hoặc giải nén repository, mở terminal tại thư mục gốc chứa `README.md` và `server.py`. Cài các thư viện trong [requirements.txt](requirements.txt) trước lần chạy đầu tiên.

```powershell
python -m pip install -r requirements.txt
python server.py
```

Mở **http://127.0.0.1:8010**. Dừng bằng `Ctrl+C`; chương trình thu dọn các tiến trình con. Có thể đổi cổng:

```powershell
python server.py --port 8020
```

Chương trình khởi động **1 Key Server và 8 client process riêng**, kết nối TCP thật. Mỗi client có socket điều khiển và một kết nối TCP bền với Key Server; thread listener tự nhận rekey và multicast, không cần API polling để cập nhật khóa.

## 7. Kịch bản kiểm thử và kết quả

### Demo đầy đủ bằng một nút

Bấm **Chạy ví dụ**. Nút này đặt lại dữ liệu/process rồi chạy thật:

1. C1 gửi **M1** với root v0, khi C3 chưa vào nhóm.
2. C3 Join: đổi khóa đường tới root, phát **3 block rekey**, cấp riêng leaf/path keys cho C3.
3. C3 dùng root mới thử giải mã M1: **không giải mã được**.
4. C1 gửi **M2** bằng root v1, C3 và C7 đều còn trong nhóm nên nhận được.
5. C7 Leave: thay các ancestor KEK và root; phát **5 block**, nằm trong giới hạn **2h=6**.
6. C1 gửi **M3** bằng root v2. C7 vẫn nghe được ciphertext nhưng giữ root cũ v1 nên **không giải mã được**.
7. Tab **Kiểm chứng** lưu hai kết quả C3/M1 và C7/M3. Tab **Khóa client** cho thấy C7 giữ fingerprint root khác nhóm hiện tại.

Gói DATA cũng được chuyển tới các listener ngoài nhóm để kiểm chứng mạnh hơn: họ thực sự thấy ciphertext, nhưng không có khóa thích hợp để mở. Nút thử giải mã không từ chối bằng một cờ active; nó gọi AES-GCM bằng root client đang giữ.

### Tự thao tác

**Join/Leave:** chọn client ở phần 1 và bấm nút tương ứng. Nhấp lá trên sơ đồ cũng chọn client. Các node màu vàng là KEK ancestor vừa thay; viền xanh là đường của client đang chọn.

**ABAC:** chọn Subject, Action, giờ và nội dung, bấm Đánh giá ABAC & gửi. Thử:

- C1 / multicast / 09:00: ALLOW.
- C2 / multicast / 09:00: DENY vì Subscriber.
- C1 / multicast / 07:59 hoặc 18:01: DENY vì ngoài giờ.
- C1 / delete / 09:00: DENY vì Action không được cấp quyền.
- C3 khi chưa Join: DENY vì không phải thành viên.
- Đúng 08:00 và 18:00 đều được phép.

Role lấy từ bảng Subject tin cậy tại server, không lấy từ lời khai trong payload. Giờ mô phỏng được controller quản trị đặt tại Key Server; client không được tự chèn Time để vượt chính sách. Policy nằm riêng trong `policy.py`.

**Thử giải mã:** chọn client và M1/M2/... ở phần 3. Mọi phép thử dùng khóa cục bộ thật của process đó. Ví dụ sau demo: C3/M3 mở được, C3/M1 không mở được; C7/M2 mở được bằng khóa cũ còn giữ, C7/M3 không mở được.

**Đặt lại:** đóng các process, tạo khóa và process mới, xóa bản tin/kiểm chứng, đưa C3 ra ngoài và giờ về 09:00. Log giữ các sự kiện gần nhất để xem lại.

### Kiểm thử

```powershell
python -m unittest -v
```

Không cần mở server trước. Test tạo và tự thu dọn process riêng. Kiểm tra 60 chuỗi Join/Leave, đồng bộ mọi khóa active, giới hạn số block, giữ khóa cũ ở client bị thu hồi, ciphertext cũ/mới, tag/AAD, policy ở các mốc biên, 9 PID riêng, cập nhật listener không nhờ polling, reset và API.

Đã chạy đạt **20/20 test** với cryptography 50.0.1. Chrome đã kiểm tra Join/Leave thủ công, 3/5 block rekey, hai yêu cầu secrecy, ABAC theo thành viên/role/action/giờ, mốc 08:00/18:00, demo đầy đủ, reset, chọn lá cây, các tab và bộ lọc; không có lỗi JavaScript/server. Bố cục vừa 1280x720, 1366x768 và 1024x768, không phải cuộn dọc toàn trang. Ở 390 px bố cục một cột, không tràn ngang.

## 8. Minh chứng thực thi

[Nhật ký thực thi](sample_trace.log) · [Báo cáo thiết kế](design_report.md)

### Hình ảnh minh chứng

**Hình 1. C3 gia nhập nhóm**

![C3 gia nhập nhóm](screenshots/01-join.png)

Key Server đổi các khóa trên đường từ C3 đến gốc và phát ba khối rekey cho cây cao ba tầng.

**Hình 2. C7 rời nhóm**

![C7 rời nhóm](screenshots/02-leave.png)

Key Server phát năm khối rekey trong giới hạn sáu khối. Nhánh lá của C7 không còn thành viên nhận khóa mới.

**Hình 3. Kiểm chứng quyền giải mã trước và sau khi đổi khóa**

![Kiểm chứng quyền giải mã trước và sau khi đổi khóa](screenshots/03-secrecy.png)

C3 không giải mã được M1 gửi trước khi gia nhập. C7 giữ khóa cũ nhưng không giải mã được M3 gửi sau khi rời nhóm.

**Hình 4. Từ chối gửi ngoài khung giờ ABAC**

![Từ chối gửi ngoài khung giờ ABAC](screenshots/04-abac.png)

C1 có vai trò Publisher nhưng yêu cầu multicast lúc 20 giờ bị từ chối vì ngoài khung giờ cho phép từ 8 đến 18 giờ.

### Nhật ký trên terminal

Ảnh chụp từ một lần chạy riêng trên cổng cục bộ. Dùng cổng mặc định ở mục 6 để thử lại cùng kịch bản.

**Hình 5. Khởi tạo cây LKH và kết nối TCP**

![Khởi tạo cây LKH và kết nối TCP](screenshots/terminal-1.png)

Key Server tạo cây tám vị trí, cao ba tầng. C3 ban đầu ở ngoài nhóm. Lệnh chạy ví dụ khởi tạo lại các tiến trình trước khi gửi M1.

**Hình 6. C3 gia nhập và nhận khóa mới**

![C3 gia nhập và nhận khóa mới](screenshots/terminal-2.png)

Dòng JOIN C3 ghi nhận ba khối rekey. C3 không thể giải mã M1 đã gửi trước khi gia nhập nhưng giải mã được M2.

**Hình 7. C7 rời nhóm và ABAC kiểm tra giờ gửi**

![C7 rời nhóm và ABAC kiểm tra giờ gửi](screenshots/terminal-3.png)

Dòng LEAVE C7 ghi nhận năm khối rekey. C7 không thể giải mã M3. Yêu cầu multicast của C1 lúc 20 giờ bị từ chối theo chính sách ABAC.

## 9. Nhận xét và kết luận

C3 không thể đọc bản tin trước khi gia nhập. Sau khi rời nhóm, C7 không thể đọc bản tin mới. Chính sách ABAC còn kiểm soát ai được phép gửi.

### Phạm vi

Nhóm cố định tối đa 8 danh tính, membership động trong các vị trí đó. Có một Key Server tin cậy. Individual key khác leaf KEK, được cấp đúng server/client bằng IPC lúc tạo process. Kết nối group có challenge và phản hồi AES-GCM chứng minh individual key; request/response riêng được mã hóa, gắn channel/sequence. Khóa/path gửi bootstrap được mã hóa riêng, không gửi plaintext trên socket.

Mỗi client chỉ giữ đường khóa hiện tại. Khi rời, client giữ nguyên khóa cũ để thử nghiệm; client còn trong nhóm thay KEK cũ khi nhận rekey và không có kho lịch sử root để mở lại mọi ciphertext quá khứ. Dữ liệu/khóa chỉ trong RAM. Không triển khai TLS/PKI, source authentication cho thành viên độc hại đang giữ group key, multicast UDP hoặc khôi phục Key Server từ đĩa.

Trang HTTP và các socket điều khiển có token riêng là mặt phẳng quản trị demo trên loopback. Thao tác nhóm thực sự được gửi từ process client qua TCP; phiên bản/key đúng được cập nhật bởi listener. Bộ thu log và việc refresh giao diện không tham gia thuật toán LKH.
