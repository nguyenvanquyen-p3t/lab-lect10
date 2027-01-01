# Báo cáo thiết kế - Secure Group Multicast & ABAC Policy Simulator

## 1. Kiến trúc và phạm vi bài lab

Đề ở slide 36-40 (trang PDF 41-45) yêu cầu LKH binary tree, Join/Leave, AES-256-GCM multicast, ABAC và console trace số block rekey O(log N).

```text
Trình duyệt HTML/CSS/JS --HTTP--> Web Controller (server.py / lab.py)
                                      |
                                 TCP quản trị
                                      |
                  Key Server process (cây 15 node / 8 vị trí)
                     |   |   |   |   |   |   |   |
                     +--- TCP bền, rekey/multicast ---+
                     C1  C2  C3  C4  C5  C6  C7  C8
                           8 client process riêng
```

Mỗi client có local key array và thread listener. Request nhóm đi trên kết nối TCP của chính client; server ràng buộc Subject với danh tính của kết nối, không nhận Subject/Role tự khai trong payload. Controller chỉ gửi lệnh thao tác và lấy state quan sát. Log dùng Queue riêng, không dùng để vận chuyển khóa hoặc bản tin nhóm.

Cây có capacity 8, height h=3, node K0-K14. C3 ban đầu ở ngoài; bảy vị trí còn lại active. Điều này cho phép thực hiện Join C3 và Leave C7 như chuỗi minh họa của slide. Mỗi client active giữ 4 khóa: leaf KEK, hai ancestor KEK và root group key.

## 2. Biểu diễn khóa

- `keys[node]`: 32 byte bí mật, dùng AES-256-GCM.
- `versions[node]`: tăng khi node đó được thay khóa.
- `active`: tập danh tính hiện là thành viên.
- `path(Ci)`: danh sách lá -> ... -> root.
- Client chỉ giữ các node trong path của mình, kèm version.

Individual key của từng client dùng xác thực/bootstrap là khóa riêng biệt với leaf KEK. Individual key được cấp bằng IPC khi spawn, không phân phát qua mạng công khai. Thông tin công khai chỉ có node ID, version, role và SHA-256 fingerprint rút gọn.

Mỗi lần Join/Leave, leaf KEK được sinh lại và các ancestor trên đường tới K0 được thay mới. Các subtree không nằm trên đường giữ nguyên KEK. Không thay toàn bộ cây hoặc phát root plaintext.

## 3. Join và gói mảng khóa dưới child keys

Join C3 có path K9 -> K4 -> K1 -> K0. Thay K9/K4/K1/K0, rồi chia thành viên cũ theo các subtree anh em:

| Nhóm giữ khóa | Child key để bọc | Mảng KEK mới |
| --- | --- | --- |
| C4 | K10 | K4, K1, K0 |
| C1/C2 | K3 | K1, K0 |
| C5-C8 | K2 | K0 |

Có **3 block mã hóa** <= h. Mỗi block chứa mảng `{Node_ID, New_KEK, Version}`. Client chọn block có child key/version nó đang giữ, giải mã AES-GCM và thay các path KEK tương ứng.

C3 chưa có các khóa sibling đó. Server cấp riêng K9/K4/K1/K0 mới trong một bootstrap mã hóa bằng individual key của C3. Bootstrap riêng không bị tính thành một group rekey block. C3 không được cấp root cũ, nên không mở được bản tin đã ghi lại trước Join.

Việc gói các ancestor vào từng mảng giúp số block là O(h); tổng KEK entries có lặp và có thể là O(h^2) cho Join. Báo cáo/log không khẳng định số byte cũng bằng O(h).

## 4. Leave và rekey bottom-up

Sau khi C7 ở lá K13 rời, thay leaf KEK và K6/K2/K0. Không có block dành cho K13. Thứ tự phát:

1. K6 mới dưới K14 của C8: 1 block.
2. K2 mới dưới K5 và K6 mới: 2 block.
3. K0 mới dưới K1 và K2 mới: 2 block.

Tổng **5 block <= d*h=6**. Công thức trong slide là giới hạn; block thứ sáu không được tạo vì nhánh của lá đã rời không còn người nhận. Với subtree thưa hơn, số block có thể ít hơn. Các client nhận block từ dưới lên, nên C8 học K6 mới trước khi dùng nó mở K2 mới, rồi học K0 mới.

C7 giữ các khóa cũ K13/K6/K2/K0. Nó không biết K14 hoặc K5, cũng không biết K6/K2 mới; vì vậy không mở được bất kỳ đường nào tới root mới. Simulator không xóa khóa cũ tại C7 trước kiểm chứng. Điều này chứng minh việc thu hồi dựa vào rekey, không dựa vào giả định client tự xóa bí mật.

Header block chứa `MSG_TYPE`, `REKEY_NODE_ID`, `UNDER_NODE_ID`, `UNDER_VERSION`, `EPOCH`. Toàn bộ header là AAD của AES-GCM. Client kiểm tra epoch tăng và child version; event cũ không làm rollback đường khóa.

## 5. TCP listeners và bootstrap

Client mở TCP đến Key Server, nhận challenge mới, chứng minh individual key bằng AES-GCM. Welcome trả active state và path keys mã hóa riêng. Server biết danh tính cố định của kết nối sau khi kiểm tra challenge.

Request/response cá nhân đều AES-GCM dưới individual key, với AAD gồm client ID, challenge của channel, sequence và chiều. Join/Leave/Publish đi trên channel này. Membership chỉ thay đổi cho chính Subject của channel.

Server fan-out một REKEY hoặc DATA frame tới các kết nối. Đây là multicast tầng ứng dụng qua TCP, không phải UDP/IP multicast. Số block trong frame là O(log N); số bản sao TCP không được gọi là O(log N).

Client listener xử lý lần lượt REKEY/BOOTSTRAP/DATA/RESPONSE theo thứ tự TCP. Server tuần tự hóa membership và publish bằng mutex, gửi rekey trước data dùng root mới. Client điều khiển chờ response bằng Queue và không giữ state lock trong lúc chờ, để listener có thể xử lý rekey/response.

## 6. AES-256-GCM multicast

Chỉ sau ABAC ALLOW, server mã hóa payload một lần bằng K0 hiện tại. Nonce 12 byte được tạo mới bằng CSPRNG; ciphertext có tag xác thực 16 byte. Header AAD ràng buộc message ID, epoch, sender, action, time và root version.

Mọi listener, kể cả client ngoài nhóm, nhận cùng ciphertext. Listener gọi AES-GCM bằng root đang giữ, không lọc giải mã dựa trên active flag. Không có khóa thì báo missing key; khóa cũ hoặc gói sửa đổi khiến kiểm tra tag thất bại. [Tài liệu AESGCM](https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM) mô tả việc xác thực ciphertext/AAD và lỗi InvalidTag.

Client lưu path keys hiện tại; không có kho root quá khứ. Các client còn trong nhóm thay root cũ nên có thể không mở lại ciphertext lịch sử sau rekey. Đây là phạm vi tối giản của lab. Client đã rời giữ nguyên path cũ để kiểm chứng việc không đọc được bản tin tương lai.

## 7. ABAC tách policy khỏi mechanism

`policy.py` đánh giá các điều kiện:

```text
Subject đang là thành viên
AND Subject.Role == Publisher
AND Action == multicast
AND 08:00 <= KeyServer.Time <= 18:00
```

C1/C3 là Publisher, các danh tính khác Subscriber. Role lấy từ cấu hình server gắn với danh tính đã xác thực, không lấy từ payload. Clock là thuộc tính môi trường do Key Server giữ; trang quản trị có thể đặt giờ mô phỏng để kiểm tra biên. Client gửi thêm trường time/role không làm đổi thuộc tính tin cậy.

DENY được đánh giá trước khi gọi AES-GCM hoặc tạo DATA message. Phản hồi chứa kết quả từng điều kiện để giao diện giải thích lý do. Đúng 08:00/18:00 được phép; 07:59/18:01 bị từ chối. Action delete bị từ chối dù Subject là Publisher.

## 8. Kiểm chứng và kiểm thử

Chuỗi demo thực tế:

- M1 dưới root v0 khi C3 ở ngoài.
- C3 Join, root v1; C3 thử M1 và nhận InvalidTag.
- M2 dưới root v1 khi C7 vẫn là thành viên.
- C7 Leave, root v2; C7 nhận M3 nhưng giữ root v1 nên InvalidTag.
- C7 vẫn có thể mở M2 dưới v1, chứng minh không giả xóa khóa cũ.

`test_group.py` kiểm tra AES/tag/AAD, policy ở biên giờ, từ chối trước mã hóa, cấu trúc cây, child-encrypted arrays, các khóa active sau từng rekey, 60 bước Join/Leave có kiểm tra bất biến, nhóm rỗng rồi Join lại, chống rollback rekey, và không cấp root mới cho client inactive.

Test tích hợp dùng Key Server + 8 client process và TCP bền, xác nhận listener cập nhật không cần state polling, cả hai yêu cầu secrecy, ABAC trên socket, gói multicast bị sửa, reset làm đổi khóa và API không lộ KEK thô. HTTP test kiểm tra giao diện/API và đầu vào sai. Chạy `python -m unittest -v`; tự thu dọn các process.

`sample_trace.log` được sinh từ lượt chạy thật, hiển thị 3 Join block, 5 Leave block trong giới hạn 6, tên child keys dùng bọc, ALLOW/DENY, kết quả giải mã và kiểm chứng. Không ghi khóa bí mật.

## 9. Giới hạn

Nhóm có tối đa 8 danh tính cố định; điều khiển Join/Leave động trong các slot đó. Có một Key Server tin cậy, dữ liệu/khóa trong RAM. Reset tạo lại process và khóa, không phục hồi từ đĩa.

Loopback HTTP/token control là mặt phẳng quản trị cục bộ. Kênh nhóm có xác thực individual key và mã hóa request/response; không triển khai TLS/PKI hoặc bảo đảm source authentication chống một thành viên độc hại đang có group key. Không giải quyết phân vùng mạng, client mất kết nối giữa rekey, reliable multicast nhiều datacenter hoặc lịch sử khóa lâu dài. Những phần này không nằm trong các yêu cầu lab được triển khai.
