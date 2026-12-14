# Jest test cho auth.js (ES Module)

## 1. Cấu trúc thư mục giả định

```text
project/
├─ src/
│  ├─ controllers/auth.js
│  └─ models/User.js
├─ tests/auth.test.js
├─ jest.config.js
└─ package.json
```

Nếu file `auth.js` hoặc `User.js` nằm ở vị trí khác, sửa các đường dẫn ở đầu `tests/auth.test.js`:
- `../src/models/User.js`
- `../src/controllers/auth.js`

## 2. Cài Jest

```bash
npm install --save-dev jest
npm install jsonwebtoken bcryptjs
```

Trong `package.json`, cần có `"type": "module"` và thêm script:

```json
{
  "type": "module",
  "scripts": {
    "test": "NODE_OPTIONS=--experimental-vm-modules jest",
    "test:coverage": "NODE_OPTIONS=--experimental-vm-modules jest --coverage"
  }
}
```

Trên Windows PowerShell, nếu câu lệnh trong script không chạy với biến môi trường, cài cross-env:

```bash
npm install --save-dev cross-env
```

Sau đó dùng scripts:

```json
{
  "type": "module",
  "scripts": {
    "test": "cross-env NODE_OPTIONS=--experimental-vm-modules jest",
    "test:coverage": "cross-env NODE_OPTIONS=--experimental-vm-modules jest --coverage"
  }
}
```

## 3. Chạy kiểm thử

```bash
npm test
npm run test:coverage
```

## 4. Phạm vi

Bộ test có 50 test tương ứng:
- AUTH-01 đến AUTH-12: 12 test.
- REG-01 đến REG-22: 22 test.
- LOG-01 đến LOG-16: 16 test.

Các phụ thuộc `User`, `bcryptjs`, `jsonwebtoken` được mock để kiểm thử độc lập logic `auth.js`. Đây là unit test, chưa kiểm tra kết nối SQLite hoặc hành vi thật của model.

Lưu ý: test AUTH-01/AUTH-02 xác minh lời gọi ký JWT với đúng secret, payload và expiresIn. Do jsonwebtoken được mock, test không xác minh chữ ký JWT thật. Muốn kiểm thử tích hợp chữ ký thật, bổ sung test riêng không mock jsonwebtoken.

Một số môi trường Jest/Node có khác biệt về hỗ trợ ESM. Cần dùng phiên bản Node/Jest tương thích với `jest.unstable_mockModule`.
