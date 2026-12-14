import { jest, describe, test, expect, beforeEach, afterEach } from '@jest/globals';

// Mặc định giả định cấu trúc:
// project/
// ├─ src/controllers/auth.js
// ├─ src/models/User.js
// └─ tests/auth.test.js
// Nếu dự án của bạn khác, sửa 2 đường dẫn mock/import bên dưới.
const mockUser = {
  findOne: jest.fn(),
  create: jest.fn(),
};

const mockBcrypt = {
  hash: jest.fn(),
  compare: jest.fn(),
};

const mockJwt = {
  sign: jest.fn(),
  verify: jest.fn(),
};

jest.unstable_mockModule('../src/models/User.js', () => ({
  default: mockUser,
}));

jest.unstable_mockModule('bcryptjs', () => ({
  default: mockBcrypt,
}));

jest.unstable_mockModule('jsonwebtoken', () => ({
  default: mockJwt,
}));

const { sign, auth, register, login } = await import('../src/controllers/auth.js');

const makeRes = () => {
  const res = {};
  res.status = jest.fn(() => res);
  res.json = jest.fn(() => res);
  return res;
};

const validRegisterBody = (overrides = {}) => ({
  fullName: 'Nguyen An',
  email: ' An@Example.com ',
  password: 'abc123',
  ...overrides,
});

const patient = (overrides = {}) => ({
  id: 1,
  role: 'patient',
  name: 'Nguyen An',
  email: 'an@example.com',
  password: 'stored-hash',
  isActive: true,
  ...overrides,
});

const runRegister = async (body = validRegisterBody()) => {
  const req = { body };
  const res = makeRes();
  await register(req, res);
  return { req, res };
};

const runLogin = async (body = { email: ' USER@EXAMPLE.COM ', password: 'abc123' }) => {
  const req = { body };
  const res = makeRes();
  await login(req, res);
  return { req, res };
};

beforeEach(() => {
  jest.clearAllMocks();
  process.env.JWT_SECRET = 'test-secret';
  process.env.BCRYPT_ROUNDS = '10';
  mockJwt.sign.mockReturnValue('signed-token');
  mockJwt.verify.mockReturnValue({ id: 1, role: 'patient' });
  mockBcrypt.hash.mockResolvedValue('hashed-password');
  mockBcrypt.compare.mockResolvedValue(true);
  mockUser.findOne.mockResolvedValue(null);
  mockUser.create.mockImplementation(async (data) => ({
    id: 10,
    role: data.role,
    name: data.name,
    email: data.email,
    password: data.password,
    toJSON() {
      return { ...this };
    },
  }));
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('AUTH – sign() và middleware auth()', () => {
  test('AUTH-01: ký JWT bằng JWT_SECRET và payload id/role', () => {
    const result = sign({ id: 7, role: 'patient' });
    expect(mockJwt.sign).toHaveBeenCalledWith(
      { id: 7, role: 'patient' },
      'test-secret',
      { expiresIn: '7d' },
    );
    expect(result).toBe('signed-token');
  });

  test('AUTH-02: dùng secret dự phòng dev-secret khi JWT_SECRET không tồn tại', () => {
    delete process.env.JWT_SECRET;
    sign({ id: 8, role: 'doctor' });
    expect(mockJwt.sign).toHaveBeenCalledWith(
      { id: 8, role: 'doctor' },
      'dev-secret',
      { expiresIn: '7d' },
    );
  });

  test('AUTH-03: nhận token dạng Bearer và gán req.user', () => {
    const req = { headers: { authorization: 'Bearer valid-token' } };
    const res = makeRes();
    const next = jest.fn();
    const payload = { id: 1, role: 'patient' };
    mockJwt.verify.mockReturnValue(payload);

    auth()(req, res, next);

    expect(mockJwt.verify).toHaveBeenCalledWith('valid-token', 'test-secret');
    expect(req.user).toEqual(payload);
    expect(next).toHaveBeenCalledTimes(1);
  });

  test('AUTH-04: nhận token thô không có tiền tố Bearer', () => {
    const req = { headers: { authorization: 'valid-token' } };
    const res = makeRes();
    const next = jest.fn();

    auth()(req, res, next);

    expect(mockJwt.verify).toHaveBeenCalledWith('valid-token', 'test-secret');
    expect(next).toHaveBeenCalledTimes(1);
  });

  test('AUTH-05: không có Authorization trả 401', () => {
    const req = { headers: {} };
    const res = makeRes();
    const next = jest.fn();

    auth()(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ message: 'Vui lòng đăng nhập' });
    expect(next).not.toHaveBeenCalled();
    expect(mockJwt.verify).not.toHaveBeenCalled();
  });

  test('AUTH-06: header chỉ có khoảng trắng trả 401', () => {
    const req = { headers: { authorization: '   ' } };
    const res = makeRes();
    const next = jest.fn();

    auth()(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(mockJwt.verify).not.toHaveBeenCalled();
    expect(next).not.toHaveBeenCalled();
  });

  test('AUTH-07: Bearer không có token trả 401', () => {
    const req = { headers: { authorization: 'Bearer ' } };
    const res = makeRes();
    const next = jest.fn();

    auth()(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  test('AUTH-08: JWT sai/hết hạn bị bắt và trả 401', () => {
    const req = { headers: { authorization: 'Bearer invalid-token' } };
    const res = makeRes();
    const next = jest.fn();
    mockJwt.verify.mockImplementation(() => {
      throw new Error('jwt expired');
    });

    auth()(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ message: 'Vui lòng đăng nhập' });
    expect(next).not.toHaveBeenCalled();
  });

  test('AUTH-09: role không được phép trả 403', () => {
    const req = { headers: { authorization: 'Bearer valid-token' } };
    const res = makeRes();
    const next = jest.fn();
    mockJwt.verify.mockReturnValue({ id: 1, role: 'patient' });

    auth('admin', 'doctor')(req, res, next);

    expect(res.status).toHaveBeenCalledWith(403);
    expect(res.json).toHaveBeenCalledWith({
      message: 'Bạn không có quyền thực hiện thao tác này',
    });
    expect(next).not.toHaveBeenCalled();
  });

  test('AUTH-10: role được phép thì gọi next()', () => {
    const req = { headers: { authorization: 'Bearer valid-token' } };
    const res = makeRes();
    const next = jest.fn();
    mockJwt.verify.mockReturnValue({ id: 2, role: 'doctor' });

    auth('admin', 'doctor')(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(res.status).not.toHaveBeenCalled();
  });

  test('AUTH-11: auth() không truyền role thì chấp nhận mọi role hợp lệ của JWT', () => {
    const req = { headers: { authorization: 'Bearer valid-token' } };
    const res = makeRes();
    const next = jest.fn();
    mockJwt.verify.mockReturnValue({ id: 1, role: 'patient' });

    auth()(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
  });

  test('AUTH-12: payload không có role không đạt auth("doctor")', () => {
    const req = { headers: { authorization: 'Bearer valid-token' } };
    const res = makeRes();
    const next = jest.fn();
    mockJwt.verify.mockReturnValue({ id: 1 });

    auth('doctor')(req, res, next);

    expect(res.status).toHaveBeenCalledWith(403);
    expect(next).not.toHaveBeenCalled();
  });
});

describe('REGISTER – register()', () => {
  test('REG-01: đăng ký hợp lệ, mặc định role patient và chuẩn hóa email', async () => {
    const created = patient({
      id: 10,
      email: 'an@example.com',
      password: 'hashed-password',
    });
    mockUser.create.mockResolvedValue(created);

    const { res } = await runRegister();

    expect(mockUser.findOne).toHaveBeenCalledWith({ where: { email: 'an@example.com' } });
    expect(mockBcrypt.hash).toHaveBeenCalledWith('abc123', 10);
    expect(mockUser.create).toHaveBeenCalledWith({
      name: 'Nguyen An',
      fullName: 'Nguyen An',
      email: 'an@example.com',
      password: 'hashed-password',
      role: 'patient',
    });
    expect(res.status).toHaveBeenCalledWith(201);
    expect(res.json.mock.calls[0][0].token).toBe('signed-token');
    expect(res.json.mock.calls[0][0].user).not.toHaveProperty('password');
  });

  test('REG-02: dùng trường name nếu không có fullName', async () => {
    await runRegister({ name: 'Binh Tran', email: 'binh@example.com', password: 'abc123' });
    expect(mockUser.create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'Binh Tran',
      fullName: 'Binh Tran',
    }));
  });

  test('REG-03: tên không phải chuỗi bị từ chối', async () => {
    const { res } = await runRegister(validRegisterBody({ fullName: 123 }));
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors).toHaveProperty('name');
    expect(mockUser.findOne).not.toHaveBeenCalled();
  });

  test('REG-04: tên rỗng sau trim bị từ chối', async () => {
    const { res } = await runRegister(validRegisterBody({ fullName: '   ' }));
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors).toHaveProperty('name');
    expect(mockUser.findOne).not.toHaveBeenCalled();
  });

  test('REG-05: tên một ký tự bị từ chối', async () => {
    const { res } = await runRegister(validRegisterBody({ fullName: 'A' }));
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors).toHaveProperty('name');
  });

  test('REG-06: email không phải chuỗi bị từ chối', async () => {
    const { res } = await runRegister(validRegisterBody({ email: 123 }));
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors).toHaveProperty('email');
  });

  test('REG-07: email sai định dạng bị từ chối', async () => {
    const { res } = await runRegister(validRegisterBody({ email: 'abc@' }));
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors.email).toBe('Email không hợp lệ');
  });

  test('REG-08: password không phải chuỗi bị từ chối', async () => {
    const { res } = await runRegister(validRegisterBody({ password: 123 }));
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors).toHaveProperty('password');
  });

  test('REG-09: password dưới 6 ký tự bị từ chối', async () => {
    const { res } = await runRegister(validRegisterBody({ password: '12345' }));
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors.password).toBe('Mật khẩu phải có ít nhất 6 ký tự');
  });

  test('REG-10: nhiều trường sai trả về đầy đủ lỗi và không truy vấn DB', async () => {
    const { res } = await runRegister({
      fullName: ' ',
      email: 'bad-email',
      password: '123',
      role: 'admin',
    });
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors).toEqual({
      name: 'Họ tên phải có ít nhất 2 ký tự',
      email: 'Email không hợp lệ',
      password: 'Mật khẩu phải có ít nhất 6 ký tự',
      role: 'Vai trò đăng ký không hợp lệ',
    });
    expect(mockUser.findOne).not.toHaveBeenCalled();
  });

  test('REG-11: role patient được phép', async () => {
    await runRegister(validRegisterBody({ role: 'patient' }));
    expect(mockUser.create).toHaveBeenCalledWith(expect.objectContaining({ role: 'patient' }));
  });

  test('REG-12: role doctor được phép', async () => {
    await runRegister(validRegisterBody({ role: 'doctor' }));
    expect(mockUser.create).toHaveBeenCalledWith(expect.objectContaining({ role: 'doctor' }));
  });

  test('REG-13: role admin không được đăng ký công khai', async () => {
    const { res } = await runRegister(validRegisterBody({ role: 'admin' }));
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors).toHaveProperty('role');
    expect(mockUser.create).not.toHaveBeenCalled();
  });

  test('REG-14: email đã tồn tại trả 409 và không hash/create', async () => {
    mockUser.findOne.mockResolvedValue(patient());
    const { res } = await runRegister();
    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith({ message: 'Email đã được sử dụng' });
    expect(mockBcrypt.hash).not.toHaveBeenCalled();
    expect(mockUser.create).not.toHaveBeenCalled();
  });

  test('REG-15: hash mật khẩu và tạo user thành công', async () => {
    await runRegister();
    expect(mockBcrypt.hash).toHaveBeenCalledWith('abc123', 10);
    expect(mockUser.create).toHaveBeenCalledWith(expect.objectContaining({
      password: 'hashed-password',
    }));
  });

  test('REG-16: lỗi SequelizeUniqueConstraintError trả 409', async () => {
    mockUser.create.mockRejectedValue(Object.assign(
      new Error('duplicate'), { name: 'SequelizeUniqueConstraintError' },
    ));
    const { res } = await runRegister();
    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith({ message: 'Email đã được sử dụng' });
  });

  test('REG-17: lỗi code 11000 trả 409', async () => {
    mockUser.create.mockRejectedValue(Object.assign(new Error('duplicate'), { code: 11000 }));
    const { res } = await runRegister();
    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith({ message: 'Email đã được sử dụng' });
  });

  test('REG-18: lỗi findOne trả 500', async () => {
    const errorSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
    mockUser.findOne.mockRejectedValue(new Error('database down'));
    const { res } = await runRegister();
    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ message: 'Lỗi hệ thống khi đăng ký' });
    expect(errorSpy).toHaveBeenCalled();
  });

  test('REG-19: lỗi bcrypt.hash trả 500 và không tạo user', async () => {
    jest.spyOn(console, 'error').mockImplementation(() => {});
    mockBcrypt.hash.mockRejectedValue(new Error('bcrypt failed'));
    const { res } = await runRegister();
    expect(res.status).toHaveBeenCalledWith(500);
    expect(mockUser.create).not.toHaveBeenCalled();
  });

  test('REG-20: lỗi User.create thông thường trả 500', async () => {
    jest.spyOn(console, 'error').mockImplementation(() => {});
    mockUser.create.mockRejectedValue(new Error('insert failed'));
    const { res } = await runRegister();
    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ message: 'Lỗi hệ thống khi đăng ký' });
  });

  test('REG-21: sanitizeUser dùng toJSON và xóa password/passwordHash', async () => {
    const created = {
      id: 10,
      role: 'patient',
      toJSON: () => ({
        id: 10,
        role: 'patient',
        password: 'secret',
        passwordHash: 'secret-hash',
      }),
    };
    mockUser.create.mockResolvedValue(created);
    const { res } = await runRegister();
    const returnedUser = res.json.mock.calls[0][0].user;
    expect(returnedUser).toEqual({ id: 10, role: 'patient' });
    expect(returnedUser).not.toHaveProperty('password');
    expect(returnedUser).not.toHaveProperty('passwordHash');
  });

  test('REG-22: sanitizeUser dùng spread khi object không có toJSON', async () => {
    mockUser.create.mockResolvedValue({
      id: 11,
      role: 'patient',
      password: 'secret',
      passwordHash: 'secret-hash',
    });
    const { res } = await runRegister();
    const returnedUser = res.json.mock.calls[0][0].user;
    expect(returnedUser).toEqual({ id: 11, role: 'patient' });
  });
});

describe('LOGIN – login()', () => {
  test('LOG-01: đăng nhập hợp lệ và chuẩn hóa email', async () => {
    mockUser.findOne.mockResolvedValue(patient());
    const { res } = await runLogin();
    expect(mockUser.findOne).toHaveBeenCalledWith({ where: { email: 'user@example.com' } });
    expect(mockBcrypt.compare).toHaveBeenCalledWith('abc123', 'stored-hash');
    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.json.mock.calls[0][0].token).toBe('signed-token');
    expect(res.json.mock.calls[0][0].user).not.toHaveProperty('password');
  });

  test('LOG-02: thiếu email trả 400', async () => {
    const { res } = await runLogin({ email: '', password: 'abc123' });
    expect(res.status).toHaveBeenCalledWith(400);
    expect(mockUser.findOne).not.toHaveBeenCalled();
  });

  test('LOG-03: thiếu mật khẩu trả 400', async () => {
    const { res } = await runLogin({ email: 'user@example.com', password: '' });
    expect(res.status).toHaveBeenCalledWith(400);
    expect(mockUser.findOne).not.toHaveBeenCalled();
  });

  test('LOG-04: email sai định dạng trả 401 và không truy vấn DB', async () => {
    const { res } = await runLogin({ email: 'not-an-email', password: 'abc123' });
    expect(res.status).toHaveBeenCalledWith(401);
    expect(mockUser.findOne).not.toHaveBeenCalled();
  });

  test('LOG-05: không tìm thấy user trả 401', async () => {
    mockUser.findOne.mockResolvedValue(null);
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(mockBcrypt.compare).not.toHaveBeenCalled();
  });

  test('LOG-06: user không có password/passwordHash trả 401', async () => {
    mockUser.findOne.mockResolvedValue({ id: 1, role: 'patient' });
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(mockBcrypt.compare).not.toHaveBeenCalled();
  });

  test('LOG-07: ưu tiên lấy hash từ trường password', async () => {
    mockUser.findOne.mockResolvedValue(patient({ password: 'hash1', passwordHash: 'hash2' }));
    await runLogin();
    expect(mockBcrypt.compare).toHaveBeenCalledWith('abc123', 'hash1');
  });

  test('LOG-08: dùng passwordHash nếu password không có', async () => {
    mockUser.findOne.mockResolvedValue({
      id: 1, role: 'patient', passwordHash: 'hash2', isActive: true,
    });
    await runLogin();
    expect(mockBcrypt.compare).toHaveBeenCalledWith('abc123', 'hash2');
  });

  test('LOG-09: isActive=false trả 403', async () => {
    mockUser.findOne.mockResolvedValue(patient({ isActive: false }));
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(403);
    expect(mockBcrypt.compare).not.toHaveBeenCalled();
  });

  test('LOG-10: status=inactive trả 403', async () => {
    mockUser.findOne.mockResolvedValue(patient({ isActive: true, status: 'inactive' }));
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(403);
    expect(mockBcrypt.compare).not.toHaveBeenCalled();
  });

  test('LOG-11: status=banned trả 403', async () => {
    mockUser.findOne.mockResolvedValue(patient({ isActive: true, status: 'banned' }));
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(403);
    expect(mockBcrypt.compare).not.toHaveBeenCalled();
  });

  test('LOG-12: mật khẩu không khớp trả 401 và không ký token', async () => {
    mockUser.findOne.mockResolvedValue(patient());
    mockBcrypt.compare.mockResolvedValue(false);
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(mockJwt.sign).not.toHaveBeenCalled();
  });

  test('LOG-13: mật khẩu khớp trả 200 và tạo JWT', async () => {
    mockUser.findOne.mockResolvedValue(patient());
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(200);
    expect(mockJwt.sign).toHaveBeenCalledWith(
      { id: 1, role: 'patient' }, 'test-secret', { expiresIn: '7d' },
    );
  });

  test('LOG-14: lỗi User.findOne trả 500', async () => {
    jest.spyOn(console, 'error').mockImplementation(() => {});
    mockUser.findOne.mockRejectedValue(new Error('database down'));
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ message: 'Lỗi hệ thống khi đăng nhập' });
  });

  test('LOG-15: lỗi bcrypt.compare trả 500', async () => {
    jest.spyOn(console, 'error').mockImplementation(() => {});
    mockUser.findOne.mockResolvedValue(patient());
    mockBcrypt.compare.mockRejectedValue(new Error('bcrypt failed'));
    const { res } = await runLogin();
    expect(res.status).toHaveBeenCalledWith(500);
    expect(mockJwt.sign).not.toHaveBeenCalled();
  });

  test('LOG-16: sanitizeUser xóa password và passwordHash khi đăng nhập', async () => {
    mockUser.findOne.mockResolvedValue({
      id: 1,
      role: 'patient',
      password: 'secret',
      toJSON: () => ({
        id: 1,
        role: 'patient',
        password: 'secret',
        passwordHash: 'secret-hash',
      }),
    });
    const { res } = await runLogin();
    expect(res.json.mock.calls[0][0].user).toEqual({ id: 1, role: 'patient' });
  });
});
