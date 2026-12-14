
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import 'dotenv/config';
import { q } from './db.js';

const secret = () => process.env.JWT_SECRET || 'dev-secret';
const SALT_ROUNDS = Number(process.env.BCRYPT_ROUNDS) || 10;

const ALLOWED_REGISTER_ROLES = ['patient', 'doctor'];

// Tạo JWT
export const sign = (u) =>
  jwt.sign(
    { id: u.id, role: u.role },
    secret(),
    { expiresIn: '7d' }
  );

// Middleware xác thực và phân quyền
export const auth = (...roles) => (req, res, next) => {
  try {
    const authHeader = req.headers.authorization || '';

    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : authHeader.trim();

    if (!token) {
      return res.status(401).json({
        message: 'Vui lòng đăng nhập'
      });
    }

    req.user = jwt.verify(token, secret());

  } catch {
    return res.status(401).json({
      message: 'Vui lòng đăng nhập'
    });
  }

  if (roles.length && !roles.includes(req.user.role)) {
    return res.status(403).json({
      message: 'Bạn không có quyền thực hiện thao tác này'
    });
  }

  next();
};

// Chuẩn hóa email
const normalizeEmail = (email) =>
  typeof email === 'string'
    ? email.trim().toLowerCase()
    : '';

// Kiểm tra email
const isValidEmail = (email) =>
  /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

// Loại bỏ mật khẩu khỏi dữ liệu trả về
const sanitizeUser = (user) => {
  const plain = { ...user };

  delete plain.password;
  delete plain.password_hash;
  delete plain.passwordHash;

  return plain;
};

// =========================
// ĐĂNG KÝ
// =========================
export const register = async (req, res) => {
  try {
    const rawName = req.body?.fullName ?? req.body?.name ?? '';
    const name = typeof rawName === 'string'
      ? rawName.trim()
      : '';

    const email = normalizeEmail(req.body?.email);

    const password = typeof req.body?.password === 'string'
      ? req.body.password
      : '';

    const requestedRole = req.body?.role;

    const errors = {};

    if (!name || name.length < 2) {
      errors.name = 'Họ tên phải có ít nhất 2 ký tự';
    }

    if (!email || !isValidEmail(email)) {
      errors.email = 'Email không hợp lệ';
    }

    if (!password || password.length < 6) {
      errors.password = 'Mật khẩu phải có ít nhất 6 ký tự';
    }

    if (
      requestedRole &&
      !ALLOWED_REGISTER_ROLES.includes(requestedRole)
    ) {
      errors.role = 'Vai trò đăng ký không hợp lệ';
    }

    if (Object.keys(errors).length > 0) {
      return res.status(400).json({
        message: 'Dữ liệu đăng ký không hợp lệ',
        errors
      });
    }

    // Kiểm tra email đã tồn tại
    const existingUser = await q(
      'SELECT id FROM users WHERE email = ? LIMIT 1',
      [email]
    );

    if (existingUser.length > 0) {
      return res.status(409).json({
        message: 'Email đã được sử dụng'
      });
    }

    // Mã hóa mật khẩu
    const passwordHash = await bcrypt.hash(
      password,
      SALT_ROUNDS
    );

    const role = requestedRole || 'patient';

    // Thêm người dùng vào MySQL
    const result = await q(
      `INSERT INTO users
       (name, email, password_hash, phone, role)
       VALUES (?, ?, ?, ?, ?)`,
      [
        name,
        email,
        passwordHash,
        req.body?.phone || null,
        role
      ]
    );

    const user = {
      id: result.insertId,
      name,
      email,
      phone: req.body?.phone || null,
      role
    };

    const token = sign(user);

    return res.status(201).json({
      message: 'Đăng ký thành công',
      token,
      user: sanitizeUser(user)
    });

  } catch (err) {
    if (err?.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({
        message: 'Email đã được sử dụng'
      });
    }

    console.error('Register error:', err);

    return res.status(500).json({
      message: 'Lỗi hệ thống khi đăng ký'
    });
  }
};

// =========================
// ĐĂNG NHẬP
// =========================
export const login = async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);

    const password = typeof req.body?.password === 'string'
      ? req.body.password
      : '';

    if (!email || !password) {
      return res.status(400).json({
        message: 'Vui lòng nhập đầy đủ email và mật khẩu'
      });
    }

    if (!isValidEmail(email)) {
      return res.status(401).json({
        message: 'Email hoặc mật khẩu không chính xác'
      });
    }

    // Tìm tài khoản trong MySQL
    const users = await q(
      'SELECT * FROM users WHERE email = ? LIMIT 1',
      [email]
    );

    const user = users[0];

    if (!user || !user.password_hash) {
      return res.status(401).json({
        message: 'Email hoặc mật khẩu không chính xác'
      });
    }

    // Kiểm tra trạng thái tài khoản nếu có trường tương ứng
    if (
      user.isActive === false ||
      user.status === 'inactive' ||
      user.status === 'banned'
    ) {
      return res.status(403).json({
        message: 'Tài khoản đã bị vô hiệu hóa'
      });
    }

    // So sánh mật khẩu
    const isMatch = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!isMatch) {
      return res.status(401).json({
        message: 'Email hoặc mật khẩu không chính xác'
      });
    }

    const token = sign(user);

    return res.status(200).json({
      message: 'Đăng nhập thành công',
      token,
      user: sanitizeUser(user)
    });

  } catch (err) {
    console.error('Login error:', err);

    return res.status(500).json({
      message: 'Lỗi hệ thống khi đăng nhập'
    });
  }
};
