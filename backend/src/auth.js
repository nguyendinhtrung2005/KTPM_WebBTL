import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import 'dotenv/config';
// === Đổi import này cho khớp với cấu trúc DB / Model của bạn ===
import User from '../models/User.js';

const secret = () => process.env.JWT_SECRET || 'dev-secret';
const SALT_ROUNDS = Number(process.env.BCRYPT_ROUNDS) || 10;
const ALLOWED_REGISTER_ROLES = ['patient', 'doctor']; // Tuỳ chỉnh nếu test cần chọn role

export const sign = (u) =>
  jwt.sign({ id: u.id, role: u.role }, secret(), { expiresIn: '7d' });

// auth() chỉ yêu cầu đăng nhập; auth('admin','doctor') yêu cầu đúng vai trò
export const auth = (...roles) => (req, res, next) => {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : authHeader.trim();

    if (!token) {
      return res.status(401).json({ message: 'Vui lòng đăng nhập' });
    }

    req.user = jwt.verify(token, secret());
  } catch {
    return res.status(401).json({ message: 'Vui lòng đăng nhập' });
  }

  if (roles.length && !roles.includes(req.user.role)) {
    return res
      .status(403)
      .json({ message: 'Bạn không có quyền thực hiện thao tác này' });
  }

  next();
};

const normalizeEmail = (email) =>
  typeof email === 'string' ? email.trim().toLowerCase() : '';

const isValidEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

const sanitizeUser = (user) => {
  const plain = typeof user.toJSON === 'function' ? user.toJSON() : { ...user };
  delete plain.password;
  delete plain.passwordHash;
  return plain;
};

/**
 * Đăng ký tài khoản mới
 * Body mong đợi: { name / fullName, email, password, role? }
 */
export const register = async (req, res) => {
  try {
    const rawName = req.body?.fullName ?? req.body?.name ?? '';
    const name = typeof rawName === 'string' ? rawName.trim() : '';
    const email = normalizeEmail(req.body?.email);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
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
    if (requestedRole && !ALLOWED_REGISTER_ROLES.includes(requestedRole)) {
      errors.role = 'Vai trò đăng ký không hợp lệ';
    }

    if (Object.keys(errors).length > 0) {
      return res.status(400).json({
        message: 'Dữ liệu đăng ký không hợp lệ',
        errors,
      });
    }

    // Kiểm tra email đã tồn tại chưa (đổi cách gọi nếu dùng SQL / Prisma / Mongoose khác)
    const existingUser = await User.findOne({ where: { email } });
    if (existingUser) {
      return res.status(409).json({ message: 'Email đã được sử dụng' });
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
    const role = requestedRole || 'patient';

    const createdUser = await User.create({
      name,
      fullName: name,
      email,
      password: passwordHash,
      role,
    });

    const token = sign(createdUser);

    return res.status(201).json({
      message: 'Đăng ký thành công',
      token,
      user: sanitizeUser(createdUser),
    });
  } catch (err) {
    // Bắt lỗi unique constraint từ DB nếu race condition xảy ra
    if (err?.name === 'SequelizeUniqueConstraintError' || err?.code === 11000) {
      return res.status(409).json({ message: 'Email đã được sử dụng' });
    }
    console.error('Register error:', err);
    return res.status(500).json({ message: 'Lỗi hệ thống khi đăng ký' });
  }
};

/**
 * Đăng nhập bằng email và mật khẩu
 * Body mong đợi: { email, password }
 */
export const login = async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!email || !password) {
      return res.status(400).json({
        message: 'Vui lòng nhập đầy đủ email và mật khẩu',
      });
    }

    if (!isValidEmail(email)) {
      return res.status(401).json({
        message: 'Email hoặc mật khẩu không chính xác',
      });
    }

    const user = await User.findOne({ where: { email } });
    const storedHash = user?.password || user?.passwordHash || '';

    if (!user || !storedHash) {
      return res.status(401).json({
        message: 'Email hoặc mật khẩu không chính xác',
      });
    }

    // Nếu tài khoản bị khoá/ngừng hoạt động (nếu schema có cột isActive / status)
    if (user.isActive === false || user.status === 'inactive' || user.status === 'banned') {
      return res.status(403).json({
        message: 'Tài khoản đã bị vô hiệu hoá',
      });
    }

    const isMatch = await bcrypt.compare(password, storedHash);
    if (!isMatch) {
      return res.status(401).json({
        message: 'Email hoặc mật khẩu không chính xác',
      });
    }

    const token = sign(user);

    return res.status(200).json({
      message: 'Đăng nhập thành công',
      token,
      user: sanitizeUser(user),
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ message: 'Lỗi hệ thống khi đăng nhập' });
  }
};