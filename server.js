const express = require('express');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

// ===== DB =====
const dataDir = process.env.RAILWAY_VOLUME_MOUNT_PATH || path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

const db = new Database(path.join(dataDir, 'game.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password   TEXT NOT NULL,
    gender     TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`);

// ===== VALIDATE =====
function check(username, password, gender) {
  if (typeof username !== 'string' || typeof password !== 'string')
    return 'Dữ liệu không hợp lệ';
  if (username.length < 5)
    return 'Tên tài khoản phải ít nhất 5 ký tự';
  if (/\s/.test(username))
    return 'Tên tài khoản không được có dấu cách';
  if (password.length <= 5)
    return 'Mật khẩu phải trên 5 ký tự';
  if (!['Nam', 'Nữ', 'Khác'].includes(gender))
    return 'Giới tính không hợp lệ';
  return null;
}

// ===== ĐĂNG KÝ =====
app.post('/api/register', async (req, res) => {
  try {
    const { username, password, gender } = req.body || {};

    const err = check(username, password, gender);
    if (err) return res.status(400).json({ success: false, error: err });

    const dup = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
    if (dup) return res.status(409).json({ success: false, error: 'Tên tài khoản đã tồn tại' });

    const hash = await bcrypt.hash(password, 10);
    db.prepare('INSERT INTO users (username, password, gender) VALUES (?, ?, ?)')
      .run(username, hash, gender);

    res.json({ success: true, message: 'Đăng ký thành công' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, error: 'Lỗi server' });
  }
});

// ===== ĐĂNG NHẬP =====
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const FAIL = { success: false, error: 'Sai tài khoản hoặc mật khẩu' };

    if (typeof username !== 'string' || typeof password !== 'string')
      return res.status(400).json({ success: false, error: 'Dữ liệu không hợp lệ' });

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user) return res.status(401).json(FAIL);

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json(FAIL);

    res.json({
      success: true,
      message: 'Đăng nhập thành công',
      user: { username: user.username, gender: user.gender }
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, error: 'Lỗi server' });
  }
});

app.get('/', (req, res) => res.json({ status: 'ok' }));

app.listen(PORT, () => console.log(`🎮 Server port ${PORT}`));rror: 'Sai tài khoản hoặc mật khẩu' };

    const lookup = hashLookup(username);
    const row = db.prepare('SELECT * FROM _sys_cache_v2 WHERE h = ?').get(lookup);

    if (!row) {
      // Hash dummy để chống timing attack
      await bcrypt.compare(password, '$2a$12$abcdefghijklmnopqrstuvabcdefghijklmnopqrstuvabcdefghij');
      return res.status(401).json(FAIL);
    }

    // Giải mã username thật để check lại (double-check chống collision)
    const realUser = decrypt(row.u);
    if (realUser.toLowerCase() !== username.toLowerCase()) {
      return res.status(401).json(FAIL);
    }

    // So pass với pepper + salt của user
    const peppered = password + process.env.PEPPER + row.s;
    const ok = await bcrypt.compare(peppered, row.p);
    if (!ok) return res.status(401).json(FAIL);

    // Giải mã gender
    const gender = decrypt(row.g);

    res.json({
      success: true,
      message: 'Đăng nhập thành công',
      user: { username: realUser, gender }
    });
  } catch (e) {
    console.error('Login:', e);
    res.status(500).json({ success: false, error: 'Lỗi server' });
  }
});

app.get('/', (req, res) => res.json({ status: 'ok' }));

app.listen(PORT, () => {
  console.log(`🎮 Server chạy port ${PORT}`);
});

process.on('SIGTERM', () => { db.close(); process.exit(0); });sh dummy để thời gian phản hồi giống nhau (chống timing attack)
      await bcrypt.compare(password, '$2a$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidin');
      return res.status(401).json(FAIL);
    }

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) {
      db.prepare('INSERT INTO login_logs (user_id, username, ip, success) VALUES (?, ?, ?, 0)')
        .run(user.id, username, ip);
      return res.status(401).json(FAIL);
    }

    // Cập nhật last_login
    db.prepare('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?').run(user.id);
    db.prepare('INSERT INTO login_logs (user_id, username, ip, success) VALUES (?, ?, ?, 1)')
      .run(user.id, username, ip);

    const token = createToken(user);

    res.json({
      success: true,
      message: 'Đăng nhập thành công',
      token,
      user: { id: user.id, username: user.username, gender: user.gender }
    });
  } catch (e) {
    console.error('Login error:', e);
    res.status(500).json({ success: false, error: 'Lỗi server' });
  }
});

// ===== API: VERIFY TOKEN =====
app.post('/api/verify', (req, res) => {
  const { token } = req.body || {};
  if (!token) return res.status(400).json({ success: false, error: 'Thiếu token' });

  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: 'game-server' });
    res.json({ success: true, user: payload });
  } catch {
    res.status(401).json({ success: false, error: 'Token không hợp lệ hoặc hết hạn' });
  }
});

// ===== HEALTH =====
app.get('/', (req, res) => res.json({ status: 'ok', service: 'game-auth-server' }));

// ===== START =====
app.listen(PORT, () => {
  console.log(`🎮 Game server chạy tại port ${PORT}`);
});

// Graceful shutdown (Railway gửi SIGTERM khi deploy)
process.on('SIGTERM', () => {
  console.log('👋 Đang tắt server...');
  db.close();
  process.exit(0);
});