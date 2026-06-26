// ============================================================
//  Knowledge Base Cloud Server
//  Express + JSON file storage + token auth
//  No native dependencies required
// ============================================================
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3001;
const ADMIN_KEY = process.env.ADMIN_KEY || 'kb-admin-2026';

// ---------- JSON File Database ----------
const DB_FILE = path.join(__dirname, 'data.json');

function loadDB() {
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf-8'));
  } catch {
    return { users: [], sessions: [], notes: [], categories: [] };
  }
}

function saveDB(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf-8');
}

let dbData = loadDB();

// Throttled save to avoid writing on every request
let saveTimer = null;
function throttledSave() {
  if (saveTimer) clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    saveDB(dbData);
    saveTimer = null;
  }, 100);
}

// Immediate save (for critical operations)
function immediateSave() {
  if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
  saveDB(dbData);
}

// ---------- Helpers ----------
function hashPassword(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
}
function generateSalt() {
  return crypto.randomBytes(32).toString('hex');
}
function generateToken() {
  return crypto.randomBytes(48).toString('hex');
}
function generateId(prefix) {
  return prefix + '-' + Date.now() + '-' + crypto.randomBytes(4).toString('hex');
}

// ---------- Middleware ----------
app.use(express.json({ limit: '50mb' }));
app.use(cors());

// Serve frontend static files
const frontendDir = path.join(__dirname, '..', 'deploy');
app.use(express.static(frontendDir));

// Serve admin panel
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'admin.html'));
});

// Auth middleware
function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: '未登录' });
  const session = dbData.sessions.find(s => s.token === token);
  if (!session) return res.status(401).json({ error: '登录已过期' });
  const user = dbData.users.find(u => u.id === session.user_id);
  if (!user) return res.status(401).json({ error: '用户不存在' });
  req.user = { id: user.id, username: user.username, createdAt: user.createdAt };
  req.token = token;
  next();
}

// Admin auth middleware
function adminAuth(req, res, next) {
  const key = req.headers['x-admin-key'] || req.body?.adminKey || req.query?.adminKey;
  if (key !== ADMIN_KEY) return res.status(403).json({ error: '管理员密钥错误' });
  next();
}

// ============================================================
//  Auth Routes
// ============================================================

// Login
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: '请输入用户名和密码' });

  const user = dbData.users.find(u => u.username === username);
  if (!user) return res.status(401).json({ error: '账号不存在，请联系管理员创建账号' });

  const hash = hashPassword(password, user.passwordSalt);
  if (hash !== user.passwordHash) return res.status(401).json({ error: '密码错误' });

  const token = generateToken();
  dbData.sessions.push({ token, user_id: user.id, createdAt: Date.now() });
  immediateSave();

  res.json({
    token,
    user: { id: user.id, username: user.username, createdAt: user.createdAt }
  });
});

// Logout
app.post('/api/logout', auth, (req, res) => {
  dbData.sessions = dbData.sessions.filter(s => s.token !== req.token);
  immediateSave();
  res.json({ ok: true });
});

// Verify token (for auto-login)
app.get('/api/me', auth, (req, res) => {
  res.json({ user: req.user });
});

// ============================================================
//  Admin Routes
// ============================================================

// List all users
app.get('/api/admin/users', adminAuth, (req, res) => {
  const users = dbData.users.map(u => ({
    id: u.id, username: u.username, createdAt: u.createdAt,
    noteCount: dbData.notes.filter(n => n.ownerId === u.id).length
  })).sort((a, b) => b.createdAt - a.createdAt);
  res.json(users);
});

// Create user
app.post('/api/admin/users', adminAuth, (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: '请输入用户名和密码' });
  if (username.length < 2) return res.status(400).json({ error: '用户名至少2个字符' });
  if (password.length < 4) return res.status(400).json({ error: '密码至少4个字符' });

  if (dbData.users.find(u => u.username === username)) {
    return res.status(409).json({ error: '用户名已存在' });
  }

  const salt = generateSalt();
  const hash = hashPassword(password, salt);
  const id = generateId('user');
  const newUser = { id, username, passwordHash: hash, passwordSalt: salt, createdAt: Date.now() };
  dbData.users.push(newUser);

  // Create default categories for new user
  const defaultCats = [
    { name: '技术学习', icon: '\u{1F4BB}', color: '#534AB7' },
    { name: '读书笔记', icon: '\u{1F4DA}', color: '#0F6E56' },
    { name: '语言学习', icon: '\u{1F310}', color: '#185FA5' },
    { name: '思维模型', icon: '\u{1F9E0}', color: '#854F0B' },
    { name: '其他', icon: '\u{1F4DD}', color: '#636363' }
  ];
  defaultCats.forEach((c, i) => {
    dbData.categories.push({
      id: generateId('cat'), ownerId: id, name: c.name, icon: c.icon,
      color: c.color, sortOrder: i, createdAt: Date.now()
    });
  });

  immediateSave();
  res.json({ id, username, createdAt: Date.now() });
});

// Delete user
app.delete('/api/admin/users/:id', adminAuth, (req, res) => {
  const { id } = req.params;
  dbData.notes = dbData.notes.filter(n => n.ownerId !== id);
  dbData.categories = dbData.categories.filter(c => c.ownerId !== id);
  dbData.sessions = dbData.sessions.filter(s => s.user_id !== id);
  const before = dbData.users.length;
  dbData.users = dbData.users.filter(u => u.id !== id);
  if (dbData.users.length === before) return res.status(404).json({ error: '用户不存在' });
  immediateSave();
  res.json({ ok: true });
});

// Reset password
app.put('/api/admin/users/:id/password', adminAuth, (req, res) => {
  const { id } = req.params;
  const { password } = req.body;
  if (!password || password.length < 4) return res.status(400).json({ error: '密码至少4个字符' });

  const user = dbData.users.find(u => u.id === id);
  if (!user) return res.status(404).json({ error: '用户不存在' });

  const salt = generateSalt();
  user.passwordHash = hashPassword(password, salt);
  user.passwordSalt = salt;
  dbData.sessions = dbData.sessions.filter(s => s.user_id !== id);
  immediateSave();
  res.json({ ok: true });
});

// ============================================================
//  Sync Routes (notes + categories)
// ============================================================

// Full sync: get all notes + categories for current user
app.get('/api/sync', auth, (req, res) => {
  const notes = dbData.notes
    .filter(n => n.ownerId === req.user.id)
    .map(n => ({
      id: n.id, ownerId: n.ownerId, title: n.title, content: n.content,
      catId: n.catId, tags: n.tags || [], createdAt: n.createdAt, updatedAt: n.updatedAt
    }));
  const categories = dbData.categories
    .filter(c => c.ownerId === req.user.id)
    .map(c => ({
      id: c.id, ownerId: c.ownerId, name: c.name, icon: c.icon,
      color: c.color, createdAt: c.createdAt
    }));

  res.json({ notes, categories, serverTime: Date.now() });
});

// Upsert note
app.put('/api/notes', auth, (req, res) => {
  const note = req.body;
  if (!note.id) return res.status(400).json({ error: '缺少笔记ID' });

  const existing = dbData.notes.find(n => n.id === note.id);
  if (existing && existing.ownerId !== req.user.id) {
    return res.status(403).json({ error: '无权操作此笔记' });
  }

  const noteData = {
    id: note.id,
    ownerId: req.user.id,
    title: note.title || '无标题',
    content: note.content || '',
    catId: note.catId || null,
    tags: note.tags || [],
    createdAt: note.createdAt || Date.now(),
    updatedAt: note.updatedAt || Date.now()
  };

  if (existing) {
    Object.assign(existing, noteData);
  } else {
    dbData.notes.push(noteData);
  }
  throttledSave();
  res.json({ ok: true, updatedAt: noteData.updatedAt });
});

// Delete note
app.delete('/api/notes/:id', auth, (req, res) => {
  const { id } = req.params;
  const note = dbData.notes.find(n => n.id === id);
  if (!note) return res.json({ ok: true });
  if (note.ownerId !== req.user.id) return res.status(403).json({ error: '无权操作' });
  dbData.notes = dbData.notes.filter(n => n.id !== id);
  throttledSave();
  res.json({ ok: true });
});

// Upsert category
app.put('/api/categories', auth, (req, res) => {
  const cat = req.body;
  if (!cat.id) return res.status(400).json({ error: '缺少分类ID' });

  const existing = dbData.categories.find(c => c.id === cat.id);
  if (existing && existing.ownerId !== req.user.id) {
    return res.status(403).json({ error: '无权操作' });
  }

  const catData = {
    id: cat.id,
    ownerId: req.user.id,
    name: cat.name || '未命名',
    icon: cat.icon || '',
    color: cat.color || '',
    sortOrder: cat.sortOrder || 0,
    createdAt: cat.createdAt || Date.now()
  };

  if (existing) {
    Object.assign(existing, catData);
  } else {
    dbData.categories.push(catData);
  }
  throttledSave();
  res.json({ ok: true });
});

// Delete category
app.delete('/api/categories/:id', auth, (req, res) => {
  const { id } = req.params;
  const cat = dbData.categories.find(c => c.id === id);
  if (!cat) return res.json({ ok: true });
  if (cat.ownerId !== req.user.id) return res.status(403).json({ error: '无权操作' });

  // Move notes in this category to "other" category
  const otherCat = dbData.categories.find(c => c.ownerId === req.user.id && c.name === '其他');
  if (otherCat) {
    dbData.notes.forEach(n => {
      if (n.catId === id && n.ownerId === req.user.id) {
        n.catId = otherCat.id;
      }
    });
  }

  dbData.categories = dbData.categories.filter(c => c.id !== id);
  throttledSave();
  res.json({ ok: true });
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: Date.now() });
});

// SPA fallback: serve index.html for non-API routes
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/admin')) return next();
  res.sendFile(path.join(frontendDir, 'index.html'));
});

// ---------- Start ----------
app.listen(PORT, '0.0.0.0', () => {
  console.log(`\n  Knowledge Base Server running at http://localhost:${PORT}`);
  console.log(`  Admin panel: http://localhost:${PORT}/admin`);
  console.log(`  Admin key: ${ADMIN_KEY}\n`);
});
