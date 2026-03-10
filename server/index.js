const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'vaultmsg-change-this-in-production';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'changeme';

app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

const users = {};        // username -> user object
const messages = {};
const userSockets = {};
const codeToUser = {};

function getRoomId(a, b) { return [a, b].sort().join('::'); }

function genCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = 'VAULT-';
  for (let i = 0; i < 4; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return code;
}

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Invalid token' }); }
}

function adminMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (!decoded.isAdmin) return res.status(403).json({ error: 'Not admin' });
    req.admin = decoded;
    next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

// ── Auth ──────────────────────────────────────────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Fill in all fields' });
  if (username.length < 3) return res.status(400).json({ error: 'Username must be 3+ characters' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be 6+ characters' });
  if (users[username.toLowerCase()]) return res.status(409).json({ error: 'Username already taken' });

  const passwordHash = await bcrypt.hash(password, 10);
  const id = uuidv4();
  let friendCode;
  do { friendCode = genCode(); } while (codeToUser[friendCode]);

  // Account starts as PENDING — not approved yet
  users[username.toLowerCase()] = {
    id, username, passwordHash, friendCode,
    approved: false,
    banned: false,
    joinedAt: Date.now(),
    friends: new Set(),
    pendingIn: new Set(),
    pendingOut: new Set()
  };
  codeToUser[friendCode] = username;

  res.json({ pending: true, message: 'Account created! Waiting for admin approval before you can log in.' });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users[username?.toLowerCase()];
  if (!user) return res.status(401).json({ error: 'Wrong username or password' });
  if (user.banned) return res.status(403).json({ error: 'Your account has been banned.' });
  if (!user.approved) return res.status(403).json({ error: 'Your account is pending approval. Please wait for an admin to approve you.' });
  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ error: 'Wrong username or password' });
  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username: user.username, id: user.id, friendCode: user.friendCode });
});

// ── Admin login ───────────────────────────────────────────────────────────────
app.post('/api/admin/login', (req, res) => {
  const { password } = req.body;
  if (!password || password !== ADMIN_PASSWORD) return res.status(401).json({ error: 'Invalid admin password' });
  const token = jwt.sign({ isAdmin: true }, JWT_SECRET, { expiresIn: '4h' });
  res.json({ token });
});

// ── Admin routes ──────────────────────────────────────────────────────────────
app.get('/api/admin/users', adminMiddleware, (req, res) => {
  const list = Object.values(users).map(u => ({
    id: u.id, username: u.username, friendCode: u.friendCode,
    approved: u.approved, banned: u.banned,
    online: !!userSockets[u.username],
    joinedAt: u.joinedAt,
    friendCount: u.friends.size,
    messageCount: Object.keys(messages)
      .filter(k => k.includes(u.username))
      .reduce((acc, k) => acc + messages[k].filter(m => m.from === u.username).length, 0)
  }));
  res.json(list);
});

app.get('/api/admin/pending', adminMiddleware, (req, res) => {
  const list = Object.values(users)
    .filter(u => !u.approved && !u.banned)
    .map(u => ({ id: u.id, username: u.username, joinedAt: u.joinedAt }));
  res.json(list);
});

app.post('/api/admin/approve', adminMiddleware, (req, res) => {
  const { username } = req.body;
  const user = users[username?.toLowerCase()];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.approved = true;
  // Notify them if they're somehow connected (shouldn't be, but just in case)
  const sock = userSockets[username];
  if (sock) io.to(sock).emit('approved');
  res.json({ ok: true });
});

app.post('/api/admin/reject', adminMiddleware, (req, res) => {
  const { username } = req.body;
  const uname = username?.toLowerCase();
  const user = users[uname];
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.friendCode) delete codeToUser[user.friendCode];
  delete users[uname];
  res.json({ ok: true });
});

app.post('/api/admin/ban', adminMiddleware, (req, res) => {
  const { username } = req.body;
  const user = users[username?.toLowerCase()];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.banned = true;
  const sock = userSockets[username];
  if (sock) io.to(sock).emit('banned');
  res.json({ ok: true });
});

app.post('/api/admin/unban', adminMiddleware, (req, res) => {
  const { username } = req.body;
  const user = users[username?.toLowerCase()];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.banned = false;
  res.json({ ok: true });
});

app.delete('/api/admin/user/:username', adminMiddleware, (req, res) => {
  const uname = req.params.username.toLowerCase();
  const user = users[uname];
  if (!user) return res.status(404).json({ error: 'User not found' });
  const sock = userSockets[user.username];
  if (sock) io.to(sock).emit('banned');
  user.friends.forEach(f => { const fu = users[f.toLowerCase()]; if (fu) fu.friends.delete(user.username); });
  if (user.friendCode) delete codeToUser[user.friendCode];
  delete users[uname];
  res.json({ ok: true });
});

app.get('/api/admin/stats', adminMiddleware, (req, res) => {
  const all = Object.values(users);
  res.json({
    totalUsers: all.filter(u => u.approved).length,
    pendingCount: all.filter(u => !u.approved && !u.banned).length,
    onlineUsers: Object.keys(userSockets).length,
    bannedCount: all.filter(u => u.banned).length,
    totalMessages: Object.values(messages).reduce((a, b) => a + b.length, 0)
  });
});

// ── Friends ───────────────────────────────────────────────────────────────────
app.post('/api/friends/request', authMiddleware, (req, res) => {
  const { code } = req.body;
  if (!code) return res.status(400).json({ error: 'No code provided' });
  const normalized = code.trim().toUpperCase();
  const targetUsername = codeToUser[normalized];
  if (!targetUsername) return res.status(404).json({ error: 'Friend code not found' });
  if (targetUsername === req.user.username) return res.status(400).json({ error: "That's your own code!" });
  const me = users[req.user.username.toLowerCase()];
  const them = users[targetUsername.toLowerCase()];
  if (!me || !them) return res.status(404).json({ error: 'User not found' });
  if (them.banned || !them.approved) return res.status(403).json({ error: 'User not found' });
  if (me.friends.has(targetUsername)) return res.status(409).json({ error: 'Already friends!' });
  if (me.pendingOut.has(targetUsername)) return res.status(409).json({ error: 'Request already sent!' });
  me.pendingOut.add(targetUsername);
  them.pendingIn.add(req.user.username);
  const recipSock = userSockets[targetUsername];
  if (recipSock) io.to(recipSock).emit('friend_request', { from: req.user.username });
  res.json({ ok: true, to: targetUsername });
});

app.post('/api/friends/accept', authMiddleware, (req, res) => {
  const { username: fromUsername } = req.body;
  const me = users[req.user.username.toLowerCase()];
  const them = users[fromUsername?.toLowerCase()];
  if (!me || !them) return res.status(404).json({ error: 'User not found' });
  if (!me.pendingIn.has(fromUsername)) return res.status(400).json({ error: 'No pending request' });
  me.pendingIn.delete(fromUsername);
  them.pendingOut.delete(req.user.username);
  me.friends.add(fromUsername);
  them.friends.add(req.user.username);
  const theirSock = userSockets[fromUsername];
  if (theirSock) io.to(theirSock).emit('friend_accepted', { by: req.user.username, online: !!userSockets[req.user.username] });
  res.json({ ok: true, username: them.username, online: !!userSockets[fromUsername] });
});

app.post('/api/friends/decline', authMiddleware, (req, res) => {
  const { username: fromUsername } = req.body;
  const me = users[req.user.username.toLowerCase()];
  const them = users[fromUsername?.toLowerCase()];
  if (!me) return res.status(404).json({ error: 'Not found' });
  me.pendingIn.delete(fromUsername);
  if (them) them.pendingOut.delete(req.user.username);
  res.json({ ok: true });
});

app.get('/api/friends/pending', authMiddleware, (req, res) => {
  const me = users[req.user.username.toLowerCase()];
  if (!me) return res.status(404).json({ error: 'Not found' });
  res.json(Array.from(me.pendingIn).map(u => ({ username: u })));
});

app.get('/api/friends', authMiddleware, (req, res) => {
  const user = users[req.user.username.toLowerCase()];
  if (!user) return res.status(404).json({ error: 'Not found' });
  const list = Array.from(user.friends).map(name => {
    const u = users[name.toLowerCase()];
    return u ? { id: u.id, username: u.username, online: !!userSockets[u.username] } : null;
  }).filter(Boolean);
  res.json(list);
});

app.get('/api/messages/:other', authMiddleware, (req, res) => {
  const roomId = getRoomId(req.user.username, req.params.other);
  res.json(messages[roomId] || []);
});

// ── Socket ────────────────────────────────────────────────────────────────────
io.use((socket, next) => {
  try { socket.user = jwt.verify(socket.handshake.auth.token, JWT_SECRET); next(); }
  catch { next(new Error('Auth failed')); }
});

io.on('connection', (socket) => {
  const username = socket.user.username;
  const user = users[username?.toLowerCase()];
  if (!user || user.banned || !user.approved) { socket.emit('banned'); socket.disconnect(); return; }
  userSockets[username] = socket.id;
  user.friends.forEach(f => {
    const s = userSockets[f];
    if (s) io.to(s).emit('user_status', { username, online: true });
  });

  socket.on('send_message', (data) => {
    const { to, text } = data;
    if (!to || !text) return;
    const roomId = getRoomId(username, to);
    if (!messages[roomId]) messages[roomId] = [];
    const msg = { id: uuidv4(), from: username, to, text, timestamp: Date.now() };
    messages[roomId].push(msg);
    const recipSock = userSockets[to];
    if (recipSock) io.to(recipSock).emit('new_message', msg);
    socket.emit('message_sent', msg);
  });

  socket.on('typing', ({ to, typing }) => {
    const s = userSockets[to];
    if (s) io.to(s).emit('typing', { from: username, typing });
  });

  socket.on('disconnect', () => {
    delete userSockets[username];
    if (user) {
      user.friends.forEach(f => {
        const s = userSockets[f];
        if (s) io.to(s).emit('user_status', { username, online: false });
      });
    }
  });
});

server.listen(PORT, () => console.log(`VaultMsg running on port ${PORT}`));
