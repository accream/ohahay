const express = require('express');
const session = require('express-session');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

/* ---------- Database: one file, rbac.db, created on first run ---------- */
const db = new Database(path.join(__dirname, 'rbac.db'));
db.pragma('foreign_keys = ON');
db.exec(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));

const hashPw = pw => {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
};
const checkPw = (pw, stored) => {
  const [salt, hash] = stored.split(':');
  const a = Buffer.from(hash, 'hex'), b = crypto.scryptSync(pw, salt, 64);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};

// Starting data: 3 roles and 3 demo accounts (only added when the tables are empty)
if (db.prepare('SELECT COUNT(*) AS n FROM roles').get().n === 0) {
  const r = db.prepare('INSERT INTO roles(name,label,page) VALUES(?,?,?)');
  r.run('admin', 'Admin', 'admin-dashboard.html');
  r.run('manager', 'Manager', 'manager-dashboard.html');
  r.run('staff', 'Staff', 'staff-dashboard.html');
}
if (db.prepare('SELECT COUNT(*) AS n FROM users').get().n === 0) {
  const u = db.prepare('INSERT INTO users(username,full_name,password_hash,role) VALUES(?,?,?,?)');
  u.run('admin', 'Admin User', hashPw('admin123'), 'admin');
  u.run('manager', 'Manager User', hashPw('manager123'), 'manager');
  u.run('staff', 'Staff User', hashPw('staff123'), 'staff');
}

const roles = () => db.prepare('SELECT * FROM roles ORDER BY name').all();
const homeOf = role => '/dashboard/' + db.prepare('SELECT page FROM roles WHERE name=?').get(role).page;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* ---------- App + sessions ---------- */
const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', maxAge: 1000 * 60 * 60 * 8 },
}));

// RBAC guard. Not logged in -> login page. Wrong role -> that person's own dashboard.
const requireRole = role => (req, res, next) => {
  const u = req.session.user;
  if (!u) return res.redirect('/index.html');
  if (u.role !== role) return res.redirect(homeOf(u.role));
  next();
};

function render(res, file, vars) {
  let html = fs.readFileSync(path.join(__dirname, 'views', file), 'utf8');
  for (const k in vars) html = html.split('{{' + k + '}}').join(vars[k]);
  res.send(html);
}

/* ---------- Login / logout ---------- */
const fails = new Map(); // username -> { n, until }  (5 wrong tries = 30 second lock)

app.get(['/', '/index.html'], (req, res, next) => {
  if (req.session.user) return res.redirect(homeOf(req.session.user.role)); // already logged in
  next();
});

app.post('/login', (req, res) => {
  const username = (req.body.username || '').trim().toLowerCase();
  const bad = msg => res.redirect('/index.html?error=' + encodeURIComponent(msg));
  const f = fails.get(username) || { n: 0, until: 0 };
  if (Date.now() < f.until) return bad('Too many tries. Wait 30 seconds.');

  const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!user || !checkPw(req.body.password || '', user.password_hash)) {
    f.n++; if (f.n >= 5) { f.until = Date.now() + 30000; f.n = 0; }
    fails.set(username, f);
    return bad('Invalid username or password.');
  }
  fails.delete(username);
  db.prepare("UPDATE users SET last_login=datetime('now') WHERE id=?").run(user.id);
  req.session.regenerate(() => {
    req.session.user = { id: user.id, username: user.username, name: user.full_name, role: user.role };
    res.redirect(homeOf(user.role)); // <-- sends each role to its own dashboard
  });
});

app.post('/logout', (req, res) => req.session.destroy(() => res.redirect('/index.html')));

/* ---------- Dashboards (one guarded route per role, read from the roles table) ---------- */
roles().forEach(r => {
  app.get('/dashboard/' + r.page, requireRole(r.name), (req, res) => {
    const vars = { username: esc(req.session.user.username), name: esc(req.session.user.name), flash: esc(req.query.msg || '') };
    if (r.name === 'admin') {
      const rows = db.prepare('SELECT id,username,full_name,role,created_at,last_login FROM users ORDER BY id').all();
      vars.users_table = rows.map(u => `<tr><td>${u.id}</td><td>${esc(u.username)}</td><td>${esc(u.full_name)}</td><td><span class="badge ${esc(u.role)}">${esc(u.role)}</span></td><td>${esc(u.created_at)}</td><td>${esc(u.last_login || '-')}</td><td>` +
        (u.id === req.session.user.id ? '(you)' : `<form action="/admin/users/${u.id}/delete" method="post"><button class="btn danger" type="submit">Delete</button></form>`) + '</td></tr>').join('');
      vars.role_options = roles().map(x => `<option value="${esc(x.name)}">${esc(x.label)}</option>`).join('');
    }
    render(res, r.page, vars);
  });
});

/* ---------- Admin only: add and remove users ---------- */
const adminPage = msg => '/dashboard/admin-dashboard.html?msg=' + encodeURIComponent(msg);

app.post('/admin/users', requireRole('admin'), (req, res) => {
  const username = (req.body.username || '').trim().toLowerCase();
  const full = (req.body.full_name || '').trim();
  const pw = req.body.password || '';
  const role = req.body.role;
  if (!/^[a-z0-9_]{3,20}$/.test(username)) return res.redirect(adminPage('Username: 3-20 letters, numbers or _.'));
  if (full.length < 2) return res.redirect(adminPage('Please enter a full name.'));
  if (pw.length < 8) return res.redirect(adminPage('Password needs at least 8 characters.'));
  if (!db.prepare('SELECT 1 FROM roles WHERE name=?').get(role)) return res.redirect(adminPage('Unknown role.'));
  if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username)) return res.redirect(adminPage('That username is taken.'));
  db.prepare('INSERT INTO users(username,full_name,password_hash,role) VALUES(?,?,?,?)').run(username, full, hashPw(pw), role);
  res.redirect(adminPage('User "' + username + '" added as ' + role + '.'));
});

app.post('/admin/users/:id/delete', requireRole('admin'), (req, res) => {
  const id = Number(req.params.id);
  if (id === req.session.user.id) return res.redirect(adminPage('You cannot delete your own account.'));
  db.prepare('DELETE FROM users WHERE id=?').run(id);
  res.redirect(adminPage('User removed.'));
});

app.use(express.static(path.join(__dirname, 'public')));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`RBAC app running at http://localhost:${PORT}`));
