


require('dotenv').config(); 

const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const { query, testConnection } = require('./db');
const { sendHighSeverityAlert } = require('./alerts');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  console.error('ERROR: JWT_SECRET is missing in backend\\.env. Add any long random text and restart.');
  process.exit(1);
}


const SIGNING_KEY = JWT_SECRET + crypto.randomBytes(16).toString('hex');


const SEVERITIES = ['Low', 'Medium', 'High', 'Critical'];
const STATUSES = ['New', 'In Progress', 'Resolved', 'Closed'];

const CATEGORY_SEVERITY = {
  'Ransomware': 'Critical',
  'Data Breach': 'Critical',
  'Malware': 'High',
  'Unauthorized Access': 'High',
  'Insider Threat': 'High',
  'Phishing': 'Medium',
  'DDoS': 'Medium',
  'Other': 'Low',
};

const SLA_HOURS = { Critical: 4, High: 24, Medium: 72, Low: 168 };

const ALLOWED_EXTENSIONS = ['.png', '.jpg', '.jpeg', '.pdf', '.txt', '.log', '.csv'];
const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; 

const INLINE_EXTENSIONS = ['.png', '.jpg', '.jpeg', '.pdf'];

const UPLOAD_DIR = path.join(__dirname, 'uploads');
const FRONTEND_DIR = path.join(__dirname, '..', 'frontend');
fs.mkdirSync(UPLOAD_DIR, { recursive: true }); // create uploads folder if missing


const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function parseId(value) {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0 || n > 2147483647) return null;
  return n;
}


function clip(text, max) {
  const t = String(text === null || text === undefined ? '' : text);
  return t.length > max ? t.slice(0, max - 3) + '...' : t;
}


async function logAudit(incidentId, userId, action) {
  try {
    await query(
      'INSERT INTO audit_logs (incident_id, performed_by, action) VALUES (?, ?, ?)',
      [incidentId || null, userId, clip(action, 255)]
    );
  } catch (err) {
    console.error('Audit log failed:', err.message);
  }
}

function signToken(user) {
  return jwt.sign({ user_id: user.user_id, role: user.role }, SIGNING_KEY, { expiresIn: '8h' });
}


function addDue(row) {
  if (!row) return row;
  const hours = SLA_HOURS[row.severity] || SLA_HOURS.Low;
  const due = new Date(new Date(row.created_at).getTime() + hours * 3600 * 1000);
  row.due_at = due.toISOString();
  row.is_overdue = !['Resolved', 'Closed'].includes(row.status) && Date.now() > due.getTime();
  return row;
}


const INCIDENT_SELECT = `
  SELECT i.incident_id, i.title, i.description, i.severity, i.status,
         i.category_id, c.category_name,
         i.reported_by, rep.full_name AS reporter_name,
         i.assigned_to, asg.full_name AS assignee_name,
         i.created_at, i.updated_at
  FROM incidents i
  JOIN categories c ON c.category_id = i.category_id
  JOIN users rep ON rep.user_id = i.reported_by
  LEFT JOIN users asg ON asg.user_id = i.assigned_to
`;

async function getIncidentById(id) {
  const result = await query(INCIDENT_SELECT + ' WHERE i.incident_id = ?', [id]);
  return addDue(result.rows[0] || null);
}


async function countOverdueOpen() {
  const result = await query(
    "SELECT severity, status, created_at FROM incidents WHERE status IN ('New', 'In Progress')"
  );
  return result.rows.filter((r) => addDue(r).is_overdue).length;
}

const app = express();

app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      'default-src': ["'self'"],
      'script-src': ["'self'", "'unsafe-inline'", 'https://cdn.jsdelivr.net'],
      'style-src': ["'self'", "'unsafe-inline'"],
      'img-src': ["'self'", 'data:'],
      'connect-src': ["'self'"],
      'object-src': ["'none'"],
      'frame-ancestors': ["'self'"],
      'upgrade-insecure-requests': null,
    },
  },
}));

app.use(cors());
app.use(express.json({ limit: '100kb' }));


const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 1000, 
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' },
});
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10, 
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please wait 15 minutes and try again.' },
});
app.use('/api', apiLimiter);
app.use('/api/auth/login', loginLimiter);


const authRequired = wrap(async (req, res, next) => {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Please log in first.' });

  let payload;
  try {
    payload = jwt.verify(token, SIGNING_KEY);
  } catch (err) {
    return res.status(401).json({ error: 'Session expired or invalid. Please log in again.' });
  }
  
  if (!payload.user_id) {
    return res.status(401).json({ error: 'Session expired or invalid. Please log in again.' });
  }

  
  const result = await query(
    `SELECT u.user_id, u.full_name, u.email, r.role_name AS role
     FROM users u JOIN roles r ON r.role_id = u.role_id
     WHERE u.user_id = ?`,
    [payload.user_id]
  );
  if (result.rows.length === 0) {
    return res.status(401).json({ error: 'User no longer exists. Please log in again.' });
  }
  req.user = result.rows[0];
  next();
});


const requireRole = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) {
    return res.status(403).json({ error: 'You do not have permission to do this.' });
  }
  next();
};

app.post('/api/auth/register', wrap(async (req, res) => {
  const full_name = String(req.body.full_name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (full_name.length < 2 || full_name.length > 100) {
    return res.status(400).json({ error: 'Full name must be 2 to 100 characters.' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 150) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }
  if (password.length < 8 || password.length > 72) {
    return res.status(400).json({ error: 'Password must be 8 to 72 characters.' });
  }

  const existing = await query('SELECT 1 FROM users WHERE email = ?', [email]);
  if (existing.rows.length > 0) {
    return res.status(400).json({ error: 'This email is already registered.' });
  }

  const roleRes = await query("SELECT role_id FROM roles WHERE role_name = 'analyst'");
  if (roleRes.rows.length === 0) {
    return res.status(500).json({ error: 'Roles are missing. Did you run schema.sql?' });
  }

  const password_hash = await bcrypt.hash(password, 10);
  const inserted = await query(
    `INSERT INTO users (full_name, email, password_hash, role_id)
     VALUES (?, ?, ?, ?)`,
    [full_name, email, password_hash, roleRes.rows[0].role_id]
  );
  const userId = inserted.insertId;

  await logAudit(null, userId, `New user registered: ${email}`);
  res.status(201).json({
    message: 'Registration successful. You can now log in.',
    user: { user_id: userId, full_name, email, role: 'analyst' },
  });
}));


app.post('/api/auth/login', wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const result = await query(
    `SELECT u.user_id, u.full_name, u.email, u.password_hash, r.role_name AS role
     FROM users u JOIN roles r ON r.role_id = u.role_id
     WHERE u.email = ?`,
    [email]
  );
  const row = result.rows[0];
  
  const ok = row ? await bcrypt.compare(password, row.password_hash) : false;
  if (!ok) return res.status(401).json({ error: 'Invalid email or password.' });

  const user = { user_id: row.user_id, full_name: row.full_name, email: row.email, role: row.role };
  await logAudit(null, user.user_id, 'User logged in');
  res.json({ token: signToken(user), user });
}));


app.get('/api/auth/me', authRequired, (req, res) => {
  res.json({ user: req.user });
});


app.patch('/api/auth/password', authRequired, wrap(async (req, res) => {
  const current = String(req.body.current_password || '');
  const next = String(req.body.new_password || '');

  if (!current) return res.status(400).json({ error: 'Please enter your current password.' });
  if (next.length < 8 || next.length > 72) {
    return res.status(400).json({ error: 'New password must be 8 to 72 characters.' });
  }
  if (next === current) {
    return res.status(400).json({ error: 'The new password must be different from the current one.' });
  }

  const found = await query('SELECT password_hash FROM users WHERE user_id = ?', [req.user.user_id]);
  const ok = found.rows[0] ? await bcrypt.compare(current, found.rows[0].password_hash) : false;
  if (!ok) return res.status(400).json({ error: 'Current password is incorrect.' });

  const hash = await bcrypt.hash(next, 10);
  await query('UPDATE users SET password_hash = ? WHERE user_id = ?', [hash, req.user.user_id]);
  await logAudit(null, req.user.user_id, 'Password changed');
  res.json({ message: 'Password changed.' });
}));


app.get('/api/categories', authRequired, wrap(async (req, res) => {
  const result = await query('SELECT category_id, category_name FROM categories ORDER BY category_id');
  res.json(result.rows);
}));


app.get('/api/users', authRequired, requireRole('admin', 'manager'), wrap(async (req, res) => {
  const result = await query(
    `SELECT u.user_id, u.full_name, u.email, r.role_name AS role
     FROM users u JOIN roles r ON r.role_id = u.role_id
     ORDER BY u.full_name`
  );
  res.json(result.rows);
}));


app.patch('/api/users/:id/role', authRequired, requireRole('admin'), wrap(async (req, res) => {
  const targetId = parseId(req.params.id);
  const role_name = String(req.body.role_name || '').trim().toLowerCase();
  if (!targetId) return res.status(400).json({ error: 'Invalid user id.' });

  const roleRes = await query('SELECT role_id FROM roles WHERE role_name = ?', [role_name]);
  if (roleRes.rows.length === 0) {
    return res.status(400).json({ error: 'Role must be admin, analyst, manager or compliance.' });
  }
  const userRes = await query('SELECT full_name FROM users WHERE user_id = ?', [targetId]);
  if (userRes.rows.length === 0) return res.status(404).json({ error: 'User not found.' });

  
  if (targetId === req.user.user_id) {
    return res.status(400).json({ error: 'You cannot change your own role.' });
  }

  await query('UPDATE users SET role_id = ? WHERE user_id = ?', [roleRes.rows[0].role_id, targetId]);
  await logAudit(null, req.user.user_id, `Role changed: ${userRes.rows[0].full_name} is now ${role_name}`);
  res.json({ user_id: targetId, role: role_name });
}));


app.get('/api/incidents', authRequired, wrap(async (req, res) => {
  const conditions = [];
  const params = [];

  if (req.query.severity) {
    if (!SEVERITIES.includes(req.query.severity)) {
      return res.status(400).json({ error: 'Invalid severity filter.' });
    }
    params.push(req.query.severity);
    conditions.push('i.severity = ?');
  }
  if (req.query.status) {
    if (!STATUSES.includes(req.query.status)) {
      return res.status(400).json({ error: 'Invalid status filter.' });
    }
    params.push(req.query.status);
    conditions.push('i.status = ?');
  }
  if (req.query.category_id) {
    const cid = parseId(req.query.category_id);
    if (!cid) return res.status(400).json({ error: 'Invalid category filter.' });
    params.push(cid);
    conditions.push('i.category_id = ?');
  }
  if (req.query.q) {
    
    const text = String(req.query.q).trim().slice(0, 100).replace(/[\\%_]/g, '\\$&');
    params.push(text);
    conditions.push("i.title LIKE CONCAT('%', ?, '%')");
  }

  const where = conditions.length ? ' WHERE ' + conditions.join(' AND ') : '';
  const result = await query(INCIDENT_SELECT + where + ' ORDER BY i.created_at DESC, i.incident_id DESC', params);
  res.json(result.rows.map(addDue));
}));


app.post('/api/incidents', authRequired, requireRole('admin', 'analyst'), wrap(async (req, res) => {
  const title = String(req.body.title || '').trim();
  const description = String(req.body.description || '').trim();
  const category_id = parseId(req.body.category_id);
  let severity = req.body.severity ? String(req.body.severity) : null;

  if (title.length < 3 || title.length > 200) {
    return res.status(400).json({ error: 'Title must be 3 to 200 characters.' });
  }
  if (description.length > 5000) {
    return res.status(400).json({ error: 'Description is too long (max 5000 characters).' });
  }
  if (!category_id) return res.status(400).json({ error: 'Please choose a category.' });
  if (severity && !SEVERITIES.includes(severity)) {
    return res.status(400).json({ error: 'Severity must be Low, Medium, High or Critical.' });
  }

  const catRes = await query('SELECT category_name FROM categories WHERE category_id = ?', [category_id]);
  if (catRes.rows.length === 0) return res.status(400).json({ error: 'Category not found.' });

  
  if (!severity) severity = CATEGORY_SEVERITY[catRes.rows[0].category_name] || 'Low';

  
  const pick = await query(
    `SELECT u.user_id, u.full_name
     FROM users u
     JOIN roles r ON r.role_id = u.role_id
     LEFT JOIN incidents i ON i.assigned_to = u.user_id AND i.status NOT IN ('Resolved', 'Closed')
     WHERE r.role_name = 'analyst'
     GROUP BY u.user_id, u.full_name
     ORDER BY COUNT(i.incident_id) ASC, u.user_id ASC
     LIMIT 1`
  );
  const assignee = pick.rows[0] || null;

  const inserted = await query(
    `INSERT INTO incidents (title, description, severity, status, category_id, reported_by, assigned_to)
     VALUES (?, ?, ?, 'New', ?, ?, ?)`,
    [title, description, severity, category_id, req.user.user_id, assignee ? assignee.user_id : null]
  );
  const incidentId = inserted.insertId;

  await logAudit(incidentId, req.user.user_id, `Incident created with severity ${severity}`);
  if (assignee) {
    await logAudit(incidentId, req.user.user_id, `Auto-assigned to ${assignee.full_name}`);
  }

  const incident = await getIncidentById(incidentId);
  res.status(201).json(incident);

  if (severity === 'High' || severity === 'Critical') {
    sendHighSeverityAlert(incident).catch((err) => console.error('Alert failed:', err.message));
  }
}));


app.get('/api/incidents/:id', authRequired, wrap(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid incident id.' });

  const incident = await getIncidentById(id);
  if (!incident) return res.status(404).json({ error: 'Incident not found.' });

  const attachments = await query(
    `SELECT a.attachment_id, a.file_name, a.file_path, a.uploaded_by, u.full_name AS uploader_name
     FROM attachments a JOIN users u ON u.user_id = a.uploaded_by
     WHERE a.incident_id = ? ORDER BY a.attachment_id`,
    [id]
  );
  const comments = await query(
    `SELECT c.comment_id, c.incident_id, c.user_id, u.full_name AS author_name,
            r.role_name AS author_role, c.body, c.created_at
     FROM comments c
     JOIN users u ON u.user_id = c.user_id
     JOIN roles r ON r.role_id = u.role_id
     WHERE c.incident_id = ?
     ORDER BY c.created_at ASC, c.comment_id ASC`,
    [id]
  );
  const history = await query(
    `SELECT l.log_id, l.action, l.timestamp, l.performed_by, u.full_name AS performer_name
     FROM audit_logs l JOIN users u ON u.user_id = l.performed_by
     WHERE l.incident_id = ? ORDER BY l.timestamp DESC, l.log_id DESC`,
    [id]
  );

  incident.attachments = attachments.rows; 
  incident.comments = comments.rows;
  incident.history = history.rows;
  res.json(incident);
}));

// PATCH /api/incidents/:id  body { status?, assigned_to?, title?, description? }
app.patch('/api/incidents/:id', authRequired, wrap(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid incident id.' });

  const incident = await getIncidentById(id);
  if (!incident) return res.status(404).json({ error: 'Incident not found.' });

  const wantsStatus = req.body.status !== undefined;
  const wantsAssign = req.body.assigned_to !== undefined;
  const wantsTitle = req.body.title !== undefined;
  const wantsDescription = req.body.description !== undefined;
  const wantsEdit = wantsTitle || wantsDescription;
  if (!wantsStatus && !wantsAssign && !wantsEdit) {
    return res.status(400).json({ error: 'Send status, assigned_to, title and/or description.' });
  }

  const role = req.user.role;

 
  if (wantsAssign && !['admin', 'manager'].includes(role)) {
    return res.status(403).json({ error: 'Only an admin or manager can assign incidents.' });
  }
  if (wantsStatus) {
    const allowed =
      role === 'admin' ||
      role === 'manager' ||
      (role === 'analyst' && incident.assigned_to === req.user.user_id);
    if (!allowed) {
      return res.status(403).json({ error: 'You cannot change the status of this incident.' });
    }
  }
  
  if (wantsEdit) {
    const canEdit =
      role === 'admin' ||
      role === 'manager' ||
      (role === 'analyst' &&
        (incident.assigned_to === req.user.user_id || incident.reported_by === req.user.user_id));
    if (!canEdit) {
      return res.status(403).json({ error: 'You cannot edit this incident.' });
    }
  }

  
  let newStatus = null;
  if (wantsStatus) {
    newStatus = String(req.body.status);
    if (!STATUSES.includes(newStatus)) {
      return res.status(400).json({ error: 'Status must be New, In Progress, Resolved or Closed.' });
    }
  }
  let newAssignee = null;
  let newAssigneeName = null;
  if (wantsAssign && req.body.assigned_to !== null && req.body.assigned_to !== '') {
    newAssignee = parseId(req.body.assigned_to);
    if (!newAssignee) return res.status(400).json({ error: 'Invalid assignee.' });
    const u = await query(
      `SELECT u.full_name, r.role_name AS role
       FROM users u JOIN roles r ON r.role_id = u.role_id WHERE u.user_id = ?`,
      [newAssignee]
    );
    if (u.rows.length === 0) return res.status(400).json({ error: 'Assignee not found.' });
    if (u.rows[0].role === 'compliance') {
      return res.status(400).json({ error: 'Compliance users are read-only and cannot be assigned.' });
    }
    newAssigneeName = u.rows[0].full_name;
  }

  let newTitle = null;
  if (wantsTitle) {
    if (typeof req.body.title !== 'string') return res.status(400).json({ error: 'Title must be text.' });
    newTitle = req.body.title.trim();
    if (newTitle.length < 3 || newTitle.length > 200) {
      return res.status(400).json({ error: 'Title must be 3 to 200 characters.' });
    }
  }
  let newDescription = null;
  if (wantsDescription) {
    if (typeof req.body.description !== 'string') return res.status(400).json({ error: 'Description must be text.' });
    newDescription = req.body.description.trim();
    if (newDescription.length > 5000) {
      return res.status(400).json({ error: 'Description is too long (max 5000 characters).' });
    }
  }

  
  const titleChanged = wantsTitle && newTitle !== incident.title;
  const descChanged = wantsDescription && newDescription !== (incident.description || '');
  if (titleChanged || descChanged) {
    await query(
      'UPDATE incidents SET title = ?, description = ?, updated_at = NOW() WHERE incident_id = ?',
      [titleChanged ? newTitle : incident.title, descChanged ? newDescription : incident.description, id]
    );
    if (titleChanged) {
      await logAudit(id, req.user.user_id, `Title changed from "${clip(incident.title, 60)}" to "${clip(newTitle, 60)}"`);
    }
    if (descChanged) {
      await logAudit(id, req.user.user_id, 'Description edited');
    }
  }
  if (wantsStatus && newStatus !== incident.status) {
    await query('UPDATE incidents SET status = ?, updated_at = NOW() WHERE incident_id = ?', [newStatus, id]);
    await logAudit(id, req.user.user_id, `Status changed from ${incident.status} to ${newStatus}`);
  }
  if (wantsAssign && newAssignee !== incident.assigned_to) {
    await query('UPDATE incidents SET assigned_to = ?, updated_at = NOW() WHERE incident_id = ?', [newAssignee, id]);
    await logAudit(
      id,
      req.user.user_id,
      newAssignee ? `Assigned to ${newAssigneeName}` : 'Incident unassigned'
    );
  }

  res.json(await getIncidentById(id));
}));


app.post('/api/incidents/:id/comments', authRequired, requireRole('admin', 'analyst', 'manager'), wrap(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid incident id.' });

  const text = String(req.body.body || '').trim();
  if (text.length < 1 || text.length > 2000) {
    return res.status(400).json({ error: 'A comment must be 1 to 2000 characters.' });
  }

  const incident = await getIncidentById(id);
  if (!incident) return res.status(404).json({ error: 'Incident not found.' });

  const inserted = await query(
    'INSERT INTO comments (incident_id, user_id, body) VALUES (?, ?, ?)',
    [id, req.user.user_id, text]
  );
  await logAudit(id, req.user.user_id, 'Comment added');

  const saved = await query(
    `SELECT c.comment_id, c.incident_id, c.user_id, u.full_name AS author_name,
            r.role_name AS author_role, c.body, c.created_at
     FROM comments c
     JOIN users u ON u.user_id = c.user_id
     JOIN roles r ON r.role_id = u.role_id
     WHERE c.comment_id = ?`,
    [inserted.insertId]
  );
  res.status(201).json(saved.rows[0]);
}));


const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, crypto.randomBytes(16).toString('hex') + ext);
  },
});
const upload = multer({
  storage,
  limits: { fileSize: MAX_UPLOAD_BYTES },
  fileFilter: (req, file, cb) => {
    if (!/[^\u0000-\u00ff]/.test(file.originalname)) {
      file.originalname = Buffer.from(file.originalname, 'latin1').toString('utf8');
    }
    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      return cb(new Error('File type not allowed. Use png, jpg, pdf, txt, log or csv.'));
    }
    cb(null, true);
  },
});


function handleUpload(req, res, next) {
  upload.single('file')(req, res, (err) => {
    if (err) {
      const message = err.code === 'LIMIT_FILE_SIZE' ? 'File is too large (max 5 MB).' : err.message;
      return res.status(400).json({ error: message });
    }
    next();
  });
}

app.post(
  '/api/incidents/:id/attachments',
  authRequired,
  requireRole('admin', 'analyst'),
  handleUpload,
  wrap(async (req, res) => {
    const id = parseId(req.params.id);
    if (!req.file) return res.status(400).json({ error: 'Please choose a file (field name "file").' });

   
    const exists = id ? await getIncidentById(id) : null;
    if (!exists) {
      fs.unlink(req.file.path, () => {});
      return res.status(404).json({ error: 'Incident not found.' });
    }

    const inserted = await query(
      `INSERT INTO attachments (incident_id, file_name, uploaded_by, file_path)
       VALUES (?, ?, ?, ?)`,
      [id, req.file.originalname.slice(0, 255), req.user.user_id, req.file.filename]
    );
    await logAudit(id, req.user.user_id, `Attachment uploaded: ${req.file.originalname}`);

    res.status(201).json({
      attachment_id: inserted.insertId,
      incident_id: id,
      file_name: req.file.originalname,
      file_path: req.file.filename,
      uploaded_by: req.user.user_id,
      uploader_name: req.user.full_name,
    });
  })
);


app.get('/api/attachments/:id/link', authRequired, wrap(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid file id.' });

  const found = await query('SELECT attachment_id FROM attachments WHERE attachment_id = ?', [id]);
  if (found.rows.length === 0) return res.status(404).json({ error: 'File not found.' });

  const t = jwt.sign({ purpose: 'file', attachment_id: id }, SIGNING_KEY, { expiresIn: '60s' });
  res.json({ url: '/api/attachments/' + id + '/file?t=' + encodeURIComponent(t) });
}));

app.get('/api/attachments/:id/file', wrap(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid file id.' });

  let payload;
  try {
    payload = jwt.verify(String(req.query.t || ''), SIGNING_KEY);
  } catch (err) {
    return res.status(401).json({ error: 'This file link expired. Go back and open the file again.' });
  }
  if (payload.purpose !== 'file' || payload.attachment_id !== id) {
    return res.status(403).json({ error: 'This link is not valid for this file.' });
  }

  const found = await query('SELECT file_name, file_path FROM attachments WHERE attachment_id = ?', [id]);
  if (found.rows.length === 0) return res.status(404).json({ error: 'File not found.' });

  const fileName = path.basename(found.rows[0].file_path); // never trust a path
  const ext = path.extname(fileName).toLowerCase();

  res.setHeader('X-Content-Type-Options', 'nosniff'); // browser must not guess file types
  res.setHeader('Cache-Control', 'private, no-store');
  if (INLINE_EXTENSIONS.includes(ext)) res.setHeader('Content-Disposition', 'inline');
  else res.attachment(found.rows[0].file_name); // other types are downloaded

  res.sendFile(fileName, { root: UPLOAD_DIR }, (err) => {
    if (err && !res.headersSent) {
      res.status(err.code === 'ENOENT' ? 404 : 500).json({ error: 'File not found on the server.' });
    }
  });
}));


app.get('/api/dashboard', authRequired, wrap(async (req, res) => {
  const [totals, bySeverity, byStatus, byCategory, recent, overdue] = await Promise.all([
    query(
      `SELECT COUNT(*) AS total,
              COUNT(CASE WHEN status IN ('New', 'In Progress') THEN 1 END) AS open,
              COUNT(CASE WHEN severity = 'Critical' THEN 1 END) AS critical,
              COUNT(CASE WHEN status IN ('Resolved', 'Closed') THEN 1 END) AS resolved
       FROM incidents`
    ),
    query('SELECT severity, COUNT(*) AS count FROM incidents GROUP BY severity'),
    query('SELECT status, COUNT(*) AS count FROM incidents GROUP BY status'),
    query(
      `SELECT c.category_name, COUNT(i.incident_id) AS count
       FROM categories c LEFT JOIN incidents i ON i.category_id = c.category_id
       GROUP BY c.category_id, c.category_name ORDER BY c.category_id`
    ),
    query(INCIDENT_SELECT + ' ORDER BY i.created_at DESC, i.incident_id DESC LIMIT 8'),
    countOverdueOpen(),
  ]);

  
  const sevMap = Object.fromEntries(bySeverity.rows.map((r) => [r.severity, Number(r.count)]));
  const statMap = Object.fromEntries(byStatus.rows.map((r) => [r.status, Number(r.count)]));
  const t = totals.rows[0];

  res.json({
    totals: {
      total: Number(t.total),
      open: Number(t.open),
      critical: Number(t.critical),
      resolved: Number(t.resolved),
      overdue,
    },
    by_severity: SEVERITIES.map((s) => ({ severity: s, count: sevMap[s] || 0 })),
    by_status: STATUSES.map((s) => ({ status: s, count: statMap[s] || 0 })),
    by_category: byCategory.rows.map((r) => ({ category_name: r.category_name, count: Number(r.count) })),
    recent: recent.rows.map(addDue),
  });
}));


function startOfWeek(d) {
  const x = new Date(d.getFullYear(), d.getMonth(), d.getDate());
  x.setDate(x.getDate() - ((x.getDay() + 6) % 7));
  return x;
}


app.get('/api/reports', authRequired, wrap(async (req, res) => {
  const now = new Date();

 
  const thisWeek = startOfWeek(now);
  const weekStarts = [];
  for (let i = 7; i >= 0; i--) {
    const d = new Date(thisWeek);
    d.setDate(d.getDate() - i * 7);
    weekStarts.push(d);
  }
  const monthStarts = [];
  for (let i = 5; i >= 0; i--) {
    monthStarts.push(new Date(now.getFullYear(), now.getMonth() - i, 1));
  }

  const weekly = weekStarts.map((d) => ({
    label: d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short' }),
    count: 0,
  }));
  const monthly = monthStarts.map((d) => ({
    label: d.toLocaleDateString('en-US', { month: 'short', year: 'numeric' }),
    count: 0,
  }));

  // Count incidents by creation date (months go further back than weeks)
  const earliest = monthStarts[0] < weekStarts[0] ? monthStarts[0] : weekStarts[0];
  const created = await query('SELECT created_at FROM incidents WHERE created_at >= ?', [earliest]);
  for (const row of created.rows) {
    const c = new Date(row.created_at);

    const wIdx = Math.round((startOfWeek(c) - weekStarts[0]) / (7 * 24 * 3600 * 1000));
    if (wIdx >= 0 && wIdx < weekly.length) weekly[wIdx].count++;

    const mIdx = (c.getFullYear() - monthStarts[0].getFullYear()) * 12 + (c.getMonth() - monthStarts[0].getMonth());
    if (mIdx >= 0 && mIdx < monthly.length) monthly[mIdx].count++;
  }

  // Average time to resolve: from creation to the FIRST time it was set to Resolved/Closed
  const resolve = await query(
    `SELECT AVG(TIMESTAMPDIFF(MINUTE, i.created_at, r.resolved_at)) AS avg_minutes, COUNT(*) AS total
     FROM incidents i
     JOIN (
       SELECT incident_id, MIN(\`timestamp\`) AS resolved_at
       FROM audit_logs
       WHERE action LIKE 'Status changed from % to Resolved'
          OR action LIKE 'Status changed from % to Closed'
       GROUP BY incident_id
     ) r ON r.incident_id = i.incident_id
     WHERE i.status IN ('Resolved', 'Closed')`
  );
  const rr = resolve.rows[0];
  const avgMinutes = rr && rr.avg_minutes !== null ? Number(rr.avg_minutes) : null;

  
  const ackRes = await query(
    `SELECT i.severity, AVG(TIMESTAMPDIFF(MINUTE, i.created_at, a.acked_at)) AS avg_minutes, COUNT(*) AS total
     FROM incidents i
     JOIN (
       SELECT incident_id, MIN(\`timestamp\`) AS acked_at
       FROM audit_logs
       WHERE action LIKE 'Status changed from New to %'
       GROUP BY incident_id
     ) a ON a.incident_id = i.incident_id
     GROUP BY i.severity`
  );
  const resBySev = await query(
    `SELECT i.severity, AVG(TIMESTAMPDIFF(MINUTE, i.created_at, r.resolved_at)) AS avg_minutes, COUNT(*) AS total
     FROM incidents i
     JOIN (
       SELECT incident_id, MIN(\`timestamp\`) AS resolved_at
       FROM audit_logs
       WHERE action LIKE 'Status changed from % to Resolved'
          OR action LIKE 'Status changed from % to Closed'
       GROUP BY incident_id
     ) r ON r.incident_id = i.incident_id
     WHERE i.status IN ('Resolved', 'Closed')
     GROUP BY i.severity`
  );
  const ackMap = Object.fromEntries(ackRes.rows.map((r) => [r.severity, r]));
  const resMap = Object.fromEntries(resBySev.rows.map((r) => [r.severity, r]));
  const response_times = SEVERITIES.map((sev) => {
    const a = ackMap[sev];
    const r = resMap[sev];
    return {
      severity: sev,
      sla_hours: SLA_HOURS[sev],
      avg_ack_minutes: a && a.avg_minutes !== null ? Math.round(Number(a.avg_minutes)) : null,
      ack_count: a ? Number(a.total) : 0,
      avg_resolve_minutes: r && r.avg_minutes !== null ? Math.round(Number(r.avg_minutes)) : null,
      resolved_count: r ? Number(r.total) : 0,
    };
  });

  
  const workload = await query(
    `SELECT u.full_name,
            COUNT(i.incident_id) AS total,
            COUNT(CASE WHEN i.status IN ('New', 'In Progress') THEN 1 END) AS open
     FROM users u
     JOIN incidents i ON i.assigned_to = u.user_id
     GROUP BY u.user_id, u.full_name
     ORDER BY open DESC, total DESC, u.full_name`
  );

  res.json({
    weekly,
    monthly,
    avg_resolve_hours: avgMinutes === null ? null : Math.round((avgMinutes / 60) * 10) / 10,
    resolved_total: rr ? Number(rr.total) : 0,
    overdue_open: await countOverdueOpen(),
    response_times,
    workload: workload.rows.map((w) => ({
      full_name: w.full_name,
      total: Number(w.total),
      open: Number(w.open),
    })),
  });
}));


app.get('/api/audit-logs', authRequired, requireRole('admin', 'compliance'), wrap(async (req, res) => {
  const result = await query(
    `SELECT l.log_id, l.incident_id, i.title AS incident_title,
            l.performed_by, u.full_name AS performer_name,
            l.action, l.timestamp
     FROM audit_logs l
     JOIN users u ON u.user_id = l.performed_by
     LEFT JOIN incidents i ON i.incident_id = l.incident_id
     ORDER BY l.timestamp DESC, l.log_id DESC
     LIMIT 500`
  );
  res.json(result.rows);
}));


app.get('/', (req, res) => res.redirect('/login.html'));


app.use(express.static(FRONTEND_DIR));


app.use('/api', (req, res) => {
  res.status(404).json({ error: 'Endpoint not found.' });
});


app.use((err, req, res, next) => {
 
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON in request body.' });
  }
  
  if (err.code === 'ER_DUP_ENTRY') {
    return res.status(400).json({ error: 'This value already exists.' });
  }
  console.error('Server error:', err);
  res.status(err.status || 500).json({ error: err.status ? err.message : 'Something went wrong on the server.' });
});


(async () => {
  const dbOk = await testConnection();
  if (!dbOk) {
    console.error('Could not connect to MySQL. Start MySQL in XAMPP and check backend\\.env, then try again.');
    process.exit(1);
  }
  app.listen(PORT, () => {
    console.log(`CIMP server running. Open http://localhost:${PORT}/login.html`);
  });
})();
