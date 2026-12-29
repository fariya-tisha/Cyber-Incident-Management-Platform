// =====================================================================
// CIMP - seed.js   (put it in the Backend folder, next to server.js)
// Fills the database with realistic DEMO data so the dashboard, charts,
// reports, overdue badges and audit log are not empty.
//
//   node seed.js            -> add the demo data
//   node seed.js --reset    -> remove ONLY the demo data (your real data is kept)
//
// Demo accounts (all use the password Demo@12345):
//   ayesha@demo.cimp  analyst      tanvir@demo.cimp  analyst
//   nusrat@demo.cimp  analyst      rafiq@demo.cimp   manager
//   sadia@demo.cimp   compliance
// =====================================================================

require('dotenv').config();
const bcrypt = require('bcryptjs');
const { query, pool } = require('./db');

const DEMO_PASSWORD = 'Demo@12345';
const DEMO_USERS = [
  { name: 'Ayesha Rahman', email: 'ayesha@demo.cimp', role: 'analyst' },
  { name: 'Tanvir Hasan', email: 'tanvir@demo.cimp', role: 'analyst' },
  { name: 'Nusrat Jahan', email: 'nusrat@demo.cimp', role: 'analyst' },
  { name: 'Rafiq Ahmed', email: 'rafiq@demo.cimp', role: 'manager' },
  { name: 'Sadia Karim', email: 'sadia@demo.cimp', role: 'compliance' },
];

// Same rules as server.js
const CATEGORY_SEVERITY = {
  'Ransomware': 'Critical', 'Data Breach': 'Critical', 'Malware': 'High',
  'Unauthorized Access': 'High', 'Insider Threat': 'High', 'Phishing': 'Medium',
  'DDoS': 'Medium', 'Other': 'Low',
};
const SLA_HOURS = { Critical: 4, High: 24, Medium: 72, Low: 168 };
const SEVERITIES = ['Low', 'Medium', 'High', 'Critical'];

// Realistic titles + descriptions for every category
const TEMPLATES = {
  'Phishing': [
    ['Phishing email impersonating the university registrar', 'Students received an email asking them to confirm their password on a fake portal. 40+ recipients, 6 clicked the link.'],
    ['Fake payroll update email sent to staff', 'Email claims to be from HR and asks staff to re-enter bank details. Sender domain is a look-alike.'],
    ['Credential harvesting page for the library portal', 'A cloned login page was found at a look-alike URL and shared on a student group chat.'],
    ['CEO fraud attempt against the finance office', 'Finance received an urgent request to pay an invoice to a new account. Sender address was spoofed.'],
  ],
  'Malware': [
    ['Trojan detected on a lab workstation', 'Antivirus quarantined a trojan downloaded from a cracked-software site. The PC was disconnected from the network.'],
    ['Suspicious macro document opened by an admin assistant', 'A Word attachment ran a macro that tried to contact an unknown server.'],
    ['Infected USB drive found in the computer lab', 'A USB drive plugged into two PCs triggered a worm alert. Both machines are being scanned.'],
    ['Keylogger found on a shared kiosk', 'A keylogger process was running on the reception kiosk. Credentials typed there may be exposed.'],
  ],
  'Ransomware': [
    ['Files encrypted on the accounting file server', 'Users report that documents have a .locked extension and a ransom note is on the desktop.'],
    ['Ransom note displayed on a faculty laptop', 'A faculty member cannot open research files. A note demands payment in cryptocurrency.'],
  ],
  'Data Breach': [
    ['Student records exposed through a public cloud folder', 'A shared folder with names and grades was set to "anyone with the link" and was indexed by search engines.'],
    ['Customer database dump offered on a forum', 'A post claims to sell a dump of our user table. Sample rows match real accounts.'],
    ['Backup drive lost during transport', 'An unencrypted backup drive with staff records was lost. Police report filed.'],
  ],
  'Unauthorized Access': [
    ['Repeated failed admin logins from an unknown IP', '120 failed login attempts on the admin panel in 10 minutes from one address in another country.'],
    ['Login to a staff account from two countries within an hour', 'Impossible-travel alert on a staff mailbox. Password reset and session revoke recommended.'],
    ['Unknown device added to the Wi-Fi network', 'A device with an unregistered MAC address joined the staff network after hours.'],
    ['Shared account used outside working hours', 'The lab shared account logged in at 3 AM from a residential IP.'],
  ],
  'DDoS': [
    ['Traffic spike slowing down the student portal', 'Requests jumped from 200 to 9,000 per minute. The portal is very slow for students.'],
    ['SYN flood against the main website', 'The firewall reports a SYN flood from many sources. The site times out for some users.'],
    ['Exam registration page unreachable', 'The registration page stopped responding during peak time. Traffic looks automated.'],
  ],
  'Insider Threat': [
    ['Employee copying large amounts of data to a personal drive', 'Data loss tool flagged 8 GB copied to an external drive by a departing employee.'],
    ['Access to HR files without a business reason', 'A staff member opened 30 personnel files outside their department.'],
  ],
  'Other': [
    ['Lost laptop with no disk encryption', 'A staff laptop was left on a bus. It had no disk encryption but a strong login password.'],
    ['Outdated software found on the public website server', 'A scan found an old CMS version with known vulnerabilities. No sign of compromise yet.'],
    ['Security camera system using default password', 'The new camera system still uses the factory default login.'],
  ],
};

const ACK_COMMENTS = [
  'Taking this one. Starting the investigation now.',
  'Confirmed. I have isolated the affected system and am collecting logs.',
  'Checked the logs: matches the pattern from last month. Escalating to the manager.',
  'Contacted the affected user and asked them not to touch the device.',
];
const FINAL_COMMENTS = [
  'Root cause found and removed. Monitoring for 24 hours.',
  'Passwords reset and sessions revoked. User informed.',
  'Patch applied and the system was re-scanned. No further alerts.',
  'Evidence attached. Lessons learned shared with the team.',
];

// ----------------------------- helpers -----------------------------
const pick = (list) => list[Math.floor(Math.random() * list.length)];
const between = (min, max) => min + Math.random() * (max - min);
const hoursAgo = (h) => new Date(Date.now() - h * 3600 * 1000);
const plusHours = (date, h) => new Date(date.getTime() + h * 3600 * 1000);
const NOW = Date.now();
const notFuture = (date) => new Date(Math.min(date.getTime(), NOW - 60 * 1000));

async function logAudit(incidentId, userId, action, when) {
  await query(
    'INSERT INTO audit_logs (incident_id, performed_by, action, `timestamp`) VALUES (?, ?, ?, ?)',
    [incidentId, userId, action, when]
  );
}

// ----------------------------- reset -----------------------------
async function reset() {
  const demo = "(SELECT user_id FROM users WHERE email LIKE '%@demo.cimp')";
  const demoIncidents = `(SELECT incident_id FROM (SELECT incident_id FROM incidents WHERE reported_by IN ${demo}) AS x)`;
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction(); // all or nothing
    // History and comments on demo incidents, plus demo logins (no incident).
    // Anything a demo account did on a REAL incident is kept.
    await conn.query(`DELETE FROM audit_logs WHERE incident_id IN ${demoIncidents} OR (incident_id IS NULL AND performed_by IN ${demo})`);
    await conn.query(`DELETE FROM comments WHERE incident_id IN ${demoIncidents}`);
    const [inc] = await conn.query(`DELETE FROM incidents WHERE reported_by IN ${demo}`);
    // Real incidents that were auto-assigned to a demo analyst become "Unassigned"
    await conn.query(`UPDATE incidents SET assigned_to = NULL WHERE assigned_to IN ${demo}`);
    // A demo user who still appears in real records cannot be deleted
    const [usr] = await conn.query(
      `DELETE FROM users WHERE email LIKE '%@demo.cimp'
         AND user_id NOT IN (SELECT performed_by FROM audit_logs)
         AND user_id NOT IN (SELECT user_id FROM comments)
         AND user_id NOT IN (SELECT uploaded_by FROM attachments)`
    );
    // Kept accounts must not stay open with the published demo password
    const [kept] = await conn.query(
      "UPDATE users SET password_hash = 'disabled' WHERE email LIKE '%@demo.cimp'"
    );
    await conn.commit();
    console.log(`Removed ${inc.affectedRows} demo incidents and ${usr.affectedRows} demo users.`);
    if (kept.affectedRows) {
      console.log(`Kept ${kept.affectedRows} demo user(s) that appear in real records; their login is disabled.`);
    }
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

// ----------------------------- seed -----------------------------
async function seed() {
  const existing = await query(
    "SELECT COUNT(*) AS n FROM incidents i JOIN users u ON u.user_id = i.reported_by WHERE u.email LIKE '%@demo.cimp'"
  );
  if (Number(existing.rows[0].n) > 0) {
    console.log('Demo data already exists. Run "node seed.js --reset" first if you want to start again.');
    return;
  }

  // ---- users ----
  const hash = await bcrypt.hash(DEMO_PASSWORD, 10);
  const ids = {};
  for (const u of DEMO_USERS) {
    const role = await query('SELECT role_id FROM roles WHERE role_name = ?', [u.role]);
    if (role.rows.length === 0) throw new Error('Roles are missing. Did you run schema.sql?');
    const res = await query(
      `INSERT INTO users (full_name, email, password_hash, role_id) VALUES (?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE user_id = LAST_INSERT_ID(user_id),
         password_hash = VALUES(password_hash), role_id = VALUES(role_id)`,
      [u.name, u.email, hash, role.rows[0].role_id]
    );
    ids[u.email] = res.insertId;
  }
  const analysts = DEMO_USERS.filter((u) => u.role === 'analyst').map((u) => ({ id: ids[u.email], name: u.name }));
  const manager = { id: ids['rafiq@demo.cimp'], name: 'Rafiq Ahmed' };

  const cats = await query('SELECT category_id, category_name FROM categories');
  const catId = Object.fromEntries(cats.rows.map((c) => [c.category_name, c.category_id]));

  // ---- incident plan ----
  // 1) older incidents (resolved/closed), spread over about 5 months so the monthly chart has bars
  // 2) recent incidents (last 6 days) with mixed statuses so the weekly chart and workload look alive
  // 3) three "showcase" incidents that are clearly OVERDUE
  const plan = [];
  const names = Object.keys(TEMPLATES);

  for (let i = 0; i < 34; i++) {
    plan.push({ category: pick(names), ageHours: 24 * 6 + Math.pow(Math.random(), 1.4) * 24 * 140, status: Math.random() < 0.55 ? 'Resolved' : 'Closed' });
  }
  const recentStatuses = ['New', 'In Progress', 'In Progress', 'Resolved', 'New', 'In Progress', 'Resolved', 'Closed'];
  for (let i = 0; i < 12; i++) {
    plan.push({ category: pick(names), ageHours: between(2, 24 * 6), status: pick(recentStatuses) });
  }
  plan.push({ category: 'Ransomware', ageHours: 9, status: 'New', showcase: true });          // Critical, 4 h SLA
  plan.push({ category: 'Malware', ageHours: 30, status: 'In Progress', showcase: true });    // High, 24 h SLA
  plan.push({ category: 'Phishing', ageHours: 80, status: 'New', showcase: true });           // Medium, 72 h SLA

  let created = 0;
  for (const p of plan) {
    const [title, description] = pick(TEMPLATES[p.category]);
    // Most incidents use the category's usual severity; some are rated differently
    let severity = CATEGORY_SEVERITY[p.category];
    if (!p.showcase && Math.random() < 0.25) severity = pick(SEVERITIES);

    const reporter = pick(analysts);
    const assignee = pick(analysts);
    const sla = SLA_HOURS[severity];
    const createdAt = hoursAgo(p.ageHours);
    let lastEvent = createdAt;

    // Work out the story of this incident (times are kept in the past)
    const ackAt = p.status === 'New' ? null : notFuture(plusHours(createdAt, between(0.1, Math.max(0.3, sla * 0.5))));
    const resolvedAt = (p.status === 'Resolved' || p.status === 'Closed') && ackAt
      ? notFuture(plusHours(ackAt, between(0.2, Math.max(0.5, sla * 0.9)))) : null;
    const closedAt = p.status === 'Closed' && resolvedAt ? notFuture(plusHours(resolvedAt, between(0.5, 6))) : null;
    lastEvent = closedAt || resolvedAt || ackAt || createdAt;

    const ins = await query(
      `INSERT INTO incidents (title, description, severity, status, category_id, reported_by, assigned_to, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [title, description, severity, p.status, catId[p.category], reporter.id, assignee.id, createdAt, lastEvent]
    );
    const id = ins.insertId;

    await logAudit(id, reporter.id, `Incident created with severity ${severity}`, createdAt);
    await logAudit(id, reporter.id, `Auto-assigned to ${assignee.name}`, createdAt);
    if (ackAt) await logAudit(id, assignee.id, 'Status changed from New to In Progress', ackAt);
    if (resolvedAt) {
      await logAudit(id, assignee.id, 'Status changed from In Progress to Resolved', resolvedAt);
    }
    if (closedAt) await logAudit(id, manager.id, 'Status changed from Resolved to Closed', closedAt);

    // Comments make the timeline look real
    if (ackAt) {
      const c1 = notFuture(plusHours(ackAt, 0.1));
      await query('INSERT INTO comments (incident_id, user_id, body, created_at) VALUES (?, ?, ?, ?)', [id, assignee.id, pick(ACK_COMMENTS), c1]);
      await logAudit(id, assignee.id, 'Comment added', c1);
    }
    if (resolvedAt && Math.random() < 0.7) {
      const c2 = notFuture(plusHours(resolvedAt, -0.05));
      await query('INSERT INTO comments (incident_id, user_id, body, created_at) VALUES (?, ?, ?, ?)', [id, assignee.id, pick(FINAL_COMMENTS), c2]);
      await logAudit(id, assignee.id, 'Comment added', c2);
    }
    created++;
  }

  console.log(`Done. Added ${DEMO_USERS.length} demo users and ${created} demo incidents (with comments and audit history).`);
  console.log('Log in with any demo account, for example rafiq@demo.cimp / ' + DEMO_PASSWORD);
}

(async () => {
  try {
    if (process.argv.includes('--reset')) await reset();
    else await seed();
  } catch (err) {
    console.error('Seed failed:', err.message);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
})();
