

const BASE = process.env.BASE_URL || 'http://localhost:3000';
const PASSWORD = 'Demo@12345';
const mode = (process.argv[2] || 'steady').toLowerCase();
const COUNT = parseInt(process.argv[3], 10) || 20;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const pick = (list) => list[Math.floor(Math.random() * list.length)];
const octet = () => 1 + Math.floor(Math.random() * 253);

async function api(path, { method = 'GET', token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body) headers['Content-Type'] = 'application/json';
  let response;
  try {
    response = await fetch(BASE + '/api' + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  } catch (err) {
    throw new Error('Cannot reach ' + BASE + '. Is "node server.js" running?');
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(path + ' -> ' + (data.error || response.status));
  return data;
}

async function login(email) {
  const data = await api('/auth/login', { method: 'POST', body: { email, password: PASSWORD } });
  return data.token;
}

const NORMAL = [
  ['Phishing', () => 'Phishing email reported by a user (' + pick(['Finance', 'HR', 'Library', 'IT Helpdesk']) + ')'],
  ['Phishing', () => 'Suspicious link clicked on a fake ' + pick(['payroll', 'parcel delivery', 'Office 365']) + ' page'],
  ['Malware', () => 'Antivirus alert on ' + pick(['LAB-PC-', 'STAFF-PC-', 'KIOSK-']) + (1 + Math.floor(Math.random() * 40))],
  ['Unauthorized Access', () => 'Failed admin login attempts from ' + '203.0.113.' + octet()],
  ['DDoS', () => 'Traffic spike on the ' + pick(['student portal', 'main website', 'library site'])],
  ['Insider Threat', () => 'Large file copy to a USB drive by a ' + pick(['contractor', 'staff member'])],
  ['Data Breach', () => 'Possible data exposure in a shared ' + pick(['cloud folder', 'spreadsheet', 'backup'])],
  ['Other', () => 'Software on ' + pick(['web server', 'lab PC', 'printer']) + ' is out of date'],
];

async function main() {
  console.log('Mode: ' + mode + ' | server: ' + BASE);
  const analystToken = await login('ayesha@demo.cimp');
  const managerToken = await login('rafiq@demo.cimp');
  const categories = await api('/categories', { token: analystToken });
  const catId = Object.fromEntries(categories.map((c) => [c.category_name, c.category_id]));

  const waiting = [];     
  const inProgress = [];  
  async function create(category, title, severity, description) {
    const body = { title, category_id: catId[category], description };
    if (severity) body.severity = severity; 
    const inc = await api('/incidents', { method: 'POST', token: analystToken, body });
    waiting.push(inc.incident_id);
    console.log('[' + new Date().toLocaleTimeString() + '] #' + inc.incident_id + ' ' + inc.severity.padEnd(8) + ' ' + category.padEnd(20) + ' -> ' + (inc.assignee_name || 'Unassigned') + ' | ' + title);
    return inc;
  }

  if (mode === 'burst') {
    
    const attackIp = '198.51.100.' + octet();
    console.log('ATTACK BURST: brute-force wave from ' + attackIp + ' followed by a ransomware alert.\n');
    for (let i = 1; i <= 11; i++) {
      await create(
        'Unauthorized Access',
        'Brute-force login attempts on ' + pick(['VPN gateway', 'admin panel', 'mail server', 'student portal']) + ' from ' + attackIp,
        null,
        'Wave ' + i + ' of an automated password-guessing attack. ' + (40 + Math.floor(Math.random() * 200)) + ' failed attempts in the last 2 minutes from ' + attackIp + '.'
      );
      await sleep(2000 + Math.random() * 1500);
    }
    await create(
      'Ransomware',
      'Files encrypted on the finance file server after the login attack',
      'Critical',
      'After the brute-force wave, an account was used to log in to the file server and documents started to be renamed with a .locked extension.'
    );
    console.log('\nBurst finished. Check the dashboard (category chart, Critical card), the audit log and your alert email inbox.');
    return;
  }

  
  console.log('Creating ' + COUNT + ' incidents. Press Ctrl+C to stop.\n');
  for (let n = 1; n <= COUNT; n++) {
    const [category, makeTitle] = pick(NORMAL);
    await create(category, makeTitle(), null, 'Automatically generated demo traffic (#' + n + ').');

    if (n % 2 === 0 && waiting.length > 0) {
      const id = waiting.shift();
      await api('/incidents/' + id, { method: 'PATCH', token: managerToken, body: { status: 'In Progress' } });
      inProgress.push(id);
      console.log('          manager acknowledged #' + id + ' (New -> In Progress)');
    }
  
    if (n % 4 === 0 && inProgress.length > 0) {
      const id = inProgress.shift();
      await api('/incidents/' + id, { method: 'PATCH', token: managerToken, body: { status: 'Resolved' } });
      console.log('          manager resolved #' + id + ' (In Progress -> Resolved)');
    }
    await sleep(5000 + Math.random() * 5000);
  }
  console.log('\nDone.');
}

main().catch((err) => {
  console.error('Simulation stopped: ' + err.message);
  process.exitCode = 1;
});
