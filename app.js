

const API_BASE = '/api';
const TOKEN_KEY = 'cimp_token';
const USER_KEY = 'cimp_user';



function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}


function getUser() {
  try {
    return JSON.parse(localStorage.getItem(USER_KEY));
  } catch (err) {
    return null;
  }
}

function saveSession(token, user) {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

function clearSession() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}


function logout() {
  clearSession();
  window.location.href = 'login.html';
}

function requireLogin() {
  if (!getToken() || !getUser()) {
    clearSession();
    window.location.href = 'login.html';
    return null;
  }
  return getUser();
}

function hasRole(...roles) {
  const user = getUser();
  return !!user && roles.includes(user.role);
}

async function refreshUser() {
  const data = await apiFetch('/auth/me');
  saveSession(getToken(), data.user);
  return data.user;
}


async function apiFetch(path, options = {}) {
  const opts = Object.assign({}, options);
  const isPublic = opts.public === true;
  delete opts.public;

  const headers = Object.assign({}, opts.headers);
  const token = getToken();
  if (token && !isPublic) headers['Authorization'] = 'Bearer ' + token;

 
  if (opts.body !== undefined && opts.body !== null && !(opts.body instanceof FormData)) {
    if (typeof opts.body !== 'string') opts.body = JSON.stringify(opts.body);
    headers['Content-Type'] = 'application/json';
  }
  opts.headers = headers;

  const url = path.startsWith('/api/') ? path : API_BASE + path;

  let response;
  try {
    response = await fetch(url, opts);
  } catch (err) {
    throw new Error('Cannot reach the server. Check that "node server.js" is running.');
  }

  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch (err) {
      data = null;
    }
  }


  if (response.status === 401 && !isPublic) {
    clearSession();
    window.location.href = 'login.html';
    throw new Error('Please log in again.');
  }

  if (!response.ok) {
    let message = data && data.error ? data.error : '';
    if (!message && response.status === 429) message = 'Too many requests. Please wait a bit and try again.';
    if (!message) message = 'Request failed (error ' + response.status + ').';
    throw new Error(message);
  }

  return data;
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatDate(value) {
  if (!value) return '';
  const d = new Date(value);
  if (isNaN(d.getTime())) return '';
  return d.toLocaleString([], {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

function severityBadge(severity) {
  const known = ['Low', 'Medium', 'High', 'Critical'];
  const cls = known.includes(severity) ? 'badge-' + severity.toLowerCase() : 'badge-low';
  return '<span class="badge ' + cls + '">' + escapeHtml(severity) + '</span>';
}

function statusBadge(status) {
  const classes = {
    'New': 'badge-new',
    'In Progress': 'badge-progress',
    'Resolved': 'badge-resolved',
    'Closed': 'badge-closed',
  };
  const cls = classes[status] || 'badge-new';
  return '<span class="badge ' + cls + '">' + escapeHtml(status) + '</span>';
}


function showAlert(element, type, message) {
  if (!element) return;
  element.className = 'alert alert-' + type;
  element.textContent = message;
  element.classList.remove('hidden');
}

function clearAlert(element) {
  if (!element) return;
  element.textContent = '';
  element.classList.add('hidden');
}

function renderNav(activePage) {
  const user = getUser();
  if (!user) return;

  let root = document.getElementById('nav');
  if (!root) {
    root = document.createElement('div');
    root.id = 'nav';
    document.body.insertBefore(root, document.body.firstChild);
  }

  const links = [
    { key: 'dashboard', href: 'dashboard.html', label: 'Dashboard' },
    { key: 'incidents', href: 'incidents.html', label: 'Incidents' },
    { key: 'reports', href: 'reports.html', label: 'Reports' },
  ];
 
  if (user.role === 'admin' || user.role === 'compliance') {
    links.push({ key: 'admin', href: 'admin.html', label: 'Admin' });
  }
  links.push({ key: 'profile', href: 'profile.html', label: 'Profile' });

  const linksHtml = links
    .map((l) => {
      const active = l.key === activePage ? ' active' : '';
      return '<a class="nav-link' + active + '" href="' + l.href + '">' + l.label + '</a>';
    })
    .join('');

  root.innerHTML =
    '<nav class="nav">' +
      '<div class="nav-inner">' +
        '<a class="nav-brand" href="dashboard.html">CIMP</a>' +
        '<button type="button" class="nav-toggle" id="nav-toggle" aria-label="Menu" aria-expanded="false">Menu</button>' +
        '<div class="nav-links" id="nav-links">' + linksHtml + '</div>' +
        '<div class="nav-user" id="nav-user">' +
          '<span class="nav-user-name">' + escapeHtml(user.full_name) + '</span>' +
          '<span class="nav-user-role">' + escapeHtml(user.role) + '</span>' +
          '<button type="button" class="btn btn-secondary btn-sm" id="nav-logout">Log out</button>' +
        '</div>' +
      '</div>' +
    '</nav>';

  document.getElementById('nav-logout').addEventListener('click', logout);


  const toggle = document.getElementById('nav-toggle');
  toggle.addEventListener('click', () => {
    const open = document.getElementById('nav-links').classList.toggle('open');
    document.getElementById('nav-user').classList.toggle('open', open);
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
}


function csvCell(value) {
  let text = String(value === null || value === undefined ? '' : value);
 
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return '"' + text.replace(/"/g, '""') + '"';
}

function downloadCsv(filename, rows) {
  const lines = rows.map((row) => row.map(csvCell).join(','));

  const blob = new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}



if (typeof Chart !== 'undefined') {
  try {
    Chart.defaults.color = '#9d97b8';                         
    Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.07)'; 
    Chart.defaults.font.family = '"Inter", "Segoe UI", system-ui, sans-serif';
    Chart.defaults.elements.arc.borderColor = '#100c24';      
    Chart.defaults.elements.bar.borderRadius = 6;             
  } catch (err) {
   
  }
}


function addPasswordToggles() {
  document.querySelectorAll('input[type="password"]').forEach((input) => {
    if (input.dataset.toggleAdded) return;
    input.dataset.toggleAdded = '1';

    const wrap = document.createElement('div');
    wrap.className = 'pw-wrap';
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);

    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'pw-toggle';
    button.textContent = 'Show';
    button.setAttribute('aria-label', 'Show password');
    button.addEventListener('click', () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      button.textContent = show ? 'Hide' : 'Show';
      button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    });
    wrap.appendChild(button);
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', addPasswordToggles);
} else {
  addPasswordToggles();
}
