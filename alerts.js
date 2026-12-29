
require('dotenv').config();
const nodemailer = require('nodemailer');

let transporter = null;

function getTransporter() {
  if (transporter) return transporter;
  if (!process.env.MAIL_HOST) return null;

  transporter = nodemailer.createTransport({
    host: process.env.MAIL_HOST,
    port: parseInt(process.env.MAIL_PORT, 10) || 587,
    secure: parseInt(process.env.MAIL_PORT, 10) === 465,
    auth: process.env.MAIL_USER
      ? { user: process.env.MAIL_USER, pass: process.env.MAIL_PASS }
      : undefined,
  });
  return transporter;
}

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}


async function sendHighSeverityAlert(incident) {
  try {
    const mailer = getTransporter();
    if (!mailer) {
      console.log(`[alerts] Email not configured. Skipped alert for incident #${incident.incident_id}.`);
      return false;
    }

    const recipients = (process.env.ALERT_TO || '').trim();
    if (!recipients) {
      console.log('[alerts] ALERT_TO is empty. Skipped alert.');
      return false;
    }

    const subject = `[CIMP] ${incident.severity} incident #${incident.incident_id}: ${incident.title}`;

    const text =
      `A ${incident.severity} severity incident was reported.\n\n` +
      `ID: ${incident.incident_id}\n` +
      `Title: ${incident.title}\n` +
      `Category: ${incident.category_name || 'N/A'}\n` +
      `Severity: ${incident.severity}\n` +
      `Reported by: ${incident.reporter_name || 'N/A'}\n` +
      `Assigned to: ${incident.assignee_name || 'Unassigned'}\n\n` +
      `Description:\n${incident.description || '(none)'}\n`;

    const html =
      `<h2 style="color:#b91c1c">${esc(incident.severity)} severity incident</h2>` +
      `<table cellpadding="6" style="border-collapse:collapse">` +
      `<tr><td><b>ID</b></td><td>${esc(incident.incident_id)}</td></tr>` +
      `<tr><td><b>Title</b></td><td>${esc(incident.title)}</td></tr>` +
      `<tr><td><b>Category</b></td><td>${esc(incident.category_name || 'N/A')}</td></tr>` +
      `<tr><td><b>Severity</b></td><td>${esc(incident.severity)}</td></tr>` +
      `<tr><td><b>Reported by</b></td><td>${esc(incident.reporter_name || 'N/A')}</td></tr>` +
      `<tr><td><b>Assigned to</b></td><td>${esc(incident.assignee_name || 'Unassigned')}</td></tr>` +
      `</table>` +
      `<p><b>Description:</b><br>${esc(incident.description || '(none)')}</p>`;

    await mailer.sendMail({
      from: process.env.MAIL_USER || 'cimp@localhost',
      to: recipients,
      subject,
      text,
      html,
    });

    console.log(`[alerts] Alert sent for incident #${incident.incident_id}.`);
    return true;
  } catch (err) {
    console.error('[alerts] Failed to send alert:', err.message);
    return false;
  }
}

module.exports = { sendHighSeverityAlert };
