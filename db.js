// =====================================================================
// CIMP - db.js  (MySQL / MariaDB version for XAMPP)
// Creates the database connection pool and exports helpers.
//
// Exports: { query, pool, testConnection }
//   query(sql, params) -> { rows, insertId, affectedRows }
//     - SELECT:  read the data from result.rows
//     - INSERT:  the new row's id is in result.insertId
//   Use "?" placeholders in every SQL statement (never join user text into SQL).
// =====================================================================

require('dotenv').config();
const mysql = require('mysql2/promise');

// On Windows, "localhost" can resolve to IPv6 and fail with XAMPP.
// 127.0.0.1 always works, so we use it instead.
let host = process.env.DB_HOST || '127.0.0.1';
if (host === 'localhost') host = '127.0.0.1';

const pool = mysql.createPool({
  host,
  port: Number(process.env.DB_PORT) || 3306,
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '', // XAMPP default root password is empty
  database: process.env.DB_NAME || 'cimp',
  waitForConnections: true,
  connectionLimit: 10,
  charset: 'utf8mb4',
});

// Run one SQL statement with safe "?" parameters
async function query(sql, params = []) {
  const [result] = await pool.query(sql, params);
  if (Array.isArray(result)) {
    // SELECT: result is the list of rows
    return { rows: result, insertId: null, affectedRows: 0 };
  }
  // INSERT / UPDATE / DELETE: result describes what happened
  return { rows: [], insertId: result.insertId, affectedRows: result.affectedRows };
}

// Called once at startup. Returns true if the database is reachable.
async function testConnection() {
  try {
    await pool.query('SELECT 1');
    console.log('Database connected (MySQL).');
    return true;
  } catch (err) {
    console.error('Database connection failed:', err.message);
    if (err.code === 'ER_BAD_DB_ERROR') {
      console.error('The database "cimp" does not exist. Run database\\schema.sql in phpMyAdmin first.');
    } else if (err.code === 'ECONNREFUSED') {
      console.error('MySQL is not running. Start MySQL in the XAMPP Control Panel.');
    } else if (err.code === 'ER_ACCESS_DENIED_ERROR') {
      console.error('Wrong DB_USER or DB_PASSWORD in backend\\.env.');
    }
    return false;
  }
}

module.exports = { query, pool, testConnection };
