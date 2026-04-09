require('dotenv').config();
const mysql = require('mysql2/promise');

const db = mysql.createPool({
  host:             process.env.DB_HOST || 'localhost',
  user:             process.env.DB_USER,
  password:         process.env.DB_PASSWORD || process.env.DB_PASS,
  database:         process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit:  10,
});

module.exports = db;
