const sqlite3 = require('sqlite3').verbose();
const path = require('path');

// Connect to database
const db_name = path.join(__dirname, "users.db");
const db = new sqlite3.Database(db_name, (err) => {
    if (err) {
        console.error("Database connection error: ", err.message);
    } else {
        console.log("Connected to SQLite database.");
    }
});

// Create Users table
const createUsersTable = `

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    failed_attempts INTEGER DEFAULT 0,
    locked_until INTEGER DEFAULT NULL,
    last_password_change TEXT DEFAULT NULL,
    previous_passwords TEXT DEFAULT NULL,
    totp_secret TEXT
);
`;

db.run(createUsersTable, (err) => {
    if (err) {
        console.error("Error creating users table: ", err.message);
    } else {
        console.log("Users table ready.");
    }
});

module.exports = db;
