const express = require('express');
const bodyParser = require('body-parser');
const session = require('express-session');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const svgCaptcha = require('svg-captcha');
const bcrypt = require('bcrypt');
const nodemailer = require('nodemailer');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const db = require('./db');

const app = express();
const PORT = 3000;

// Middleware
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(
    session({
        secret: 'super-secret-key',
        resave: false,
        saveUninitialized: true,
    })
);

// --- Email transporter
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: 'kksh765@gmail.com',
        pass: 'zvuq eowz buuw hhut',
    },
});

// Routes
app.get('/register', (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'register.html'));
});

app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'login.html'));
});

app.get('/change_password', (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'change_password.html'));
});

// Captcha
app.get('/captcha', (req, res) => {
    const captcha = svgCaptcha.create({
        size: 5,
        noise: 3,
        color: true,
        ignoreChars: '0O1lI',
    });
    req.session.captcha = captcha.text;
    res.type('svg');
    res.status(200).send(captcha.data);
});

// Registration handler
app.post('/register', async (req, res) => {
    const { username, email, password, confirm_password, captcha } = req.body;
    if (!username || !email || !password || !confirm_password || !captcha)
        return res.status(400).send("All fields are required.");

    if (captcha !== req.session.captcha)
        return res.status(400).send("Captcha incorrect.");

    if (password !== confirm_password)
        return res.status(400).send("Passwords do not match.");

    // Password strength check
    let strengthScore = 0;
    if (password.length >= 8) strengthScore++;
    if (/[A-Z]/.test(password)) strengthScore++;
    if (/[a-z]/.test(password)) strengthScore++;
    if (/\d/.test(password)) strengthScore++;
    if (/[\W_]/.test(password)) strengthScore++;

    if (strengthScore < 4)
        return res.status(400).send("Password too weak.");

    try {
        const hashedPassword = await bcrypt.hash(password, 12);
        const createdAt = new Date().toISOString();

        // Generate TOTP secret for MFA
        const secret = speakeasy.generateSecret({ name: `MyApp (${username})` });

        //SQL Injection Prevention
        const stmt = db.prepare("INSERT INTO users (username, email, password_hash, created_at, last_password_change, previous_passwords, totp_secret) VALUES (?, ?, ?, ?, ?, ?, ?)");
        stmt.run(username, email, hashedPassword, createdAt, createdAt, JSON.stringify([]), secret.base32, async function (err) {
            if (err) {
                if (err.message.includes("UNIQUE"))
                    return res.status(400).send("Username or email already exists.");
                else
                    return res.status(500).send("Database error: " + err.message);
            }

            // Generate QR code for user to scan
            const otpUrl = speakeasy.otpauthURL({ secret: secret.ascii, label: `MyApp (${username})`, issuer: 'MyApp' });
            const qrDataUrl = await qrcode.toDataURL(otpUrl);

            return res.status(200).json({ message: "Registration successful!", qr: qrDataUrl });
        });
        stmt.finalize();
    } catch (err) {
        return res.status(500).send("Server error: " + err.message);
    }
});

// Login handler
app.post('/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password)
        return res.status(400).send("All fields are required.");

    db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
        if (err) return res.status(500).send("Database error.");
        if (!user) return res.status(400).send("Invalid username or password.");

        const now = Date.now();
        if (user.locked_until && now < user.locked_until) {
            const wait = Math.ceil((user.locked_until - now) / 60000);
            return res.status(403).send(`Account locked. Try again in ${wait} minute(s).`);
        }

        const match = await bcrypt.compare(password, user.password_hash);
        if (!match) {
            const failed = (user.failed_attempts || 0) + 1;
            let lockedUntil = null;
            if (failed >= 3) {
                lockedUntil = Date.now() + 5 * 60 * 1000;
            }
            db.run("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?", [failed, lockedUntil, username]);
            return res.status(400).send("Invalid username or password.");
        }

        db.run("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?", [username]);

        // Check password age (90 days)
        const lastChange = user.last_password_change ? new Date(user.last_password_change) : null;
        const ninetyDaysAgo = Date.now() - 90 * 24 * 60 * 60 * 1000;
        if (!lastChange || lastChange.getTime() < ninetyDaysAgo) {
            req.session.pendingPasswordChange = username;
            return res.status(403).send("Password expired. Please change your password.");
        }

        // generate email 2FA code
        const code = Math.floor(100000 + Math.random() * 900000);
        req.session.tempUser = { id: user.id, email: user.email, username: user.username, code, totp_secret: user.totp_secret };

        const mailOptions = {
            from: 'kksh765@gmail.com',
            to: user.email,
            subject: 'Your 2FA Verification Code',
            text: `Your verification code is: ${code}`,
        };

        transporter.sendMail(mailOptions, (error) => {
            if (error) {
                console.error("Error sending email:", error);
                return res.status(500).send("Could not send verification code. Try again.");
            }
            res.status(200).send("'Verification code sent'");
        });
    });
});

// Email 2FA verification
app.post('/verify-2fa', (req, res) => {
    const { code } = req.body;
    if (!req.session.tempUser)
        return res.status(400).send("No active session found.");

    if (parseInt(code) === req.session.tempUser.code) {
        req.session.mfaPending = { ...req.session.tempUser };
        delete req.session.tempUser;
        res.status(200).send("Email verified. Please enter your authenticator app code.");
    } else {
        res.status(400).send("Invalid verification code.");
    }
});

// TOTP verification
app.post('/verify-totp', (req, res) => {
    const { totp_code } = req.body;
    if (!req.session.mfaPending)
        return res.status(400).send("No active session found.");

    const verified = speakeasy.totp.verify({
        secret: req.session.mfaPending.totp_secret,
        encoding: 'base32',
        token: totp_code
    });

    if (verified) {
        req.session.user = req.session.mfaPending;
        delete req.session.mfaPending;
        res.status(200).send("Login successful! MFA verified.");
    } else {
        res.status(400).send("Invalid authenticator code.");
    }
});

// Change Password (unchanged)
app.post('/change_password', async (req, res) => {
    const { username, current_password, new_password, confirm_password } = req.body;

    if (!username || !current_password || !new_password || !confirm_password)
        return res.status(400).send("All fields are required.");

    if (new_password !== confirm_password)
        return res.status(400).send("New passwords do not match.");

    // Strength check
    let score = 0;
    if (new_password.length >= 8) score++;
    if (/[A-Z]/.test(new_password)) score++;
    if (/[a-z]/.test(new_password)) score++;
    if (/\d/.test(new_password)) score++;
    if (/[\W_]/.test(new_password)) score++;

    if (score < 4)
        return res.status(400).send("New password too weak.");

    try {
        db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
            if (err) return res.status(500).send("Database error.");
            if (!user) return res.status(400).send("User not found.");

            const match = await bcrypt.compare(current_password, user.password_hash);
            if (!match) return res.status(400).send("Current password incorrect.");

            // Prevent last 3 passwords
            const prevPasswords = user.previous_passwords ? JSON.parse(user.previous_passwords) : [];
            for (let hash of prevPasswords) {
                if (await bcrypt.compare(new_password, hash)) {
                    return res.status(400).send("You cannot reuse your last 3 passwords.");
                }
            }

            const hashedNew = await bcrypt.hash(new_password, 12);
            const now = new Date();

            prevPasswords.unshift(user.password_hash);
            if (prevPasswords.length > 3) prevPasswords.pop();

            db.run(
                "UPDATE users SET password_hash = ?, last_password_change = ?, previous_passwords = ? WHERE username = ?",
                [hashedNew, now.toISOString(), JSON.stringify(prevPasswords), username],
                function (err) {
                    if (err) return res.status(500).send("Database error while updating password.");
                    res.status(200).send("Password changed successfully!");
                }
            );
        });
    } catch (err) {
        return res.status(500).send("Server error: " + err.message);
    }
});

app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});
