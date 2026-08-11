require("dotenv").config();

const express = require("express");
const session = require("express-session");
const Database = require("better-sqlite3");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);

// --------------------------------------------------
// SECURITY
// --------------------------------------------------

if (
    !process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32
) {
    console.error(
        "Set SESSION_SECRET in .env (32+ characters)."
    );
    process.exit(1);
}

// --------------------------------------------------
// DATABASE
// --------------------------------------------------

const db = new Database(
    path.join(__dirname, "brim.db")
);

db.pragma("journal_mode=WAL");
db.pragma("foreign_keys=ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT,
    role TEXT NOT NULL CHECK(role IN ('owner','staff')),
    active INTEGER DEFAULT 1,
    approved INTEGER DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS invitations(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS records(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT,
    service TEXT NOT NULL,
    food TEXT NOT NULL,
    amount REAL NOT NULL,
    payment_method TEXT NOT NULL,
    status TEXT NOT NULL,
    registered_by TEXT NOT NULL,
    year INTEGER,
    month INTEGER,
    month_name TEXT,
    day INTEGER,
    date TEXT,
    time TEXT,
    timestamp INTEGER
);

CREATE TABLE IF NOT EXISTS settings(
    id INTEGER PRIMARY KEY CHECK(id=1),
    data TEXT NOT NULL
);
`);

// --------------------------------------------------
// DEFAULT SETTINGS
// --------------------------------------------------

const defaults = {
    title: "BRIM CONFERENCE & ACCOMMODATION",
    address: "",
    phone: "",
    email: "",
    showStaff: true,
    showPhone: true,
    showPaymentMethod: true,
    showReceiptNumber: true,
    note: "",
    footer: "Thank you for choosing us."
};

if (
    !db.prepare(
        "SELECT id FROM settings WHERE id=1"
    ).get()
) {
    db.prepare(
        "INSERT INTO settings VALUES(1,?)"
    ).run(JSON.stringify(defaults));
}

// --------------------------------------------------
// MIDDLEWARE
// --------------------------------------------------

app.use(
    express.json({
        limit: "1mb"
    })
);

app.use(
    session({
        name: "brim.sid",
        secret: process.env.SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        cookie: {
            httpOnly: true,
            sameSite: "lax",
            secure:
                process.env.NODE_ENV === "production",
            maxAge: 8 * 60 * 60 * 1000
        }
    })
);

app.use(
    express.static(
        path.join(__dirname, "public")
    )
);

// --------------------------------------------------
// HELPERS
// --------------------------------------------------

const email = (v) =>
    String(v || "")
        .trim()
        .toLowerCase();

const usern = (v) =>
    String(v || "")
        .trim()
        .toLowerCase();

// Password hashing
function hash(password) {
    return new Promise((resolve, reject) => {
        const salt = crypto
            .randomBytes(16)
            .toString("hex");

        crypto.scrypt(
            password,
            salt,
            64,
            {
                N: 16384,
                r: 8,
                p: 1
            },
            (error, key) => {
                if (error) {
                    reject(error);
                } else {
                    resolve(
                        `scrypt$${salt}$${key.toString(
                            "hex"
                        )}`
                    );
                }
            }
        );
    });
}

// Password verification
function verify(password, stored) {
    return new Promise((resolve, reject) => {
        const parts = String(stored || "").split("$");

        if (parts.length !== 3) {
            return resolve(false);
        }

        const expected = Buffer.from(
            parts[2],
            "hex"
        );

        crypto.scrypt(
            password,
            parts[1],
            expected.length,
            {
                N: 16384,
                r: 8,
                p: 1
            },
            (error, key) => {
                if (error) {
                    return reject(error);
                }

                resolve(
                    expected.length === key.length &&
                    crypto.timingSafeEqual(
                        expected,
                        key
                    )
                );
            }
        );
    });
}

// Token hashing
function th(token) {
    return crypto
        .createHash("sha256")
        .update(token)
        .digest("hex");
}

// Public user information
function pub(user) {
    return {
        id: user.id,
        name: user.name,
        email: user.email,
        username: user.username,
        role: user.role,
        active: !!user.active,
        approved: !!user.approved
    };
}

// --------------------------------------------------
// AUTHENTICATION
// --------------------------------------------------

function auth(req, res, next) {

    if (!req.session.user) {
        return res.status(401).json({
            error: "Not logged in."
        });
    }

    const user = db
        .prepare(
            "SELECT * FROM users WHERE id=?"
        )
        .get(req.session.user.id);

    if (
        !user ||
        !user.active ||
        !user.approved
    ) {
        req.session.destroy(() => {});

        return res.status(401).json({
            error: "Account is inactive."
        });
    }

    req.user = user;
    next();
}

function owner(req, res, next) {

    if (req.user.role !== "owner") {
        return res.status(403).json({
            error: "Only the owner can do this."
        });
    }

    next();
}

// --------------------------------------------------
// EMAIL
// --------------------------------------------------

function mailer() {

    if (
        !process.env.SMTP_HOST ||
        !process.env.SMTP_USER ||
        !process.env.SMTP_PASS
    ) {
        return null;
    }

    return nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: Number(
            process.env.SMTP_PORT || 465
        ),
        secure:
            String(
                process.env.SMTP_SECURE || "true"
            ) === "true",

        auth: {
            user: process.env.SMTP_USER,
            pass: process.env.SMTP_PASS
        }
    });
}

// Escape HTML
function esc(s) {
    return String(s ?? "").replace(
        /[&<>"']/g,
        (c) =>
            ({
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#039;"
            })[c]
    );
}

// --------------------------------------------------
// OWNER SETUP
// --------------------------------------------------

app.get("/api/setup", (req, res) => {

    const ownerExists = !!db
        .prepare(
            "SELECT id FROM users WHERE role='owner' LIMIT 1"
        )
        .get();

    res.json({
        ownerExists
    });
});

// --------------------------------------------------
// OWNER REGISTRATION
// ONLY ONE OWNER ACCOUNT
// --------------------------------------------------

app.post(
    "/api/owner/register",
    async (req, res) => {

        // Prevent another owner from being created
        if (
            db.prepare(
                "SELECT id FROM users WHERE role='owner' LIMIT 1"
            ).get()
        ) {
            return res.status(409).json({
                error:
                    "The owner account already exists."
            });
        }

        let {
            name,
            email: e,
            username,
            password
        } = req.body;

        name = String(name || "").trim();
        e = email(e);
        username = usern(username);
        password = String(password || "");

        if (
            !name ||
            !e ||
            !username ||
            password.length < 8
        ) {
            return res.status(400).json({
                error:
                    "Complete all fields. Password must be at least 8 characters."
            });
        }

        try {

            const passwordHash =
                await hash(password);

            const result = db
                .prepare(
                    `
                    INSERT INTO users
                    (
                        name,
                        email,
                        username,
                        password_hash,
                        role
                    )
                    VALUES(?,?,?,?,?)
                    `
                )
                .run(
                    name,
                    e,
                    username,
                    passwordHash,
                    "owner"
                );

            req.session.user = {
                id: result.lastInsertRowid
            };

            const createdUser = db
                .prepare(
                    "SELECT * FROM users WHERE id=?"
                )
                .get(
                    result.lastInsertRowid
                );

            res.json({
                user: pub(createdUser)
            });

        } catch (error) {

            console.error(error);

            res.status(409).json({
                error:
                    "Email or username is already in use."
            });
        }
    }
);

// --------------------------------------------------
// LOGIN
// --------------------------------------------------

app.post(
    "/api/login",
    async (req, res) => {

        const username = usern(
            req.body.username
        );

        const password = String(
            req.body.password || ""
        );

        const user = db
            .prepare(
                "SELECT * FROM users WHERE username=?"
            )
            .get(username);

        if (
            !user ||
            !user.active ||
            !user.approved ||
            !user.password_hash ||
            !(await verify(
                password,
                user.password_hash
            ))
        ) {
            return res.status(401).json({
                error:
                    "Invalid username or password."
            });
        }

        req.session.user = {
            id: user.id
        };

        res.json({
            user: pub(user)
        });
    }
);

// --------------------------------------------------
// LOGOUT / CURRENT USER
// --------------------------------------------------

app.post(
    "/api/logout",
    (req, res) => {

        req.session.destroy(() => {
            res.json({
                ok: true
            });
        });
    }
);

app.get(
    "/api/me",
    auth,
    (req, res) => {

        res.json({
            user: pub(req.user)
        });
    }
);

// --------------------------------------------------
// USERS
// OWNER ONLY
// --------------------------------------------------

app.get(
    "/api/users",
    auth,
    owner,
    (req, res) => {

        // IMPORTANT:
        // Never send password_hash to browser
        const users = db
            .prepare(
                `
                SELECT
                    id,
                    name,
                    email,
                    username,
                    role,
                    active,
                    approved
                FROM users
                ORDER BY id
                `
            )
            .all();

        res.json({
            users
        });
    }
);

// --------------------------------------------------
// SEND STAFF INVITATION
// OWNER ONLY
// --------------------------------------------------

app.post(
    "/api/invitations",
    auth,
    owner,
    async (req, res) => {

        let {
            name,
            email: e,
            username
        } = req.body;

        name = String(name || "").trim();
        e = email(e);
        username = usern(username);

        if (
            !name ||
            !e ||
            !username
        ) {
            return res.status(400).json({
                error:
                    "Name, email and username are required."
            });
        }

        // Check existing email or username
        const existingUser = db
            .prepare(
                `
                SELECT id
                FROM users
                WHERE email=? OR username=?
                `
            )
            .get(e, username);

        if (existingUser) {
            return res.status(409).json({
                error:
                    "Email or username already exists."
            });
        }

        // Create staff account
        const userResult = db
            .prepare(
                `
                INSERT INTO users
                (
                    name,
                    email,
                    username,
                    password_hash,
                    role
                )
                VALUES(?,?,?,NULL,'staff')
                `
            )
            .run(
                name,
                e,
                username
            );

        const userId =
            userResult.lastInsertRowid;

        // Create invitation token
        const token =
            crypto
                .randomBytes(32)
                .toString("hex");

        const tokenHash = th(token);

        const expiresAt =
            Date.now() + 86400000;

        // --------------------------------------------------
        // FIXED:
        // The original code supplied only 2 values for
        // 3 placeholders.
        // --------------------------------------------------

        db.prepare(
            `
            INSERT INTO invitations
            (
                user_id,
                token_hash,
                expires_at
            )
            VALUES(?,?,?)
            `
        ).run(
            userId,
            tokenHash,
            expiresAt
        );

        const url =
            (
                process.env.APP_URL ||
                `http://localhost:${PORT}`
            ).replace(/\/$/, "") +
            "/?invite=" +
            encodeURIComponent(token);

        const mail = mailer();

        // SMTP must be configured
        if (!mail) {

            db.prepare(
                "DELETE FROM invitations WHERE user_id=?"
            ).run(userId);

            db.prepare(
                "DELETE FROM users WHERE id=?"
            ).run(userId);

            return res.status(500).json({
                error:
                    "SMTP email is not configured in .env."
            });
        }

        try {

            await mail.sendMail({
                from:
                    process.env.MAIL_FROM ||
                    process.env.SMTP_USER,

                to: e,

                subject:
                    "BRIM Staff Invitation",

                text:
                    `You have been invited to BRIM.

Your assigned username is:
${username}

Accept your invitation within 24 hours:
${url}

You will create your own password when accepting the invitation.`,

                html:
                    `
                    <h2>BRIM Staff Invitation</h2>

                    <p>
                        You have been invited to join BRIM.
                    </p>

                    <p>
                        Your assigned username is:
                        <b>${esc(username)}</b>
                    </p>

                    <p>
                        <a href="${url}">
                            Accept invitation and create your password
                        </a>
                    </p>

                    <p>
                        This invitation expires in 24 hours.
                    </p>
                    `
            });

            res.json({
                message:
                    "Invitation sent."
            });

        } catch (error) {

            console.error(
                "EMAIL ERROR:",
                error
            );

            // Remove invitation and user
            db.prepare(
                "DELETE FROM invitations WHERE user_id=?"
            ).run(userId);

            db.prepare(
                "DELETE FROM users WHERE id=?"
            ).run(userId);

            res.status(500).json({
                error:
                    "Invitation email could not be sent."
            });
        }
    }
);

// --------------------------------------------------
// ACCEPT INVITATION
// STAFF CREATES THEIR OWN PASSWORD
// --------------------------------------------------

app.post(
    "/api/invitations/accept",
    async (req, res) => {

        const token = String(
            req.body.token || ""
        );

        const password = String(
            req.body.password || ""
        );

        if (!token) {
            return res.status(400).json({
                error:
                    "Invitation token is missing."
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                error:
                    "Password must be at least 8 characters."
            });
        }

        const invitation = db
            .prepare(
                `
                SELECT
                    i.*,
                    u.username
                FROM invitations i
                JOIN users u
                    ON u.id=i.user_id
                WHERE
                    i.token_hash=?
                    AND i.used=0
                `
            )
            .get(th(token));

        if (
            !invitation ||
            invitation.expires_at < Date.now()
        ) {
            return res.status(400).json({
                error:
                    "Invitation is invalid or expired."
            });
        }

        // Hash password BEFORE entering the synchronous
        // SQLite transaction.
        const passwordHash =
            await hash(password);

        const transaction =
            db.transaction(() => {

                db.prepare(
                    `
                    UPDATE users
                    SET password_hash=?
                    WHERE id=?
                    `
                ).run(
                    passwordHash,
                    invitation.user_id
                );

                db.prepare(
                    `
                    UPDATE invitations
                    SET used=1
                    WHERE id=?
                    `
                ).run(
                    invitation.id
                );
            });

        transaction();

        res.json({
            ok: true,
            message:
                "Invitation accepted. You can now log in."
        });
    }
);

// --------------------------------------------------
// DELETE STAFF
// OWNER ONLY
// --------------------------------------------------

app.delete(
    "/api/users/:id",
    auth,
    owner,
    (req, res) => {

        const userId =
            Number(req.params.id);

        const user = db
            .prepare(
                "SELECT * FROM users WHERE id=?"
            )
            .get(userId);

        if (!user) {
            return res.status(404).json({
                error:
                    "User not found."
            });
        }

        // Owner cannot be deleted
        if (user.role === "owner") {
            return res.status(400).json({
                error:
                    "Owner cannot be removed."
            });
        }

        db.prepare(
            "DELETE FROM users WHERE id=?"
        ).run(user.id);

        res.json({
            ok: true
        });
    }
);

// --------------------------------------------------
// RECORDS
// --------------------------------------------------

app.get(
    "/api/records",
    auth,
    (req, res) => {

        const records = db
            .prepare(
                `
                SELECT *
                FROM records
                ORDER BY timestamp DESC
                `
            )
            .all();

        res.json({
            records
        });
    }
);

// --------------------------------------------------
// CREATE RECORD
// --------------------------------------------------

app.post(
    "/api/records",
    auth,
    (req, res) => {

        const data = req.body;

        const amount =
            Number(data.amount);

        if (
            !data.name ||
            !data.phone ||
            !data.service ||
            amount <= 0
        ) {
            return res.status(400).json({
                error:
                    "Invalid registration."
            });
        }

        const now = new Date();

        const record = {
            id:
                "BRIM-" +
                Date.now() +
                "-" +
                crypto
                    .randomBytes(3)
                    .toString("hex")
                    .toUpperCase(),

            name:
                String(data.name).trim(),

            phone:
                String(data.phone).trim(),

            email:
                String(data.email || "").trim(),

            service:
                data.service ===
                "Accommodation"
                    ? "Accommodation"
                    : "Conference",

            food:
                data.service ===
                "Conference"
                    ? String(data.food || "")
                    : "Not Applicable",

            amount,

            payment_method:
                String(
                    data.paymentMethod ||
                    "Other"
                ),

            status: "PAID",

            registered_by:
                req.user.username,

            year:
                now.getFullYear(),

            month:
                now.getMonth() + 1,

            month_name:
                now.toLocaleString(
                    "en-US",
                    {
                        month: "long"
                    }
                ),

            day:
                now.getDate(),

            date:
                now.toLocaleDateString(
                    "en-KE"
                ),

            time:
                now.toLocaleTimeString(
                    "en-KE"
                ),

            timestamp:
                Date.now()
        };

        db.prepare(
            `
            INSERT INTO records
            VALUES(
                @id,
                @name,
                @phone,
                @email,
                @service,
                @food,
                @amount,
                @payment_method,
                @status,
                @registered_by,
                @year,
                @month,
                @month_name,
                @day,
                @date,
                @time,
                @timestamp
            )
            `
        ).run(record);

        res.json({
            record
        });
    }
);

// --------------------------------------------------
// SETTINGS
// OWNER ONLY
// --------------------------------------------------

app.get(
    "/api/settings",
    auth,
    owner,
    (req, res) => {

        const row = db
            .prepare(
                "SELECT data FROM settings WHERE id=1"
            )
            .get();

        res.json({
            settings:
                JSON.parse(row.data)
        });
    }
);

app.put(
    "/api/settings",
    auth,
    owner,
    (req, res) => {

        const settings = {
            ...defaults,
            ...req.body
        };

        db.prepare(
            `
            UPDATE settings
            SET data=?
            WHERE id=1
            `
        ).run(
            JSON.stringify(settings)
        );

        res.json({
            settings
        });
    }
);

// --------------------------------------------------
// FRONTEND
// --------------------------------------------------

app.use(
    (req, res) => {
        res.sendFile(
            path.join(
                __dirname,
                "public",
                "index.html"
            )
        );
    }
);

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

app.listen(
    PORT,
    () => {
        console.log(
            `BRIM running at http://localhost:${PORT}`
        );
    }
);