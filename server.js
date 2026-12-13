
require('dotenv').config();

const path = require('path');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);

const authRoutes = require('./routes/auth');
const adminRoutes = require('./routes/admin');
const twoFactorRoutes = require('./routes/twoFactor');

const {
    requireAuth,
    require2FA,
    requireRole
} = require('./middleware/authMiddleware');

const app = express();
const PORT = 3001;

app.use(helmet());
app.use(express.json());

// SESSION MIDDLEWARE
app.use(session({
    store: new SQLiteStore({
        db: 'sessions.sqlite',
        dir: './database'
    }),
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: false,
        maxAge: 1000 * 60 * 30
    }
}));

// API ROUTES
app.use('/auth', authRoutes);
app.use('/admin', adminRoutes);
app.use('/2fa', twoFactorRoutes);

// PROTECTED USER PAGE
app.get(
    '/home.html',
    requireAuth,
    require2FA,
    requireRole('user'),
    (req, res) => {
        res.sendFile(path.join(__dirname, 'public', 'home.html'));
    }
);

// PROTECTED ADMIN PAGE
app.get(
    '/admin.html',
    requireAuth,
    require2FA,
    requireRole('admin'),
    (req, res) => {
        res.sendFile(path.join(__dirname, 'public', 'admin.html'));
    }
);

// PROTECTED 2FA SETUP PAGE
app.get(
    '/twofa-setup.html',
    requireAuth,
    (req, res) => {
        res.sendFile(path.join(__dirname, 'public', 'twofa-setup.html'));
    }
);

// PUBLIC STATIC FILES
app.use(express.static(path.join(__dirname, 'public')));

console.log('AUTH ROUTES LOADED');

app.listen(PORT, () => {
    console.log(`Akasha Sentinel running at http://localhost:${PORT}`);
});
