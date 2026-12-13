
require('dotenv').config();
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);

const authRoutes = require('./routes/auth');
const adminRoutes = require('./routes/admin');
const twoFactorRoutes = require('./routes/twoFactor');

const app = express();
const PORT = 3001;

app.use(helmet());
app.use(express.json());
app.use(express.static('public'));
app.use(express.static(path.join(__dirname, 'public')));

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

// ROUTES - AFTER SESSION MIDDLEWARE
app.use('/auth', authRoutes);
app.use('/admin', adminRoutes);
app.use('/2fa', twoFactorRoutes);

console.log('AUTH ROUTES LOADED');


app.listen(PORT, () => {
    console.log(`Akasha Sentinel running at http://localhost:${PORT}`);
});
